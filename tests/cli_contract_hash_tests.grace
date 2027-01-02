// Tests for deterministic AI contract version locking (P1-3).

use std.fs
use std.json
use std.str
use cli.ai_bundle
use cli.contract_hash
use cli.diagnostics
use core.error_codes

fn make_fixture_root(prefix: str) -> str with fs.Read + fs.Write {
    let root = fs.make_temp_dir(prefix)
    assert root != ""
    assert fs.mkdir_all(fs.path_join(root, "src/core"))
    assert fs.mkdir_all(fs.path_join(root, "src/api"))
    assert fs.mkdir_all(fs.path_join(root, "src/data"))
    assert fs.mkdir_all(fs.path_join(root, "src/runtime"))
    assert fs.mkdir_all(fs.path_join(root, "src/ai"))
    assert fs.mkdir_all(fs.path_join(root, "src/cli"))
    assert fs.mkdir_all(fs.path_join(root, "examples"))
    assert fs.write_text(fs.path_join(root, "src/core/a.grace"),
        "pub struct Foo {\n    pub id: i64,\n}\n\npub fn alpha() -> str { \"ok\" }\n")
    assert fs.write_text(fs.path_join(root, "src/api/b.grace"),
        "pub fn beta() -> i64 { 1 }\n")
    assert fs.write_text(fs.path_join(root, "src/data/c.grace"), "")
    assert fs.write_text(fs.path_join(root, "src/runtime/d.grace"), "")
    assert fs.write_text(fs.path_join(root, "src/ai/e.grace"), "")
    assert fs.write_text(fs.path_join(root, "src/cli/f.grace"), "")
    assert fs.write_text(fs.path_join(root, "examples/routes.grace"),
        "fn routes() {\n    routes.push(RouteSpec.new(\"GET\", \"/health\", h, RouteMeta.new()))\n}\n")
    assert fs.write_text(fs.path_join(root, "package.grace"),
        "Package {\n    name: \"fixture\"\n    version: \"9.9.9\"\n}\n")
    root
}

fn expected_fixture_digest(grace_version: str, package_version: str) -> str {
    let errs = error_codes.all_errors().len()
    "v1:6:2:1:1:" + str.from_i64(errs) + ":" + package_version + ":" + grace_version
}

test "digest is deterministic and free of paths, time or randomness" {
    let root_a = make_fixture_root("gmodu_ch_a_")
    let root_b = make_fixture_root("gmodu_ch_b_")
    defer { assert fs.remove_all(root_a) }
    defer { assert fs.remove_all(root_b) }
    let a = contract_hash.compute(root_a, "0.5.7", "")
    let b = contract_hash.compute(root_b, "0.5.7", "")
    assert str.eq(a.digest, b.digest)
    assert str.eq(a.digest, expected_fixture_digest("0.5.7", "9.9.9"))
    assert str.eq(a.version, "v1")
    assert a.modules == 6
    assert a.public_functions == 2
    assert a.public_types == 1
    assert a.app_routes == 1
    assert a.error_codes == error_codes.all_errors().len()
    assert str.eq(a.package_version, "9.9.9")
    assert str.eq(a.grace_version, "0.5.7")
    assert !str.contains(a.digest, "/")
    assert !str.contains(a.digest, root_a)
    assert !str.contains(a.digest, root_b)
    let c = contract_hash.compute(root_a, "0.5.8", "")
    assert !str.eq(a.digest, c.digest)
    assert str.ends_with(c.digest, ":9.9.9:0.5.8")
}

test "expected digest matches, mismatches with blocker, or stays open when empty" {
    let root = make_fixture_root("gmodu_ch_exp_")
    defer { assert fs.remove_all(root) }
    let want = expected_fixture_digest("0.5.7", "9.9.9")
    let ok = contract_hash.compute(root, "0.5.7", want)
    assert ok.compatible
    assert ok.findings.len() == 0
    assert str.eq(ok.expected, want)

    let miss = contract_hash.compute(root, "0.5.7", "v1:0:0:0:0:0:0.0.0:0.0.0")
    assert !miss.compatible
    assert miss.findings.len() == 1
    let d = miss.findings[0]
    assert str.eq(d.rule, "contract_digest_mismatch")
    assert str.eq(d.severity, diagnostics.SEVERITY_BLOCKER)
    assert str.eq(d.file, "")
    assert d.line == 0
    assert str.contains(d.message, "contract digest mismatch")
    assert str.contains(d.fix_hint, "ai-bundle")
    assert str.contains(d.fix_hint, "Grace")

    let open = contract_hash.compute(root, "", "")
    assert open.compatible
    assert open.findings.len() == 0
    assert str.eq(open.grace_version, "unknown")
    assert str.eq(open.expected, "")
    assert str.eq(open.digest, expected_fixture_digest("unknown", "9.9.9"))
}

test "package version parses from package.grace and falls back to unknown" {
    assert str.eq(contract_hash.parse_package_version("Package {\n    version: \"1.2.3\"\n}\n"), "1.2.3")
    assert str.eq(contract_hash.parse_package_version("// version: \"9.9.9\"\nname: \"x\"\n"), "unknown")
    assert str.eq(contract_hash.parse_package_version("name: \"x\"\n"), "unknown")
    assert str.eq(contract_hash.parse_package_version("version: \"\"\n"), "unknown")

    let root = make_fixture_root("gmodu_ch_pkg_")
    defer { assert fs.remove_all(root) }
    let found = contract_hash.compute(root, "0.5.7", "")
    assert str.eq(found.package_version, "9.9.9")

    assert fs.remove(fs.path_join(root, "package.grace"))
    let absent = contract_hash.compute(root, "0.5.7", "")
    assert str.eq(absent.package_version, "unknown")
    assert str.eq(absent.digest, expected_fixture_digest("0.5.7", "unknown"))

    assert fs.write_text(fs.path_join(root, "package.grace"), "Package {\n    name: \"x\"\n}\n")
    let malformed = contract_hash.compute(root, "0.5.7", "")
    assert str.eq(malformed.package_version, "unknown")
}

test "real repository counts and digest match scan_all and error_codes" {
    let d = contract_hash.compute(".", "0.5.7", "")
    let b = ai_bundle.scan_all(".")
    var functions: i64 = 0
    var types: i64 = 0
    var i = 0
    while i < b.contracts.len() {
        let raw = b.contracts.get(i)
        assert json.validate(raw)
        let doc = json.parse(raw)
        functions += doc.path_len("public_functions")
        types += doc.path_len("public_types")
        i += 1
    }
    assert d.modules == b.modules.len()
    assert d.public_functions == functions
    assert d.public_types == types
    assert d.app_routes == b.app_routes.len()
    assert d.error_codes == error_codes.all_errors().len()
    assert str.eq(d.package_version, "0.8.0")
    assert str.eq(d.grace_version, "0.5.7")
    let want = "v1:" + str.from_i64(d.modules) + ":" + str.from_i64(d.public_functions) + ":" + str.from_i64(d.public_types) + ":" + str.from_i64(d.app_routes) + ":" + str.from_i64(d.error_codes) + ":0.8.0:0.5.7"
    assert str.eq(d.digest, want)
    let pinned = contract_hash.compute(".", "0.5.7", d.digest)
    assert pinned.compatible
    assert pinned.findings.len() == 0
}

test "to_json, report_text and report_json are valid JSON and desensitized" {
    let root = make_fixture_root("gmodu_ch_json_")
    defer { assert fs.remove_all(root) }
    let secret = "sk-liveSECRET0123456789" // gmodu:harden-ignore: redaction fixture
    let d = contract_hash.compute(root, "0.5.7", secret + "/" + root)
    let full = contract_hash.to_json(d)
    let rep = contract_hash.report_json(d)
    let text = contract_hash.report_text(d)
    assert json.validate(full)
    assert json.validate(rep)
    assert str.contains(full, "\"digest\":\"" + d.digest + "\"")
    assert str.contains(full, "\"compatible\":false")
    assert str.contains(full, "\"rule\":\"contract_digest_mismatch\"")
    assert str.contains(rep, "\"redacted\":true")
    assert str.contains(rep, "\"status\":\"mismatch\"")
    assert str.contains(text, "contract_hash:")
    assert str.contains(text, "digest=" + d.digest)
    assert str.contains(text, "compatible=false")
    assert str.contains(text, "contract_digest_mismatch")
    assert !str.contains(full, secret)
    assert !str.contains(rep, secret)
    assert !str.contains(text, secret)
    assert !str.contains(full, root)
    assert !str.contains(rep, root)
    assert !str.contains(text, root)
    assert !str.contains(full, "sk-liveSECRET")
    assert !str.contains(rep, "sk-liveSECRET")
    assert !str.contains(text, "sk-liveSECRET")

    let clean = contract_hash.compute(root, "0.5.7", expected_fixture_digest("0.5.7", "9.9.9"))
    assert json.validate(contract_hash.to_json(clean))
    assert json.validate(contract_hash.report_json(clean))
    assert str.contains(contract_hash.report_json(clean), "\"status\":\"ok\"")
    assert str.contains(contract_hash.report_text(clean), "compatible=true")
}
