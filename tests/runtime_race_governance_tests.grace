//! Offline unit tests for source-level race governance auditing.

use std.str
use std.fs
use std.json.{JsonDoc, validate as json_valid}
use runtime.race_governance.{ERR_THREAD_STATIC, ERR_THREAD_CAPTURE, ERR_UNSAFE_SHARED, audit_source, report_json}

test "clean source has zero findings and valid summary json" {
    assert str.eq(ERR_THREAD_STATIC, "race_thread_static_mut")
    assert str.eq(ERR_THREAD_CAPTURE, "race_thread_captured_mut")
    assert str.eq(ERR_UNSAFE_SHARED, "race_unsafe_shared")

    let src = "use std.str\n\npub fn add(a: i64, b: i64) -> i64 {\n    a + b\n}\n"
    let rep = audit_source("clean.grace", src)
    assert rep.files == 1
    assert rep.statics == 0
    assert rep.safe_wrappers == 0
    assert rep.findings.len() == 0

    let raw = report_json(take rep)
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    assert doc.is_valid()
    assert doc.get_i64("files") == 1
    assert doc.get_i64("statics") == 0
    assert doc.get_i64("safe_wrappers") == 0
    assert doc.get_i64("findings") == 0

    // CI readiness: every existing source file under src/ must be finding-free.
    let paths = fs.walk_dir("src")
    var audited: i64 = 0
    var idx = 0
    while idx < paths.len() {
        let p = paths.get(idx)
        if str.ends_with(p, ".grace") {
            let r = audit_source(p, fs.read_text(p))
            assert r.findings.len() == 0
            audited += 1
        }
        idx += 1
    }
    assert audited >= 74

    // Repaired move || + Shared[Channel] example must remain finding-free.
    let ex = audit_source("examples/pg_ws_matrix.grace", fs.read_text("examples/pg_ws_matrix.grace"))
    assert ex.statics == 0
    assert ex.findings.len() == 0
    assert ex.safe_wrappers >= 1
}

test "static mut without any spawn is not a race finding" {
    let src = "static mut g_routes: StrVec = 0\nstatic mut g_limit: i64 = 0\n\npub fn reset() {\n    g_limit = 0\n}\n"
    let rep = audit_source("src/cli/gmodu.grace", src)
    assert rep.files == 1
    assert rep.statics == 2
    assert rep.findings.len() == 0
    assert rep.safe_wrappers == 0
}

test "static mut plus thread.spawn(child) reports ERR_THREAD_STATIC at declaration line" {
    let src = "static mut g_counter: i64 = 0\n\npub fn boot() {\n    let child = thread.spawn(child)\n}\n"
    let rep = audit_source("probe_static.grace", src)
    assert rep.files == 1
    assert rep.statics == 1
    assert rep.findings.len() == 1
    let f = rep.findings[0]
    assert str.eq(f.code, ERR_THREAD_STATIC)
    assert str.eq(f.file, "probe_static.grace")
    assert f.line == 1
    assert !str.contains(f.detail, "static mut g_counter: i64 = 0")

    let raw = report_json(take rep)
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    assert doc.get_i64("statics") == 1
    assert doc.get_i64("findings") == 1
    assert str.contains(raw, "\"race_thread_static_mut\"")
    assert !str.contains(raw, "g_counter")
}

test "TaskScope.spawn and declarations after spawn both trigger ERR_THREAD_STATIC" {
    let src = "fn f() {\n    let s = TaskScope.new()\n    s.spawn(child)\n}\nstatic mut g_bus: StrVec = 0\nstatic mut g_seq: i64 = 0\n"
    let rep = audit_source("probe_scope.grace", src)
    assert rep.statics == 2
    assert rep.findings.len() == 2
    assert rep.findings[0].line == 5
    assert rep.findings[1].line == 6
    assert str.eq(rep.findings[0].code, ERR_THREAD_STATIC)
    assert str.eq(rep.findings[1].code, ERR_THREAD_STATIC)
}

test "std.sync wrappers exempt ERR_THREAD_STATIC and count safe_wrappers" {
    let src = "static mut g_bus: StrVec = 0\nfn f() {\n    let h = Shared[Channel[i64]].new(1)\n    let c = h.clone()\n    let w = thread.spawn(child)\n}\n"
    let rep = audit_source("probe_sync.grace", src)
    assert rep.files == 1
    assert rep.statics == 1
    assert rep.findings.len() == 0
    assert rep.safe_wrappers >= 2
}

test "non-move spawn closure capturing outer var reports ERR_THREAD_CAPTURE" {
    let src = "fn f() {\n    var counter: i64 = 0\n    let w = thread.spawn(|| {\n        counter += 1\n        0\n    })\n}\n"
    let rep = audit_source("probe_capture.grace", src)
    assert rep.statics == 0
    assert rep.findings.len() == 1
    let f = rep.findings[0]
    assert str.eq(f.code, ERR_THREAD_CAPTURE)
    assert f.line == 3
    assert str.contains(f.detail, "counter")
    let raw = report_json(take rep)
    assert str.contains(raw, "\"race_thread_captured_mut\"")
}

test "move || ownership transfer is safe and produces no capture finding" {
    let src = "fn f() {\n    var counter: i64 = 0\n    let owned = counter\n    let w = thread.spawn(move || {\n        let local = owned\n        0\n    })\n}\n"
    let rep = audit_source("probe_move.grace", src)
    assert rep.findings.len() == 0
    assert rep.statics == 0
}

test "bare Shared[ without companion access reports ERR_UNSAFE_SHARED once" {
    let src = "fn f() {\n    let h = Shared[Mutex[i64]].new(0)\n    let _ = h.get()\n}\n"
    let rep = audit_source("probe_shared.grace", src)
    assert rep.findings.len() == 1
    assert str.eq(rep.findings[0].code, ERR_UNSAFE_SHARED)
    assert rep.safe_wrappers >= 2

    let safe = "fn f() {\n    let h = Shared[Mutex[i64]].new(0)\n    let c = h.clone()\n}\n"
    let rep2 = audit_source("probe_shared_ok.grace", safe)
    assert rep2.findings.len() == 0
}

test "comments and string literals never create false findings" {
    let src = "// static mut g_fake: i64 = 0\n//! let w = thread.spawn(|| { g_fake += 1 })\n/// Shared[AtomicI64]\nfn f() -> str {\n    return \"static mut g_literal: i64 = 0 // thread.spawn(|| { g_literal }) Shared[AtomicI64]\"\n}\n"
    let rep = audit_source("probe_text.grace", src)
    assert rep.files == 1
    assert rep.statics == 0
    assert rep.safe_wrappers == 0
    assert rep.findings.len() == 0
}

test "multiple findings are summarized as a valid code list without source text" {
    let src = "static mut g_a: i64 = 0\nfn f() {\n    var total: i64 = 0\n    let w = thread.spawn(|| {\n        total += 1\n        0\n    })\n}\n"
    let rep = audit_source("probe_both.grace", src)
    assert rep.statics == 1
    assert rep.findings.len() == 2
    let raw = report_json(take rep)
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    assert doc.get_i64("findings") == 2
    assert doc.get_i64("statics") == 1
    assert str.contains(raw, "\"race_thread_static_mut\"")
    assert str.contains(raw, "\"race_thread_captured_mut\"")
    assert !str.contains(raw, "total += 1")
    assert !str.contains(raw, "static mut g_a")
}
