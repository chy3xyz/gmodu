// Tests for declarative semantic-invariant annotation parsing and rendering.

use std.json
use std.str
use core.contract_annotations

test "all six annotation forms parse and validate" {
    let t = contract_annotations.parse_annotation("// @tenant_required")
    assert str.eq(t.name, contract_annotations.ANN_TENANT)
    assert str.eq(t.key, "")
    assert t.value == 0
    assert str.eq(t.raw, "@tenant_required")
    assert contract_annotations.valid_annotation(t)

    let a = contract_annotations.parse_annotation("/// @allowlist_ident")
    assert str.eq(a.name, contract_annotations.ANN_ALLOWLIST)
    assert contract_annotations.valid_annotation(a)

    let r = contract_annotations.parse_annotation("//! @redact")
    assert str.eq(r.name, contract_annotations.ANN_REDACT)
    assert contract_annotations.valid_annotation(r)

    let i = contract_annotations.parse_annotation("@idempotent")
    assert str.eq(i.name, contract_annotations.ANN_IDEMPOTENT)
    assert contract_annotations.valid_annotation(i)

    let f = contract_annotations.parse_annotation("// @fail_closed")
    assert str.eq(f.name, contract_annotations.ANN_FAIL_CLOSED)
    assert contract_annotations.valid_annotation(f)

    let b = contract_annotations.parse_annotation("// @bounded(limit=200)")
    assert str.eq(b.name, contract_annotations.ANN_BOUNDED)
    assert str.eq(b.key, "limit")
    assert b.value == 200
    assert str.eq(b.raw, "@bounded(limit=200)")
    assert contract_annotations.valid_annotation(b)

    let p = contract_annotations.parse_annotation("// @bounded(payload=8000)")
    assert str.eq(p.name, contract_annotations.ANN_BOUNDED)
    assert str.eq(p.key, "payload")
    assert p.value == 8000
    assert str.eq(p.raw, "@bounded(payload=8000)")
    assert contract_annotations.valid_annotation(p)

    let min1 = contract_annotations.parse_annotation("@bounded(limit=1)")
    assert min1.value == 1
    assert contract_annotations.valid_annotation(min1)
}

test "unknown, negative, out-of-range and malformed annotations are rejected" {
    var bad = StrVec.new()
    bad.push("@unknown_guard")
    bad.push("// @bounded(limit=-1)")
    bad.push("// @bounded(limit=0)")
    bad.push("// @bounded(limit=201)")
    bad.push("// @bounded(payload=0)")
    bad.push("// @bounded(payload=8001)")
    bad.push("// @bounded(rows=10)")
    bad.push("// @bounded")
    bad.push("// @bounded(limit=abc)")
    bad.push("// @bounded(limit=10) extra")
    bad.push("// @tenant_required sk-abcdefghijklmnop") // gmodu:harden-ignore: redaction fixture
    bad.push("let x = \"@redact\"")
    var i = 0
    while i < bad.len() {
        let a = contract_annotations.parse_annotation(bad.get(i))
        assert str.eq(a.name, "")
        assert !contract_annotations.valid_annotation(a)
        i += 1
    }
}

test "json and report renderers are valid, bounded and redacted" {
    let a = contract_annotations.parse_annotation("// @bounded(payload=8000)")
    let raw = contract_annotations.to_json(a)
    assert json.validate(raw)
    assert str.contains(raw, "\"name\":\"@bounded\"")
    assert str.contains(raw, "\"key\":\"payload\"")
    assert str.contains(raw, "\"value\":8000")
    let rep = contract_annotations.report_json(a)
    assert json.validate(rep)
    assert str.contains(rep, "\"valid\":true")

    let crafted = contract_annotations.Annotation {
        name: contract_annotations.ANN_REDACT,
        key: "",
        value: 0,
        raw: "@redact sk-abcdefghijklmnop", // gmodu:harden-ignore: redaction fixture
    }
    assert !contract_annotations.valid_annotation(crafted)
    let safe = contract_annotations.report_json(crafted)
    assert json.validate(safe)
    assert !str.contains(safe, "sk-abcdefghijklmnop") // gmodu:harden-ignore: redaction fixture
    assert str.contains(safe, "sk-<redacted>")
    assert str.len(safe) < 240

    let invalid = contract_annotations.report_json(contract_annotations.parse_annotation("@nope"))
    assert json.validate(invalid)
    assert str.contains(invalid, "\"valid\":false")
}
