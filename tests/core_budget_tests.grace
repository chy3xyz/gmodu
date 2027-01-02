// Tests for the single resource-budget catalog (core.budget).

use std.json
use std.str
use core.budget

test "catalog matches the documented fact table and validate_catalog is clean" {
    let items = budget.all_budgets()
    assert items.len() >= 17
    assert budget.validate_catalog().len() == 0
    assert budget.get("STATIC_SLOTS") == 27
    assert budget.get("MAX_SAFE_WORKERS") == 1
    assert budget.get("PAGE_LIMIT") == 200
    assert budget.get("LIMIT_MAX") == 200
    assert budget.get("WS_ENVELOPE") == 8192
    assert budget.get("HANDSHAKE_BYTES") == 8192
    assert budget.get("PG_NOTIFY_PAYLOAD") == 8000
    assert budget.get("BINARY_FRAME") == 8000
    assert budget.get("MAX_PAYLOAD") == 8000
    assert budget.get("HTTP_MAX_BODY") == 1048576
    assert budget.get("HTTP_RESPONSE_BYTES") == 65536
    assert budget.get("DEFAULT_MAX_CONNS") == 8
    assert budget.get("DEFAULT_MAX_SESSIONS") == 256
    assert budget.get("MAX_CHANGED") == 32
    assert budget.get("MAX_DIAGNOSTICS") == 200
    assert budget.get("MAX_LINES_PER_FILE") == 2000
    assert budget.get("MAX_TEXT_LINES") == 40
    assert budget.get("MAX_MESSAGE_LEN") == 240
    assert budget.get("MAX_RATE_BPS") == 10000
    assert budget.get("MAX_TENANT_LEN") == 64
    assert budget.get("MAX_IDENT_LEN") == 64
    assert budget.get("MAX_SCAN_FILES") == 1000
    assert budget.get("MAX_GROWTH_FINDINGS") == 5
}

test "get and validate fail closed on unknown, negative and over-limit values" {
    assert budget.get("never_defined_budget") == -1
    assert budget.get("") == -1
    assert budget.validate("PAGE_LIMIT", 0)
    assert budget.validate("PAGE_LIMIT", 200)
    assert !budget.validate("PAGE_LIMIT", 201)
    assert !budget.validate("PAGE_LIMIT", -1)
    assert !budget.validate("never_defined_budget", 1)
    assert !budget.validate("never_defined_budget", -1)
    assert budget.validate("HTTP_MAX_BODY", 1048576)
    assert !budget.validate("HTTP_MAX_BODY", 1048577)
}

test "catalog_json and report_json are valid JSON, canonical and redacted" {
    let raw = budget.catalog_json()
    assert json.validate(raw)
    assert str.contains(raw, "\"count\":" + str.from_i64(budget.all_budgets().len()))
    assert str.contains(raw, "\"name\":\"STATIC_SLOTS\"")
    assert str.contains(raw, "\"max_value\":27")
    assert str.contains(raw, "\"source\":\"runtime.guardrails\"")

    let known = budget.BudgetRule {
        name: "WS_ENVELOPE", max_value: 999999, unit: "spoof",
        source: "untrusted", rationale: "sk-abcdefghijklmnop", // gmodu:harden-ignore: redaction fixture
    }
    let one = budget.report_json(known)
    assert json.validate(one)
    assert str.contains(one, "\"max_value\":8192")
    assert !str.contains(one, "spoof")
    assert !str.contains(one, "sk-abcdefghijklmnop") // gmodu:harden-ignore: redaction fixture

    let unknown = budget.BudgetRule {
        name: "sk-abcdefghijklmnop", max_value: 42, unit: "x", // gmodu:harden-ignore: redaction fixture
        source: "secret", rationale: "leak",
    }
    let miss = budget.report_json(unknown)
    assert json.validate(miss)
    assert str.contains(miss, "\"name\":\"\"")
    assert str.contains(miss, "\"max_value\":-1")
    assert !str.contains(miss, "sk-abcdefghijklmnop") // gmodu:harden-ignore: redaction fixture
}
