// Fail-closed AI guard, redacted audit journal and deterministic EvalSuite.

use std.str
use ai.guard
use ai.audit
use ai.evalsuite

fn sample_proposal(risk: str) -> guard.Proposal {
    guard.Proposal.new("p-1", "orders.cancel", risk, "orders/1", "{}")
}

test "guard fails closed on unknown tools and unknown risk" {
    var g = guard.Guard.new(guard.MODE_ENFORCE)
    g.allow_tool("orders.cancel")
    let unknown = guard.Proposal.new("p-x", "shell.exec", guard.RISK_READ, "", "")
    let d1 = g.evaluate(unknown, 100)
    assert !d1.allow
    assert str.eq(d1.code, "ai_denied")

    let d2 = g.evaluate(sample_proposal("mystery"), 100)
    assert !d2.allow
    assert str.eq(d2.code, "ai_denied")

    var bad = guard.Guard.new("bogus")
    bad.allow_tool("orders.cancel")
    assert !bad.evaluate(sample_proposal(guard.RISK_READ), 100).allow
}

test "guard enforces approval and shadow mode for mutating actions" {
    var g = guard.Guard.new(guard.MODE_ENFORCE)
    g.allow_tool("orders.cancel")
    assert g.evaluate(sample_proposal(guard.RISK_READ), 100).allow
    assert !g.evaluate(sample_proposal(guard.RISK_DESTRUCTIVE), 100).allow

    g.grant("p-1", 200)
    assert g.evaluate(sample_proposal(guard.RISK_DESTRUCTIVE), 100).allow
    assert !g.evaluate(sample_proposal(guard.RISK_DESTRUCTIVE), 300).allow
    g.revoke("p-1")
    assert !g.evaluate(sample_proposal(guard.RISK_WRITE), 100).allow

    var sh = guard.Guard.new(guard.MODE_SHADOW)
    sh.allow_tool("orders.cancel")
    let sd = sh.evaluate(sample_proposal(guard.RISK_WRITE), 100)
    assert !sd.allow && sd.shadow
    assert str.eq(sd.code, "ai_shadow_would_execute")
    assert str.contains(sh.stats_json(), "\"shadowed\":1")
}

test "audit log redacts secrets and refuses overflow" {
    assert str.eq(
        audit.redact("Bearer tok12345 sk-liveABCDEFGHIJKLMNOP password=hunter2"), // gmodu:harden-ignore: redaction test fixture
        "[REDACTED] [REDACTED] password=[REDACTED]",
    )
    var log = audit.AuditLog.new(1)
    assert log.append(audit.AuditEntry.new(100, "agent", "orders.cancel", "shadow", "Bearer secret123"))
    assert !log.append(audit.AuditEntry.new(101, "agent", "orders.cancel", "deny", "orders/2"))
    assert log.dropped == 1
    assert !str.contains(log.to_jsonl(), "secret123")
    assert str.contains(log.to_jsonl(), "[REDACTED]")
}

test "eval suite replays JSONL traces and diffs shadow -> enforce" {
    let line1 = "{\"name\":\"p1\",\"tool\":\"orders.cancel\",\"risk\":\"destructive\",\"target\":\"orders/1\",\"args\":\"{}\",\"approved\":false,\"expect\":\"shadow\"}"
    let line2 = "{\"name\":\"p2\",\"tool\":\"orders.cancel\",\"risk\":\"read\",\"target\":\"orders/1\",\"args\":\"{}\",\"approved\":false,\"expect\":\"allow\"}"
    let trace = line1 + "\n" + line2
    var tools = StrVec.new()
    tools.push("orders.cancel")
    assert str.contains(evalsuite.replay_trace(trace, guard.MODE_SHADOW, tools, 1000), "\"failed\":0")
    assert str.contains(evalsuite.policy_diff(trace, guard.MODE_SHADOW, guard.MODE_ENFORCE, tools, 1000), "\"escalated\":1")
}
