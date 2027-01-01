//! Regression tests for the HTTP timeout budget and the startup secret gate.

use std.str
use api.timeout
use core.secret

test "three phase timeout budgets enforce strict overrun" {
    var b = timeout.TimeoutBudget.new(2000, 5000, 10000, 65536)
    assert b.check_phase(timeout.PHASE_HEADER, 0)
    assert b.check_phase(timeout.PHASE_HEADER, 2000)
    assert !b.check_phase(timeout.PHASE_HEADER, 2001)
    assert b.check_phase(timeout.PHASE_READ, 5000)
    assert !b.check_phase(timeout.PHASE_READ, 5001)
    assert b.check_phase(timeout.PHASE_IDLE, 10000)
    assert !b.check_phase(timeout.PHASE_IDLE, 10001)
    assert b.rejected == 3
    assert b.check_phase("unknown", 999999)
    assert b.rejected == 3
}

test "non-positive phase budgets disable deadline checks" {
    var b = timeout.TimeoutBudget.new(0, -1, 0, -1)
    assert b.check_phase(timeout.PHASE_HEADER, 1000000)
    assert b.check_phase(timeout.PHASE_READ, 1000000)
    assert b.check_phase(timeout.PHASE_IDLE, 1000000)
    assert b.check_body(100000000)
    assert b.rejected == 0
}

test "body ceiling and rejected counter accumulate across checks" {
    var b = timeout.TimeoutBudget.new(2000, 5000, 10000, 1024)
    assert b.check_body(0)
    assert b.check_body(1024)
    assert !b.check_body(1025)
    assert !b.check_phase(timeout.PHASE_HEADER, 2001)
    assert !b.check_body(4096)
    assert b.rejected == 3
    assert b.check_body(512)
    assert b.rejected == 3
}

test "header_value and stats_json expose the budget contract" {
    let b = timeout.TimeoutBudget.new(2000, 5000, 10000, 65536)
    assert str.eq(b.header_value(), "header=2000;read=5000;idle=10000;body=65536")
    let s = b.stats_json()
    assert str.contains(s, "\"header_ms\":2000")
    assert str.contains(s, "\"read_ms\":5000")
    assert str.contains(s, "\"idle_ms\":10000")
    assert str.contains(s, "\"max_body_bytes\":65536")
    assert str.contains(s, "\"rejected\":0")
    assert str.contains(s, "header=2000;read=5000;idle=10000;body=65536")
}

test "secret gate rejects empty default and short secrets" {
    assert str.eq(secret.secret_error("", 32), "secret_missing")
    assert !secret.validate_secret("", 32)
    assert str.eq(secret.secret_error(secret.DEFAULT_DEV_SECRET, 32), "secret_default_dev")
    assert !secret.validate_secret(secret.DEFAULT_DEV_SECRET, 32)
    assert str.eq(secret.secret_error(r"aB3$x9", 32), "secret_too_short")
    assert !secret.validate_secret(r"aB3$x9", 32)
}

test "secret gate rejects repeated characters and common weak strings" {
    assert str.eq(secret.secret_error(str.repeat("a", 40), 32), "secret_low_entropy")
    assert !secret.validate_secret(str.repeat("Q", 32), 32)
    assert !secret.validate_secret("MyPasswordIsLongEnough2026!!", 32)
    assert !secret.validate_secret("SuperSecretKeyValue987654321!!", 32)
    assert !secret.validate_secret("12345678901234567890123456789012", 32)
    assert !secret.validate_secret("abcdefghijklmnopqrstuvwxyz123456", 32)
}

test "secret gate accepts high entropy mixed 32+ char secrets" {
    let strong = r"K7#mQ2!vR9$zT4%wN8&pL3^jH6*bF1@Q4"
    assert str.len(strong) >= 32
    assert str.eq(secret.secret_error(strong, 32), "")
    assert secret.validate_secret(strong, 32)
    let strong2 = r"Xq9$Tw3!Mn7@Kp2#Lr8%Vb5&Zc4^Jf6W"
    assert secret.validate_secret(strong2, 32)
}
