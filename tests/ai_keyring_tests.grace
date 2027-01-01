// Versioned key ring: add, rotate, revoke, window/expiry checks and HS256 verification.

use std.str
use std.enc
use std.json.{JsonBuilder, validate}
use ai.keyring

test "add rejects empty kid/secret and duplicate kid" {
    var ring = keyring.KeyRing.new()
    assert !ring.add("", "sec-v1", true, 0, 0)
    assert !ring.add("k1", "", true, 0, 0)
    assert ring.add("k1", "sec-v1", true, 0, 0)
    assert !ring.add("k1", "sec-v2", false, 0, 0)
    assert ring.keys.len() == 1
    assert ring.rejected == 3
    assert str.eq(ring.active(), "k1|sec-v1")
    assert str.eq(ring.resolve("k1", 100), "sec-v1")
    assert str.eq(ring.resolve("", 100), "")

    let st = ring.stats_json()
    assert validate(st)
    assert str.contains(st, "\"keys\":1")
    assert str.contains(st, "\"active_keys\":1")
    assert str.contains(st, "\"active_kid\":\"k1\"")
    assert str.contains(st, "\"rejected\":3")
    assert !str.contains(st, "sec-v1")
}

test "rotate promotes new key and keeps old key verification window" {
    var ring = keyring.KeyRing.new()
    assert ring.add("k1", "sec-v1", true, 0, 0)
    let tok1 = keyring.sign_hs256("sec-v1", "k1", "u-1", "web", 10000, 1000)
    assert keyring.verify_hs256(tok1, ring, "web", 1001)

    assert ring.rotate("k2", "sec-v2", 2000)
    assert str.eq(ring.active(), "k2|sec-v2")
    assert str.eq(ring.active_kid, "k2")
    assert ring.keys.len() == 2
    assert !ring.keys[0].active
    assert ring.keys[0].not_after == 5600
    assert str.eq(ring.resolve("k1", 2500), "sec-v1")
    assert keyring.verify_hs256(tok1, ring, "web", 2500)

    let tok2 = keyring.sign_hs256("sec-v2", "k2", "u-2", "web", 3600, 2000)
    assert keyring.verify_hs256(tok2, ring, "web", 2001)

    // Old key's rotated grace window ends although tok1 itself is not expired.
    assert str.eq(ring.resolve("k1", 5600), "")
    assert !keyring.verify_hs256(tok1, ring, "web", 5600)
    assert !ring.rotate("k2", "sec-v3", 2500)
    assert ring.rejected == 1
}

test "revoke immediately blocks retired and active keys" {
    var ring = keyring.KeyRing.new()
    assert ring.add("k1", "sec-v1", true, 0, 0)
    assert ring.rotate("k2", "sec-v2", 1000)
    let tok1 = keyring.sign_hs256("sec-v1", "k1", "u-1", "web", 3600, 1000)
    let tok2 = keyring.sign_hs256("sec-v2", "k2", "u-2", "web", 3600, 1000)
    assert keyring.verify_hs256(tok1, ring, "web", 1001)
    assert keyring.verify_hs256(tok2, ring, "web", 1001)

    assert ring.revoke("k1")
    assert str.eq(ring.resolve("k1", 1001), "")
    assert !keyring.verify_hs256(tok1, ring, "web", 1001)
    assert keyring.verify_hs256(tok2, ring, "web", 1001)
    assert !ring.revoke("ghost")

    assert ring.revoke("k2")
    assert str.eq(ring.active(), "")
    assert str.eq(ring.active_kid, "")
    assert str.eq(ring.resolve("k2", 1001), "")
    assert !keyring.verify_hs256(tok2, ring, "web", 1001)
    assert ring.rejected == 1
}

test "expired key windows and expired tokens are rejected" {
    var ring = keyring.KeyRing.new()
    assert ring.add("live", "sec-live", true, 0, 0)
    assert ring.add("window", "sec-window", false, 100, 500)
    assert str.eq(ring.resolve("window", 99), "")
    assert str.eq(ring.resolve("window", 100), "sec-window")
    assert str.eq(ring.resolve("window", 499), "sec-window")
    assert str.eq(ring.resolve("window", 500), "")

    let windowed = keyring.sign_hs256("sec-window", "window", "u", "web", 1000, 100)
    assert keyring.verify_hs256(windowed, ring, "web", 200)
    assert !keyring.verify_hs256(windowed, ring, "web", 600)

    let short = keyring.sign_hs256("sec-live", "live", "u", "web", 60, 1000)
    assert keyring.verify_hs256(short, ring, "web", 1001)
    assert !keyring.verify_hs256(short, ring, "web", 1060)

    assert ring.add("bounded", "sec-bounded", true, 0, 2000)
    assert str.eq(ring.active(), "bounded|sec-bounded")
    assert str.eq(ring.resolve("bounded", 1999), "sec-bounded")
    assert str.eq(ring.resolve("bounded", 2000), "")
}

test "unknown kid, audience mismatch, wrong alg and bad signature fail" {
    var ring = keyring.KeyRing.new()
    assert ring.add("k1", "sec-v1", true, 0, 0)
    let tok = keyring.sign_hs256("sec-v1", "k1", "u-1", "web", 3600, 1000)
    assert keyring.verify_hs256(tok, ring, "web", 1001)
    assert !keyring.verify_hs256(tok, ring, "admin", 1001)

    let unknown = keyring.sign_hs256("sec-v1", "k9", "u-1", "web", 3600, 1000)
    assert !keyring.verify_hs256(unknown, ring, "web", 1001)

    let parts = str.split(tok, ".")
    let bad_sig = parts.get(0) + "." + parts.get(1) + ".AAAA"
    assert !keyring.verify_hs256(bad_sig, ring, "web", 1001)

    var hb = JsonBuilder.new()
    hb.begin_obj()
    hb.kv_str("alg", "none")
    hb.kv_str("kid", "k1")
    hb.end_obj()
    let bad_alg = enc.base64url_encode_str(hb.finish()) + "." + parts.get(1) + "." + parts.get(2)
    assert !keyring.verify_hs256(bad_alg, ring, "web", 1001)
    assert !keyring.verify_hs256("not.a.jwt", ring, "web", 1001)
    assert !keyring.verify_hs256("garbage", ring, "web", 1001)
}

test "stats_json reflects rotations and revocations without exposing secrets" {
    var ring = keyring.KeyRing.new()
    assert ring.add("k1", "sec-v1", true, 0, 0)
    assert ring.rotate("k2", "sec-v2", 1000)
    assert ring.revoke("k1")
    let st = ring.stats_json()
    assert validate(st)
    assert str.contains(st, "\"keys\":2")
    assert str.contains(st, "\"active_keys\":1")
    assert str.contains(st, "\"active_kid\":\"k2\"")
    assert str.contains(st, "\"rejected\":0")
    assert !str.contains(st, "sec-v1")
    assert !str.contains(st, "sec-v2")
}
