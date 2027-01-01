//! Regression tests for the local env/sealed KMS provider abstraction.

use std.str
use std.json.{validate}
use core.secret
use ai.kms
use ai.keyring

const S1: str = r"K7#mQ2!vR9$zT4%wN8&pL3^jH6*bF1@Q4"
const S2: str = r"Xq9$Tw3!Mn7@Kp2#Lr8%Vb5&Zc4^Jf6W"
const S3: str = r"N4@bV8!qC2%mD6^zE9&fG3*hJ5$tK7+pL1"

test "env entries parse prefix kid secret and pick first valid as active" {
    var entries = StrVec.new()
    entries.push("PATH=/usr/bin")
    entries.push("GMODU_KMS_k1=" + S1)
    entries.push("GMODU_KMS_k2=" + S2)
    let p = kms.from_env_entries(entries, "GMODU_KMS_")
    assert str.eq(p.kind, kms.PROVIDER_ENV)
    assert str.eq(p.source, "GMODU_KMS_")
    assert str.eq(p.active_kid, "k1")
    assert p.loaded == 2
    assert p.rejected == 0
    assert str.eq(kms.resolve(p, "k1"), S1)
    assert str.eq(kms.resolve(p, "k2"), S2)
    assert str.eq(kms.active(p), "k1|" + S1)
}

test "sealed manifest parses kid pipe secret and ignores comments and blanks" {
    let manifest = r#"# local sealed manifest
GMODU_SEALED_KEY_1|K7#mQ2!vR9$zT4%wN8&pL3^jH6*bF1@Q4

  # indented comment
rotated-key_2|Xq9$Tw3!Mn7@Kp2#Lr8%Vb5&Zc4^Jf6W
"#
    let p = kms.from_sealed_manifest(manifest)
    assert str.eq(p.kind, kms.PROVIDER_SEALED)
    assert !str.contains(p.source, "K7#mQ2")
    assert str.eq(p.active_kid, "GMODU_SEALED_KEY_1")
    assert p.loaded == 2
    assert p.rejected == 0
    assert str.eq(kms.resolve(p, "GMODU_SEALED_KEY_1"), S1)
    assert str.eq(kms.resolve(p, "rotated-key_2"), S2)
    assert str.eq(kms.active(p), "GMODU_SEALED_KEY_1|" + S1)
}

test "weak short and duplicate secrets are rejected" {
    var entries = StrVec.new()
    entries.push("GMODU_KMS_good=" + S1)
    entries.push(r"GMODU_KMS_short=aB3$x9")
    entries.push("GMODU_KMS_weak=" + str.repeat("a", 40))
    entries.push("GMODU_KMS_default=" + secret.DEFAULT_DEV_SECRET)
    entries.push("GMODU_KMS_good=" + S2)
    entries.push("GMODU_KMS_broken")
    let p = kms.from_env_entries(entries, "GMODU_KMS_")
    assert p.loaded == 1
    assert p.rejected == 5
    assert str.eq(p.active_kid, "good")
    assert str.eq(kms.resolve(p, "good"), S1)
    assert str.eq(kms.resolve(p, "short"), "")
    assert str.eq(kms.resolve(p, "weak"), "")
    assert str.eq(kms.resolve(p, "default"), "")
}

test "kid whitelist and unknown kid resolution fail closed" {
    assert str.eq(kms.ERR_UNKNOWN_KID, "kms_unknown_kid")
    assert str.eq(kms.ERR_WEAK_SECRET, "kms_weak_secret")
    let manifest = "bad kid|" + S1 + "\n" + "bad/kid|" + S2 + "\n" + "|" + S3 + "\n"
    let p = kms.from_sealed_manifest(manifest)
    assert p.loaded == 0
    assert p.rejected == 3
    assert str.eq(p.active_kid, "")
    assert str.eq(kms.active(p), "")
    assert str.eq(kms.resolve(p, "bad kid"), "")
    assert str.eq(kms.resolve(p, "bad/kid"), "")
    assert str.eq(kms.resolve(p, ""), "")
    assert str.eq(kms.resolve(p, "ghost_kid"), "")

    var entries = StrVec.new()
    entries.push("GMODU_KMS_ok=" + S3)
    let env = kms.from_env_entries(entries, "GMODU_KMS_")
    assert str.eq(kms.resolve(env, "ghost_kid"), "")
}

test "stats_json exposes only metadata and never plaintext secrets" {
    var entries = StrVec.new()
    entries.push("GMODU_KMS_primary=" + S1)
    entries.push("GMODU_KMS_bad=short")
    let p = kms.from_env_entries(entries, "GMODU_KMS_")
    let s = kms.stats_json(p)
    assert validate(s)
    assert str.contains(s, "\"kind\":\"env\"")
    assert str.contains(s, "\"source\":\"GMODU_KMS_\"")
    assert str.contains(s, "\"active_kid\":\"primary\"")
    assert str.contains(s, "\"loaded\":1")
    assert str.contains(s, "\"rejected\":1")
    assert !str.contains(s, S1)
    assert !str.contains(s, "K7#mQ2")
    assert !str.contains(s, "short")

    let m = kms.from_sealed_manifest("sealed-v1|" + S3)
    let ms = kms.stats_json(m)
    assert validate(ms)
    assert str.contains(ms, "\"kind\":\"sealed\"")
    assert str.contains(ms, "\"active_kid\":\"sealed-v1\"")
    assert str.contains(ms, "\"loaded\":1")
    assert !str.contains(ms, S3)
    assert !str.contains(ms, "N4@bV8")

    // active() output is directly usable for ai.keyring rotation.
    let pair = kms.active(m)
    assert str.eq(pair, "sealed-v1|" + S3)
    var ring = keyring.KeyRing.new()
    assert ring.add("sealed-v1", S3, true, 0, 0)
    assert str.eq(ring.active(), pair)
}
