//! Offline tests for the fail-closed external integration planning layer.
//! No sockets are opened: all cases exercise pure request/signature planning.

use std.str
use std.enc
use std.json.{JsonDoc, validate as json_valid}
use ai.external_adapter as ax

fn mk_req(adapter: str, method: str, host: str, path: str, body: str, idem: str) -> ax.AdapterRequest {
    ax.AdapterRequest {
        adapter: str.concat(adapter, ""),
        method: str.concat("", method),
        host: str.concat(host, ""),
        path: str.concat(path, ""),
        body: str.concat(body, ""),
        idempotency_key: str.concat(idem, ""),
    }
}

fn s3_req() -> ax.AdapterRequest {
    mk_req(ax.ADAPTER_S3, "GET", "s3.us-east-1.amazonaws.com",
        "/my-bucket/hello world.txt", "", "")
}

fn sig_of(auth: str) -> str {
    let pos = str.find(auth, "Signature=")
    if pos < 0 { return "" }
    str.slice(auth, pos + 10, str.len(auth))
}

test "valid_adapter admits exactly the five declared adapters" {
    assert ax.valid_adapter(ax.ADAPTER_S3)
    assert ax.valid_adapter(ax.ADAPTER_SES)
    assert ax.valid_adapter(ax.ADAPTER_STRIPE)
    assert ax.valid_adapter(ax.ADAPTER_SFTP_FIN)
    assert ax.valid_adapter(ax.ADAPTER_WECHAT)

    assert !ax.valid_adapter("")
    assert !ax.valid_adapter("S3")
    assert !ax.valid_adapter("ftp")
    assert !ax.valid_adapter("s3 ")
    assert !ax.valid_adapter("s3\n")
    assert !ax.valid_adapter("s3/ses")
    assert !ax.valid_adapter("wechat_pay")
}

test "sign_aws_v4 produces exact SigV4 signature and canonical headers" {
    // Independently computed AWS SigV4 reference for 2023-11-14T22:13:20Z.
    let key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    let plan = ax.sign_aws_v4(s3_req(), take str.concat(key, ""),
        "us-east-1", "s3", 1700000000)
    assert plan.ok && str.eq(plan.code, "")
    assert str.eq(plan.method, "GET")
    assert str.eq(plan.path, "/my-bucket/hello%20world.txt")
    assert str.eq(plan.target, "s3://s3.us-east-1.amazonaws.com")
    assert str.eq(plan.body, "")

    assert json_valid(plan.headers_json)
    let doc = JsonDoc.parse(plan.headers_json)
    assert doc.is_valid() && doc.len() == 4
    assert str.eq(doc.get_str("Host"), "s3.us-east-1.amazonaws.com")
    assert str.eq(doc.get_str("X-Amz-Date"), "20231114T221320Z")
    assert str.eq(doc.get_str("X-Amz-Content-Sha256"),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    let auth = doc.get_str("Authorization")
    assert str.starts_with(auth, "AWS4-HMAC-SHA256 Credential=")
    assert str.contains(auth, "/20231114/us-east-1/s3/aws4_request")
    assert str.contains(auth, "SignedHeaders=host;x-amz-content-sha256;x-amz-date")
    let sig = sig_of(auth)
    assert str.len(sig) == 64 && enc.hex_decode_valid(sig)
    assert str.eq(sig, "6d8d24d2b8d4aff3df259b5566605d23d95586e6dc8990d14609c14588e90946")
}

test "sign_aws_v4 is deterministic and sensitive to time, key, scope and body" {
    let key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    let p1 = ax.sign_aws_v4(s3_req(), take str.concat(key, ""), "us-east-1", "s3", 1700000000)
    let p2 = ax.sign_aws_v4(s3_req(), take str.concat(key, ""), "us-east-1", "s3", 1700000000)
    assert p1.ok && p2.ok && str.eq(p1.headers_json, p2.headers_json)

    let p_time = ax.sign_aws_v4(s3_req(), take str.concat(key, ""), "us-east-1", "s3", 1700086400)
    let p_key = ax.sign_aws_v4(s3_req(), take "another-secret-key", "us-east-1", "s3", 1700000000)
    let p_region = ax.sign_aws_v4(s3_req(), take str.concat(key, ""), "eu-west-1", "s3", 1700000000)
    let p_service = ax.sign_aws_v4(s3_req(), take str.concat(key, ""), "us-east-1", "ses", 1700000000)
    assert p_time.ok && p_key.ok && p_region.ok && p_service.ok
    assert !str.eq(sig_of(JsonDoc.parse(p1.headers_json).get_str("Authorization")),
        sig_of(JsonDoc.parse(p_time.headers_json).get_str("Authorization")))
    assert !str.eq(sig_of(JsonDoc.parse(p1.headers_json).get_str("Authorization")),
        sig_of(JsonDoc.parse(p_key.headers_json).get_str("Authorization")))
    assert !str.eq(sig_of(JsonDoc.parse(p1.headers_json).get_str("Authorization")),
        sig_of(JsonDoc.parse(p_region.headers_json).get_str("Authorization")))
    assert !str.eq(sig_of(JsonDoc.parse(p1.headers_json).get_str("Authorization")),
        sig_of(JsonDoc.parse(p_service.headers_json).get_str("Authorization")))

    let body_req = mk_req(ax.ADAPTER_S3, "PUT", "s3.us-east-1.amazonaws.com",
        "/bucket/obj", "payload-v1", "")
    let b1 = ax.sign_aws_v4(body_req, take str.concat(key, ""), "us-east-1", "s3", 1700000000)
    let body_req2 = mk_req(ax.ADAPTER_S3, "PUT", "s3.us-east-1.amazonaws.com",
        "/bucket/obj", "payload-v2", "")
    let b2 = ax.sign_aws_v4(body_req2, take str.concat(key, ""), "us-east-1", "s3", 1700000000)
    assert b1.ok && b2.ok
    assert !str.eq(JsonDoc.parse(b1.headers_json).get_str("X-Amz-Content-Sha256"),
        JsonDoc.parse(b2.headers_json).get_str("X-Amz-Content-Sha256"))
}

test "sign_aws_v4 fails closed on missing key, invalid host, path, method and scope" {
    let key = "test-secret-key"
    let empty_key = ax.sign_aws_v4(s3_req(), take "", "us-east-1", "s3", 1700000000)
    assert !empty_key.ok && str.eq(empty_key.code, ax.CODE_MISSING_SECRET)
    assert str.eq(empty_key.headers_json, "{}") && str.eq(empty_key.body, "")

    var bad_hosts = StrVec.new()
    bad_hosts.push("")
    bad_hosts.push("bad host.example")
    bad_hosts.push("evil.com/path")
    bad_hosts.push("evil.com\\path")
    bad_hosts.push("bad\r\nHost: evil")
    bad_hosts.push(str.repeat("a", 254))
    bad_hosts.push("host.example:0")
    bad_hosts.push("host.example:99999")
    var i: i64 = 0
    while i < bad_hosts.len() {
        let r = mk_req(ax.ADAPTER_S3, "GET", bad_hosts.get(i), "/bucket/key", "", "")
        let p = ax.sign_aws_v4(r, take str.concat(key, ""), "us-east-1", "s3", 1700000000)
        assert !p.ok && str.eq(p.code, ax.CODE_INVALID_HOST)
        i += 1
    }
    let port_ok = mk_req(ax.ADAPTER_S3, "GET", "s3.example.com:8443", "/bucket/key", "", "")
    assert ax.sign_aws_v4(port_ok, take str.concat(key, ""), "us-east-1", "s3", 1700000000).ok

    var bad_paths = StrVec.new()
    bad_paths.push("")
    bad_paths.push("relative/path")
    bad_paths.push("/bucket?query=1")
    bad_paths.push("/bucket#frag")
    bad_paths.push("/bucket%20name")
    bad_paths.push("/bucket\r\nheader")
    i = 0
    while i < bad_paths.len() {
        let r = mk_req(ax.ADAPTER_S3, "GET", "s3.example.com", bad_paths.get(i), "", "")
        let p = ax.sign_aws_v4(r, take str.concat(key, ""), "us-east-1", "s3", 1700000000)
        assert !p.ok && str.eq(p.code, ax.CODE_INVALID_PATH)
        i += 1
    }

    var bad_methods = StrVec.new()
    bad_methods.push("")
    bad_methods.push("DELETE")
    bad_methods.push("PATCH")
    bad_methods.push("get")
    i = 0
    while i < bad_methods.len() {
        let r = mk_req(ax.ADAPTER_S3, bad_methods.get(i), "s3.example.com", "/k", "", "")
        let p = ax.sign_aws_v4(r, take str.concat(key, ""), "us-east-1", "s3", 1700000000)
        assert !p.ok && str.eq(p.code, ax.CODE_INVALID_METHOD)
        i += 1
    }

    let bad_region = ax.sign_aws_v4(s3_req(), take str.concat(key, ""), "US-EAST-1", "s3", 1700000000)
    assert !bad_region.ok && str.eq(bad_region.code, ax.CODE_INVALID_REGION)
    let bad_service = ax.sign_aws_v4(s3_req(), take str.concat(key, ""), "us-east-1", "bad service", 1700000000)
    assert !bad_service.ok && str.eq(bad_service.code, ax.CODE_INVALID_SERVICE)
    let bad_time = ax.sign_aws_v4(s3_req(), take str.concat(key, ""), "us-east-1", "s3", -1)
    assert !bad_time.ok && str.eq(bad_time.code, ax.CODE_INVALID_TIME)
}

test "sign_webhook verifies HMAC in constant time and rejects tampering" {
    let secret = "whsec-TestKey-123"
    let body = "{\"event\":\"invoice.paid\",\"amount\":4200}"
    let expected = "e800ea66fbbc5d2bb9dabc9ae8d29e577d13b057505507387f99b52ac51c5fa2"
    assert ax.sign_webhook(body, take str.concat(secret, ""), expected)
    assert ax.sign_webhook(body, take str.concat(secret, ""), "sha256=" + expected)

    assert !ax.sign_webhook(body + " ", take str.concat(secret, ""), expected)
    assert !ax.sign_webhook(body, take "wrong-secret", expected)
    assert !ax.sign_webhook(body, take "", expected)
    assert !ax.sign_webhook(body, take str.concat(secret, ""), "")
    assert !ax.sign_webhook(body, take str.concat(secret, ""), "sha256=")
    assert !ax.sign_webhook(body, take str.concat(secret, ""), "abcd")
    var tampered = expected
    // Flip one hex character at the end (no early exit during comparison).
    tampered = str.slice(tampered, 0, 63) + "f"
    if str.slice(expected, 63, 64) == "f" { tampered = str.slice(expected, 0, 63) + "0" }
    assert !ax.sign_webhook(body, take str.concat(secret, ""), tampered)
}

test "build_plan dispatches s3 and ses to SigV4 with distinct service scopes" {
    let key = "test-aws-secret-key"
    let s3 = ax.build_plan(s3_req(), take str.concat(key, ""), "us-east-1", 1700000000)
    let ses_req = mk_req(ax.ADAPTER_SES, "POST", "email.us-east-1.amazonaws.com",
        "/v2/email/outbound-emails", "{\"Subject\":\"hi\"}", "")
    let ses = ax.build_plan(ses_req, take str.concat(key, ""), "us-east-1", 1700000000)
    assert s3.ok && ses.ok
    assert str.eq(s3.code, "") && str.eq(ses.code, "")
    assert str.contains(JsonDoc.parse(s3.headers_json).get_str("Authorization"),
        "/20231114/us-east-1/s3/aws4_request")
    assert str.contains(JsonDoc.parse(ses.headers_json).get_str("Authorization"),
        "/20231114/us-east-1/ses/aws4_request")
    assert str.eq(s3.target, "s3://s3.us-east-1.amazonaws.com")
    assert str.eq(ses.target, "ses://email.us-east-1.amazonaws.com")
}

test "build_plan produces bearer/HMAC plans for stripe and wechat with ident checks" {
    let key = "sk-live-TESTSECRET-987654"
    let stripe_req = mk_req(ax.ADAPTER_STRIPE, "POST", "api.stripe.com",
        "/v1/charges", "{\"amount\":100}", "idem-charge-001")
    let st = ax.build_plan(stripe_req, take str.concat(key, ""), "", 1700000000)
    assert st.ok && str.eq(st.code, "") && str.eq(st.method, "POST")
    assert str.eq(st.target, "stripe://api.stripe.com")
    let sd = JsonDoc.parse(st.headers_json)
    assert sd.is_valid() && sd.len() == 5
    assert str.eq(sd.get_str("Authorization"), "Bearer " + key)
    assert str.starts_with(sd.get_str("X-Stripe-Signature"), "sha256=")
    assert enc.hex_decode_valid(str.slice(sd.get_str("X-Stripe-Signature"), 7,
        str.len(sd.get_str("X-Stripe-Signature"))))
    assert str.eq(sd.get_str("Idempotency-Key"), "idem-charge-001")

    let wx_req = mk_req(ax.ADAPTER_WECHAT, "POST", "qyapi.weixin.qq.com",
        "/cgi-bin/message/send", "{\"msgtype\":\"text\"}", "")
    let wx = ax.build_plan(wx_req, take str.concat(key, ""), "", 1700000000)
    assert wx.ok && str.eq(wx.code, "")
    let wd = JsonDoc.parse(wx.headers_json)
    assert wd.is_valid() && wd.len() == 4
    assert str.eq(wd.get_str("Authorization"), "Bearer " + key)
    assert str.starts_with(wd.get_str("X-Wechat-Signature"), "sha256=")
    assert !wd.has_key("Idempotency-Key")

    let bad_idem = mk_req(ax.ADAPTER_STRIPE, "POST", "api.stripe.com",
        "/v1/charges", "{}", "bad ident\r\nX-Evil: 1")
    let denied = ax.build_plan(bad_idem, take str.concat(key, ""), "", 1700000000)
    assert !denied.ok && str.eq(denied.code, ax.CODE_INVALID_IDEMPOTENCY)
    assert str.eq(denied.body, "")

    let no_secret = mk_req(ax.ADAPTER_WECHAT, "POST", "qyapi.weixin.qq.com", "/cgi-bin/send", "{}", "")
    let denied2 = ax.build_plan(no_secret, take "", "", 1700000000)
    assert !denied2.ok && str.eq(denied2.code, ax.CODE_MISSING_SECRET)
}

test "build_plan rejects sftp_fin transport and unknown adapters" {
    let fin = mk_req(ax.ADAPTER_SFTP_FIN, "POST", "sftp.fin.example.com",
        "/settlement.csv", "secret-payload", "")
    let p = ax.build_plan(fin, take "any-secret", "us-east-1", 1700000000)
    assert !p.ok && str.eq(p.code, ax.CODE_UNSUPPORTED_TRANSPORT)
    assert str.eq(p.body, "") && str.eq(p.headers_json, "{}")

    let unknown = mk_req("smtp", "POST", "mail.example.com", "/send", "{}", "")
    let q = ax.build_plan(unknown, take "any-secret", "us-east-1", 1700000000)
    assert !q.ok && str.eq(q.code, ax.CODE_INVALID_ADAPTER)
}

test "report_json emits valid redacted metadata without secrets or signatures" {
    let key = "SUPERSECRET-AWS-KEY-0123456789"
    let body = "SENSITIVE-PAYLOAD-DO-NOT-LEAK"
    let req = mk_req(ax.ADAPTER_S3, "PUT", "s3.example.com", "/bucket/doc", body, "")
    let plan = ax.build_plan(req, take str.concat(key, ""), "us-east-1", 1700000000)
    assert plan.ok
    let rep = ax.report_json(plan)
    assert json_valid(rep)
    let doc = JsonDoc.parse(rep)
    assert doc.is_valid()
    assert doc.get_bool("ok")
    assert str.eq(doc.get_str("adapter"), "s3")
    assert str.eq(doc.get_str("method"), "PUT")
    assert str.eq(doc.get_str("target"), "s3://s3.example.com")
    assert str.eq(doc.get_str("path"), "/bucket/doc")
    assert str.eq(doc.get_str("code"), "")
    assert doc.get_i64("header_count") == 4
    assert doc.get_i64("body_bytes") == str.len(body)

    assert !str.contains(rep, key)
    assert !str.contains(rep, "SUPERSECRET")
    assert !str.contains(rep, body)
    assert !str.contains(rep, "SENSITIVE")
    assert !str.contains(rep, "Authorization")
    assert !str.contains(rep, "Signature=")
    assert !str.contains(rep, "AWS4-HMAC-SHA256")

    let fin = mk_req(ax.ADAPTER_SFTP_FIN, "POST", "sftp.example.com", "/fin", "secret", "")
    let denied = ax.build_plan(fin, take key, "us-east-1", 1700000000)
    let rep2 = ax.report_json(denied)
    assert json_valid(rep2)
    let d2 = JsonDoc.parse(rep2)
    assert !d2.get_bool("ok") && str.eq(d2.get_str("code"), ax.CODE_UNSUPPORTED_TRANSPORT)
    assert d2.get_i64("header_count") == 0 && d2.get_i64("body_bytes") == 0
    assert !str.contains(rep2, "secret")
}
