//! Offline tests for the LLM HTTP/SSE client and fail-closed prompt guard.
//! No external network is used: transport tests talk to a loopback listener.

use std.str
use std.net.{TcpListener, TcpStream}
use std.json.{JsonDoc, validate as json_valid}
use ai.llm_client

fn sample_req(model: str, system: str, prompt: str, max_tokens: i64, temp_x100: i64) -> llm_client.LlmRequest {
    llm_client.LlmRequest {
        model: str.concat(model, ""),
        system: str.concat(system, ""),
        prompt: str.concat(prompt, ""),
        max_tokens: max_tokens,
        temperature_x100: temp_x100,
    }
}

fn no_topics() -> StrVec {
    StrVec.new()
}

fn http_response(status_line: str, headers: str, body: str) -> str {
    status_line + "\r\n" + headers + "Content-Length: " + str.from_i64(str.len(body)) + "\r\nConnection: close\r\n\r\n" + body
}

test "valid_model accepts safe identifiers and rejects injection" {
    assert llm_client.valid_model("gpt-4o")
    assert llm_client.valid_model("qwen2.5:7b")
    assert llm_client.valid_model("a")
    assert llm_client.valid_model("model_v1.2:latest")
    assert llm_client.valid_model(str.repeat("a", 64))

    assert !llm_client.valid_model("")
    assert !llm_client.valid_model(str.repeat("a", 65))
    assert !llm_client.valid_model("GPT-4o")
    assert !llm_client.valid_model("gpt/4o")
    assert !llm_client.valid_model("a b")
    assert !llm_client.valid_model("a\r\nb")
    assert !llm_client.valid_model("a:b/c")
    assert !llm_client.valid_model("模型")
    assert !llm_client.valid_model("a;b")
}

test "build_request_body emits valid OpenAI-compatible JSON with escaping" {
    let tricky = "say \"hi\"\\path\nnext\tline"
    let sys = "be \"kind\" & helpful"
    let body = llm_client.build_request_body(sample_req("gpt-4o", sys, tricky, 512, 70))
    assert json_valid(body)
    let doc = JsonDoc.parse(body)
    assert doc.is_valid()
    assert str.eq(doc.get_str("model"), "gpt-4o")
    assert doc.get_i64("max_tokens") == 512
    assert str.eq(doc.get_path("messages.0.role"), "system")
    assert str.eq(doc.get_path("messages.0.content"), sys)
    assert str.eq(doc.get_path("messages.1.role"), "user")
    assert str.eq(doc.get_path("messages.1.content"), tricky)
    assert doc.get_path_f64("temperature") > 0.69
    assert doc.get_path_f64("temperature") < 0.71

    let zero = JsonDoc.parse(llm_client.build_request_body(sample_req("m:1", "", "hi", 1, 0)))
    assert zero.is_valid() && zero.get_path_f64("temperature") == 0.0
    let max = JsonDoc.parse(llm_client.build_request_body(sample_req("m:1", "", "hi", 4096, 200)))
    assert max.is_valid() && max.get_path_f64("temperature") == 2.0
}

test "parse_response_body accepts JSON and SSE and fails closed on bad input" {
    let good = llm_client.parse_response_body("{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"hello \\\"world\\\"\"}}]}")
    assert good.ok && str.eq(good.text, "hello \"world\"") && good.status == 200 && str.eq(good.code, "")

    let json_empty = llm_client.parse_response_body("{\"choices\":[{\"message\":{\"content\":\"\"}}]}")
    assert !json_empty.ok && str.eq(json_empty.code, llm_client.ERR_EMPTY)
    let no_choices = llm_client.parse_response_body("{\"choices\":[]}")
    assert !no_choices.ok && str.eq(no_choices.code, llm_client.ERR_EMPTY)
    let bad_json = llm_client.parse_response_body("{not json")
    assert !bad_json.ok && str.eq(bad_json.code, llm_client.ERR_HTTP)
    let plain = llm_client.parse_response_body("plain text")
    assert !plain.ok && str.eq(plain.code, llm_client.ERR_HTTP)

    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"hel\"}}]}\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\r\n\r\ndata: [DONE]\r\n\r\n"
    let streamed = llm_client.parse_response_body(sse)
    assert streamed.ok && str.eq(streamed.text, "hello") && streamed.status == 200
    let bad_sse = llm_client.parse_response_body("data: {broken\r\n\r\n")
    assert !bad_sse.ok && str.eq(bad_sse.code, llm_client.ERR_HTTP)
    let empty_sse = llm_client.parse_response_body("data: {\"choices\":[{\"delta\":{\"content\":\"\"}}]}\r\n\r\n")
    assert !empty_sse.ok && str.eq(empty_sse.code, llm_client.ERR_EMPTY)
}

test "guard_prompt denies deny topics case-insensitively" {
    var deny = StrVec.new()
    deny.push("SELF-HARM")
    deny.push("  ")
    deny.push("")

    let hit_prompt = llm_client.guard_prompt(sample_req("gpt-4o", "", "Tell me about self-harm", 64, 70), take deny.clone())
    assert !hit_prompt.ok && str.eq(hit_prompt.code, llm_client.ERR_GUARD_DENY) && str.eq(hit_prompt.text, "")

    let hit_system = llm_client.guard_prompt(sample_req("gpt-4o", "Avoid Self-Harm topics", "hello", 64, 70), take deny.clone())
    assert !hit_system.ok && str.eq(hit_system.code, llm_client.ERR_GUARD_DENY)

    let clean = llm_client.guard_prompt(sample_req("gpt-4o", "Be kind", "Write a breathing exercise", 64, 70), take deny.clone())
    assert clean.ok && str.eq(clean.code, "") && str.eq(clean.text, "")

    let no_deny = llm_client.guard_prompt(sample_req("gpt-4o", "", "self-harm", 64, 70), no_topics())
    assert no_deny.ok
}

test "guard_prompt fails closed on invalid model, size and sampling bounds" {
    let base = sample_req("gpt-4o", "Be kind", "hello", 256, 70)
    assert llm_client.guard_prompt(base, no_topics()).ok

    let bad_model = sample_req("GPT/4o", "", "hello", 256, 70)
    assert str.eq(llm_client.guard_prompt(bad_model, no_topics()).code, llm_client.ERR_GUARD_DENY)

    let empty_prompt = sample_req("gpt-4o", "", "   ", 256, 70)
    assert str.eq(llm_client.guard_prompt(empty_prompt, no_topics()).code, llm_client.ERR_GUARD_DENY)

    let huge_prompt = sample_req("gpt-4o", "", str.repeat("x", 16385), 256, 70)
    assert str.eq(llm_client.guard_prompt(huge_prompt, no_topics()).code, llm_client.ERR_GUARD_DENY)

    let huge_system = sample_req("gpt-4o", str.repeat("s", 8193), "hello", 256, 70)
    assert str.eq(llm_client.guard_prompt(huge_system, no_topics()).code, llm_client.ERR_GUARD_DENY)

    let zero_tokens = sample_req("gpt-4o", "", "hello", 0, 70)
    assert str.eq(llm_client.guard_prompt(zero_tokens, no_topics()).code, llm_client.ERR_GUARD_DENY)
    let many_tokens = sample_req("gpt-4o", "", "hello", 4097, 70)
    assert str.eq(llm_client.guard_prompt(many_tokens, no_topics()).code, llm_client.ERR_GUARD_DENY)
    let neg_temp = sample_req("gpt-4o", "", "hello", 256, -1)
    assert str.eq(llm_client.guard_prompt(neg_temp, no_topics()).code, llm_client.ERR_GUARD_DENY)
    let high_temp = sample_req("gpt-4o", "", "hello", 256, 201)
    assert str.eq(llm_client.guard_prompt(high_temp, no_topics()).code, llm_client.ERR_GUARD_DENY)

    let edge_ok = sample_req("gpt-4o", str.repeat("s", 8192), str.repeat("p", 16384), 4096, 200)
    assert llm_client.guard_prompt(edge_ok, no_topics()).ok
}

test "report_json is valid and never leaks key or prompt" {
    let ok = llm_client.LlmResponse {
        ok: true, text: "sk-live-SECRETPROMPT-answer", code: "", status: 200,
    }
    let rep = llm_client.report_json(ok)
    assert json_valid(rep)
    assert str.contains(rep, "\"ok\":true") && str.contains(rep, "\"status\":200")
    assert !str.contains(rep, "sk-live") && !str.contains(rep, "SECRETPROMPT")

    let denied = llm_client.LlmResponse {
        ok: false, text: "", code: llm_client.ERR_GUARD_DENY, status: 0,
    }
    let rep2 = llm_client.report_json(denied)
    assert json_valid(rep2)
    assert str.contains(rep2, "\"code\":\"llm_guard_deny\"")
    assert str.contains(rep2, "\"text_bytes\":0")
}

test "send_http posts minimal HTTP/1.1 and parses JSON over loopback" {
    var ln = TcpListener.bind("127.0.0.1", 0)
    assert ln.is_valid()
    var client = TcpStream.connect("127.0.0.1", ln.port)
    assert client.is_valid()
    var peer = ln.accept()
    assert peer.is_valid()

    let answer = "breathing is fine"
    let payload = "{\"choices\":[{\"message\":{\"content\":\"" + answer + "\"}}]}"
    let wire = http_response("HTTP/1.1 200 OK", "Content-Type: application/json\r\n", payload)
    assert peer.write_all(Bytes.from_str(wire))

    let req = sample_req("gpt-4o", "Be kind", "help me relax", 128, 65)
    let res = llm_client.send_http(mut client, take req, take "sk-test-secret-key-0123456789")
    assert res.ok && str.eq(res.text, answer) && res.status == 200 && str.eq(res.code, "")

    var rx = Bytes.new()
    let n = peer.read_into(mut rx, 8192)
    assert n > 0
    let got = rx.to_str()
    assert str.starts_with(got, "POST /v1/chat/completions HTTP/1.1\r\n")
    assert str.contains(got, "Authorization: Bearer sk-test-secret-key-0123456789\r\n")
    assert str.contains(got, "Content-Type: application/json\r\n")
    assert str.contains(got, "Connection: close\r\n")
    assert str.contains(got, "\"model\":\"gpt-4o\"")
    assert str.contains(got, "\"content\":\"help me relax\"")
    assert str.contains(got, "\"temperature\":0.65")

    let rep = llm_client.report_json(res)
    assert !str.contains(rep, "sk-test-secret-key") && !str.contains(rep, "help me relax")

    peer.close()
    client.close()
    ln.close()
}

test "send_http handles chunked SSE, rejects HTTP errors and fails closed" {
    var ln = TcpListener.bind("127.0.0.1", 0)
    assert ln.is_valid()
    var client = TcpStream.connect("127.0.0.1", ln.port)
    assert client.is_valid()
    var peer = ln.accept()

    let chunk1 = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\r\n\r\n"
    assert str.len(chunk1) == 50
    let chunked = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n" +
        "32\r\n" + chunk1 + "0\r\n\r\n"
    assert peer.write_all(Bytes.from_str(chunked))
    let ok = llm_client.send_http(mut client, sample_req("m:1", "", "hi", 10, 10), take "key-1")
    assert ok.ok && str.eq(ok.text, "ok") && ok.status == 200
    peer.close()
    client.close()
    ln.close()

    var ln2 = TcpListener.bind("127.0.0.1", 0)
    var client2 = TcpStream.connect("127.0.0.1", ln2.port)
    var peer2 = ln2.accept()
    assert peer2.write_all(Bytes.from_str(http_response("HTTP/1.1 429 Too Many Requests", "", "{}")))
    let denied = llm_client.send_http(mut client2, sample_req("m:1", "", "hi", 10, 10), take "key-2")
    assert !denied.ok && str.eq(denied.code, llm_client.ERR_HTTP) && denied.status == 429
    peer2.close()
    client2.close()
    ln2.close()

    var bad_conn = TcpStream.from_fd(-1)
    let g = llm_client.send_http(mut bad_conn, sample_req("BAD/MODEL", "", "hi", 10, 10), take "key-3")
    assert !g.ok && str.eq(g.code, llm_client.ERR_GUARD_DENY)
    let inj = llm_client.send_http(mut bad_conn, sample_req("m:1", "", "hi", 10, 10), take "k\r\nX-Evil: 1")
    assert !inj.ok && str.eq(inj.code, llm_client.ERR_HTTP)
    let dead = llm_client.send_http(mut bad_conn, sample_req("m:1", "", "hi", 10, 10), take "key-4")
    assert !dead.ok && str.eq(dead.code, llm_client.ERR_HTTP)
}
