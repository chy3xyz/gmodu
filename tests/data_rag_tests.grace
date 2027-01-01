// Offline fail-closed tests for the tenant-isolated knowledge base / RAG layer.
// No live database, network socket or global mutable state is required.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use data.rag

fn make_chunk(
    take id: str,
    take tenant: str,
    take doc_key: str,
    take text: str,
    take metadata_json: str,
) -> rag.DocChunk {
    rag.DocChunk {
        id: id,
        tenant: tenant,
        doc_key: doc_key,
        text: text,
        metadata_json: metadata_json,
    }
}

fn base_index() -> rag.RagIndex {
    rag.RagIndex { chunks: Vec[rag.DocChunk].new(), findings: StrVec.new() }
}

test "chunk_text splits on UTF-8 code point boundaries and rejects out-of-range max_chars" {
    let mixed = "你好世界abc"
    let parts = rag.chunk_text(mixed, 3)
    assert parts.len() == 3
    assert str.eq(parts.get(0), "你好世")
    assert str.eq(parts.get(1), "界ab")
    assert str.eq(parts.get(2), "c")
    var i: i64 = 0
    while i < parts.len() {
        assert str.is_valid_utf8(parts.get(i))
        assert str.len(parts.get(i)) <= 9
        i += 1
    }

    let exact = rag.chunk_text("abcdef", 3)
    assert exact.len() == 2
    assert str.eq(exact.get(0), "abc")
    assert str.eq(exact.get(1), "def")

    assert rag.chunk_text("", 10).len() == 0
    assert rag.chunk_text("abc", 0).len() == 0
    assert rag.chunk_text("abc", -1).len() == 0
    assert rag.chunk_text("abc", rag.MAX_CHUNK_CHARS + 1).len() == 0
    assert rag.chunk_text("abcdef", rag.MAX_CHUNK_CHARS).len() == 1
}

test "tokenize lowercases ASCII, splits on non-alnum and preserves frequency" {
    let toks = rag.tokenize("Healing, HEALING! 睡眠-2026")
    assert toks.len() == 3
    assert str.eq(toks.get(0), "healing")
    assert str.eq(toks.get(1), "healing")
    assert str.eq(toks.get(2), "2026")

    assert rag.tokenize("").len() == 0
    assert rag.tokenize("!!! ---").len() == 0
    assert str.eq(rag.tokenize("a").get(0), "a")

    let over = rag.tokenize(str.repeat("x", 65))
    assert over.len() == 0
    let edge = rag.tokenize(str.repeat("y", 64))
    assert edge.len() == 1
    assert str.len(edge.get(0)) == 64
}

test "add_chunk rejects bad id, blank fields and duplicate id fail-closed" {
    var idx = base_index()
    let good = make_chunk("c_1", "t1", "doc/sleep", "sleep hygiene", "")
    idx = rag.add_chunk(mut idx, take good)
    assert idx.chunks.len() == 1
    assert idx.findings.len() == 0

    let bad_id = make_chunk("1bad id", "t1", "doc/a", "sleep", "")
    idx = rag.add_chunk(mut idx, take bad_id)
    let bad_tenant = make_chunk("c_2", "   ", "doc/a", "sleep", "")
    idx = rag.add_chunk(mut idx, take bad_tenant)
    let bad_doc = make_chunk("c_3", "t1", "", "sleep", "")
    idx = rag.add_chunk(mut idx, take bad_doc)
    let bad_text = make_chunk("c_4", "t1", "doc/a", "   ", "")
    idx = rag.add_chunk(mut idx, take bad_text)
    let dup = make_chunk("c_1", "t2", "doc/b", "other", "")
    idx = rag.add_chunk(mut idx, take dup)

    assert idx.chunks.len() == 1
    assert idx.findings.len() == 5
    assert str.starts_with(idx.findings.get(0), "fatal|rag_invalid_id|")
    assert str.starts_with(idx.findings.get(1), "fatal|rag_tenant_missing|")
    assert str.starts_with(idx.findings.get(2), "fatal|rag_doc_key_missing|")
    assert str.starts_with(idx.findings.get(3), "fatal|rag_empty_text|")
    assert str.starts_with(idx.findings.get(4), "fatal|rag_duplicate_id|")
    assert !str.contains(idx.findings.get(4), "other")
}

test "add_chunk validates non-empty metadata_json and accepts valid JSON" {
    var idx = base_index()
    let bad = make_chunk("c_meta", "t1", "doc/meta", "sleep note", "{not json")
    idx = rag.add_chunk(mut idx, take bad)
    assert idx.chunks.len() == 0
    assert idx.findings.len() == 1
    assert str.starts_with(idx.findings.get(0), "fatal|rag_invalid_metadata|")

    let ok = make_chunk("c_meta", "t1", "doc/meta", "sleep note", "{\"topic\":\"sleep\"}")
    idx = rag.add_chunk(mut idx, take ok)
    assert idx.chunks.len() == 1
    assert idx.findings.len() == 1
    assert json_valid(idx.chunks[0].metadata_json)
}

test "search enforces exact tenant equality without default fallback" {
    var idx = base_index()
    let a = make_chunk("a_t1", "t1", "doc/1", "sleep calm routine", "")
    let b = make_chunk("b_t2", "t2", "doc/2", "sleep calm routine", "")
    idx = rag.add_chunk(mut idx, take a)
    idx = rag.add_chunk(mut idx, take b)

    let r1 = rag.search(idx, "t1", "sleep", 10)
    assert r1.len() == 1
    assert str.eq(r1[0].chunk_id, "a_t1")
    assert str.eq(r1[0].doc_key, "doc/1")

    let r2 = rag.search(idx, "t2", "sleep", 10)
    assert r2.len() == 1
    assert str.eq(r2[0].chunk_id, "b_t2")

    assert rag.search(idx, "t3", "sleep", 10).len() == 0
    assert rag.search(idx, "", "sleep", 10).len() == 0
    assert rag.search(idx, "  ", "sleep", 10).len() == 0
    assert rag.search(idx, "t1", "sleep", 10).len() <= rag.MAX_RESULTS
}

test "search scores by integer query coverage with stable chunk_id tie-break" {
    var idx = base_index()
    let c = make_chunk("c_a", "t1", "doc/c", "calm", "")
    let a = make_chunk("a_a", "t1", "doc/a", "CALM", "")
    let b = make_chunk("b_full", "t1", "doc/b", "Sleep and calm", "")
    let none = make_chunk("d_none", "t1", "doc/d", "nutrition only", "")
    idx = rag.add_chunk(mut idx, take c)
    idx = rag.add_chunk(mut idx, take a)
    idx = rag.add_chunk(mut idx, take b)
    idx = rag.add_chunk(mut idx, take none)

    let hits = rag.search(idx, "t1", "sleep calm", 10)
    assert hits.len() == 3
    assert str.eq(hits[0].chunk_id, "b_full")
    assert hits[0].score_x100 == 10000
    assert str.eq(hits[1].chunk_id, "a_a")
    assert hits[1].score_x100 == 5000
    assert str.eq(hits[2].chunk_id, "c_a")
    assert hits[2].score_x100 == 5000
    assert str.eq(hits[1].text, "CALM")

    let top1 = rag.search(idx, "t1", "sleep calm", 1)
    assert top1.len() == 1
    assert str.eq(top1[0].chunk_id, "b_full")
}

test "search fails closed on empty query and out-of-range limit" {
    var idx = base_index()
    let chunk = make_chunk("c_1", "t1", "doc/1", "sleep calm", "")
    idx = rag.add_chunk(mut idx, take chunk)

    assert rag.search(idx, "t1", "", 10).len() == 0
    assert rag.search(idx, "t1", "   ", 10).len() == 0
    assert rag.search(idx, "t1", "!!!", 10).len() == 0
    assert rag.search(idx, "t1", "sleep", 0).len() == 0
    assert rag.search(idx, "t1", "sleep", -1).len() == 0
    assert rag.search(idx, "t1", "sleep", rag.MAX_RESULTS + 1).len() == 0
    assert rag.search(idx, "t1", "sleep", rag.MAX_RESULTS).len() == 1
    assert rag.search(idx, "t1", "zzzz", 10).len() == 0
}

test "report_json emits valid aggregate-only JSON with no text or metadata leakage" {
    var idx = base_index()
    let secret_text = "PRIVATE_SLEEP_DIARY_BODY"
    let secret_meta = "{\"patient\":\"SENSITIVE_META\"}"
    let c1 = make_chunk("c_1", "t1", "doc/private", secret_text, secret_meta)
    let c2 = make_chunk("c_2", "t1", "doc/2", "sleep", "")
    let c3 = make_chunk("c_3", "t2", "doc/3", "calm", "")
    let bad = make_chunk("bad", "t1", "doc/x", "text", "{")
    idx = rag.add_chunk(mut idx, take c1)
    idx = rag.add_chunk(mut idx, take c2)
    idx = rag.add_chunk(mut idx, take c3)
    idx = rag.add_chunk(mut idx, take bad)

    let raw = rag.report_json(idx)
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    assert doc.get_i64("chunks") == 3
    assert doc.get_i64("tenants") == 2
    assert doc.get_i64("findings") == 1
    assert !str.contains(raw, "PRIVATE_SLEEP_DIARY_BODY")
    assert !str.contains(raw, "SENSITIVE_META")
    assert !str.contains(raw, "doc/private")
}
