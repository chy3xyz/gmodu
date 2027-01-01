//! Tenant-isolated in-memory knowledge base / RAG retrieval layer.
//!
//! Pure value layer for the healing industry pack: no `static mut`, no SQL
//! concatenation, no `net.Tcp`, no default-tenant fallback. Every search is
//! gated by exact tenant equality plus fail-closed bounds on tenant, query and
//! limit, so a missing claim can never leak another tenant's chunks.
//!
//! Scores are integer query-token coverage in `0..=10000` (`score_x100`),
//! ordered by score descending and `chunk_id` ascending for stable tie-breaks.
//! `report_json` emits only aggregate counts, never chunk text or metadata.

use std.str
use std.json.{JsonBuilder, validate as json_valid}
use data.repository.{valid_ident}

pub const MAX_CHUNK_CHARS: i64 = 1200
pub const MAX_RESULTS: i64 = 20

const MAX_TOKEN_CHARS: i64 = 64
const SCORE_SCALE: i64 = 10000

pub struct DocChunk {
    pub id: str,
    pub tenant: str,
    pub doc_key: str,
    pub text: str,
    pub metadata_json: str,
}

pub struct RagHit {
    pub chunk_id: str,
    pub doc_key: str,
    pub score_x100: i64,
    pub text: str,
}

pub struct RagIndex {
    pub chunks: Vec[DocChunk],
    pub findings: StrVec,
}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn contains_str(items: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < items.len() {
        if str.eq(items.get(i), needle) { return true }
        i += 1
    }
    false
}

fn contains_id(chunks: Vec[DocChunk], id: str) -> bool {
    var i: i64 = 0
    while i < chunks.len() {
        if str.eq(chunks[i].id, id) { return true }
        i += 1
    }
    false
}

/// Number of UTF-8 bytes in the code point starting with leading byte `b`.
/// Invalid leading bytes advance one byte; `chunk_text` rejects invalid UTF-8.
fn utf8_step(b: i64) -> i64 {
    if b < 128 { return 1 }
    if b >= 194 && b <= 223 { return 2 }
    if b >= 224 && b <= 239 { return 3 }
    if b >= 240 && b <= 244 { return 4 }
    1
}

/// Splits `text` into chunks of at most `max_chars` Unicode code points.
/// Byte offsets always land on UTF-8 character boundaries; out-of-range
/// `max_chars`, empty or invalid UTF-8 text return an empty `StrVec`.
pub fn chunk_text(take text: str, max_chars: i64) -> StrVec {
    var out = StrVec.new()
    if max_chars < 1 || max_chars > MAX_CHUNK_CHARS { return out }
    let n = str.len(text)
    if n == 0 || !str.is_valid_utf8(text) { return out }
    var start: i64 = 0
    var i: i64 = 0
    var chars: i64 = 0
    while i < n {
        let step = utf8_step(str.byte_at(text, i))
        chars += 1
        i += step
        if chars >= max_chars {
            out.push(str.slice(text, start, i))
            start = i
            chars = 0
        }
    }
    if start < n { out.push(str.slice(text, start, n)) }
    out
}

fn is_ascii_alnum(c: i64) -> bool {
    (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
}

fn flush_token(mut out: StrVec, take sb: StringBuilder) {
    let n = sb.len()
    if n >= 1 && n <= MAX_TOKEN_CHARS {
        out.push(sb.finish())
    }
}

/// Lowercases ASCII and splits on non-alphanumeric bytes, keeping token
/// frequency (for scoring) and dropping tokens longer than 64 bytes.
pub fn tokenize(take text: str) -> StrVec {
    var out = StrVec.new()
    let n = str.len(text)
    if n == 0 { return out }
    var cur = StringBuilder.new()
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(text, i)
        if is_ascii_alnum(c) {
            let lc = if c >= 65 && c <= 90 { c + 32 } else { c }
            cur.push_byte(lc)
        } else if cur.len() > 0 {
            flush_token(mut out, take cur)
            cur = StringBuilder.new()
        }
        i += 1
    }
    if cur.len() > 0 { flush_token(mut out, take cur) }
    out
}

fn rag_finding(mut findings: StrVec, reason: str, id: str) {
    findings.push("fatal|rag_" + reason + "|id=" + id)
}

/// Validates and appends `chunk`; any invalid input appends a `fatal|rag_*`
/// finding and leaves the index unchanged.
pub fn add_chunk(mut idx: RagIndex, take chunk: DocChunk) -> RagIndex {
    if !valid_ident(chunk.id) {
        rag_finding(mut idx.findings, "invalid_id", chunk.id)
    } else if str.len(str.trim(chunk.tenant)) == 0 {
        rag_finding(mut idx.findings, "tenant_missing", chunk.id)
    } else if str.len(str.trim(chunk.doc_key)) == 0 {
        rag_finding(mut idx.findings, "doc_key_missing", chunk.id)
    } else if str.len(str.trim(chunk.text)) == 0 {
        rag_finding(mut idx.findings, "empty_text", chunk.id)
    } else if str.len(chunk.metadata_json) > 0 && !json_valid(chunk.metadata_json) {
        rag_finding(mut idx.findings, "invalid_metadata", chunk.id)
    } else if contains_id(idx.chunks, chunk.id) {
        rag_finding(mut idx.findings, "duplicate_id", chunk.id)
    } else {
        idx.chunks.push(chunk)
    }
    RagIndex { chunks: idx.chunks.clone(), findings: idx.findings.clone() }
}

/// Integer coverage of distinct query tokens present in `doc_tokens` (0..10000).
fn coverage_score(doc_tokens: StrVec, q_unique: StrVec) -> i64 {
    let qlen = q_unique.len()
    if qlen == 0 { return 0 }
    var matched: i64 = 0
    var i: i64 = 0
    while i < qlen {
        if contains_str(doc_tokens, q_unique.get(i)) { matched += 1 }
        i += 1
    }
    (matched * SCORE_SCALE) / qlen
}

/// True when `a` sorts before `b`: higher score first, then `chunk_id` ascending.
fn hit_before(a: RagHit, b: RagHit) -> bool {
    if a.score_x100 != b.score_x100 { return a.score_x100 > b.score_x100 }
    str.cmp(a.chunk_id, b.chunk_id) < 0
}

/// Inserts `h` into an already ordered hit vector (bounded insertion sort).
fn insert_hit(mut hits: Vec[RagHit], take h: RagHit) {
    hits.push(h)
    var i: i64 = hits.len() - 1
    while i > 0 {
        let cur = hits[i]
        let prev = hits[i - 1]
        if !hit_before(cur, prev) { break }
        hits[i] = prev
        hits[i - 1] = cur
        i -= 1
    }
}

/// Tenant-scored retrieval. Missing tenant, blank query or out-of-range limit
/// returns an empty vector without falling back to any default tenant.
pub fn search(idx: RagIndex, tenant: str, take query: str, limit: i64) -> Vec[RagHit] {
    var out = Vec[RagHit].new()
    if str.len(str.trim(tenant)) == 0 || limit < 1 || limit > MAX_RESULTS { return out }
    if str.len(str.trim(query)) == 0 { return out }
    let qtokens = tokenize(query)
    if qtokens.len() == 0 { return out }

    var q_unique = StrVec.new()
    var qi: i64 = 0
    while qi < qtokens.len() {
        let t = qtokens.get(qi)
        if !contains_str(q_unique, t) { q_unique.push(t) }
        qi += 1
    }

    var ci: i64 = 0
    while ci < idx.chunks.len() {
        if str.eq(idx.chunks[ci].tenant, tenant) {
            let score = coverage_score(tokenize(copy_str(idx.chunks[ci].text)), q_unique)
            if score > 0 {
                let hit = RagHit {
                    chunk_id: copy_str(idx.chunks[ci].id),
                    doc_key: copy_str(idx.chunks[ci].doc_key),
                    score_x100: score,
                    text: copy_str(idx.chunks[ci].text),
                }
                if out.len() < limit {
                    insert_hit(mut out, take hit)
                } else if hit_before(hit, out[out.len() - 1]) {
                    let _ = out.pop()
                    insert_hit(mut out, take hit)
                }
            }
        }
        ci += 1
    }
    out
}

/// Aggregate-only JSON report: chunk/tenant/finding counts, never text or metadata.
pub fn report_json(idx: RagIndex) -> str {
    var tenants = StrVec.new()
    var i: i64 = 0
    while i < idx.chunks.len() {
        let t = idx.chunks[i].tenant
        if !contains_str(tenants, t) { tenants.push(t) }
        i += 1
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("chunks", idx.chunks.len())
    jb.kv_i64("tenants", tenants.len())
    jb.kv_i64("findings", idx.findings.len())
    jb.end_obj()
    jb.finish()
}
