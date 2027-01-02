//! P0-1 dialect contract tests: placeholders, identifiers, integer literals and
//! redacted JSON reports for both postgres and sqlite.

use std.str
use std.json.{validate as json_valid}
use data.dialect

test "valid_dialect and for_name accept canonical names only" {
    assert dialect.valid_dialect(dialect.DIALECT_POSTGRES)
    assert dialect.valid_dialect(dialect.DIALECT_SQLITE)
    assert !dialect.valid_dialect("")
    assert !dialect.valid_dialect("POSTGRES")
    assert !dialect.valid_dialect("mysql")
    assert !dialect.valid_dialect("postgres;DROP TABLE t")

    let pg = dialect.for_name(dialect.DIALECT_POSTGRES)
    assert str.eq(pg.name, "postgres")
    assert str.eq(pg.placeholder, "$")
    let sq = dialect.for_name(dialect.DIALECT_SQLITE)
    assert str.eq(sq.name, "sqlite")
    assert str.eq(sq.placeholder, "?")
    let bad = dialect.for_name("tenant-secret")
    assert str.eq(bad.name, "")
    assert str.eq(bad.placeholder, "")
}

test "placeholder_at renders 1-based runtime tokens for postgres" {
    let pg = dialect.for_name(dialect.DIALECT_POSTGRES)
    assert str.eq(dialect.placeholder_at(pg, 1), "$1")
    assert str.eq(dialect.placeholder_at(pg, 2), "$2")
    assert str.eq(dialect.placeholder_at(pg, 12), "$12")
    assert str.eq(dialect.placeholder_at(pg, 0), "")
    assert str.eq(dialect.placeholder_at(pg, -1), "")
}

test "placeholder_at renders unnumbered ? for sqlite" {
    let sq = dialect.for_name(dialect.DIALECT_SQLITE)
    assert str.eq(dialect.placeholder_at(sq, 1), "?")
    assert str.eq(dialect.placeholder_at(sq, 2), "?")
    assert str.eq(dialect.placeholder_at(sq, 5), "?")
    assert str.eq(dialect.placeholder_at(sq, 0), "")
    assert str.eq(dialect.placeholder_at(sq, -1), "")
}

test "placeholder_at fails closed on invalid or mismatched dialect" {
    let bad = dialect.for_name("unknown")
    assert str.eq(dialect.placeholder_at(bad, 1), "")
    let mixed = dialect.Dialect { name: "postgres", placeholder: "?" }
    assert str.eq(dialect.placeholder_at(mixed, 1), "")
    let mixed2 = dialect.Dialect { name: "sqlite", placeholder: "$" }
    assert str.eq(dialect.placeholder_at(mixed2, 1), "")
}

test "render_ident accepts bare safe identifiers for both dialects" {
    let pg = dialect.for_name(dialect.DIALECT_POSTGRES)
    let sq = dialect.for_name(dialect.DIALECT_SQLITE)
    assert str.eq(dialect.render_ident(pg, "items"), "items")
    assert str.eq(dialect.render_ident(pg, "tenant_id_2"), "tenant_id_2")
    assert str.eq(dialect.render_ident(pg, "_private"), "_private")
    assert str.eq(dialect.render_ident(pg, str.repeat("a", 64)), str.repeat("a", 64))
    assert str.eq(dialect.render_ident(sq, "items"), "items")
    assert str.eq(dialect.render_ident(sq, "created_at"), "created_at")
    assert str.eq(dialect.render_ident(sq, "Col_1"), "Col_1")
}

test "render_ident rejects SQL keywords, punctuation and non-ASCII" {
    let pg = dialect.for_name(dialect.DIALECT_POSTGRES)
    let sq = dialect.for_name(dialect.DIALECT_SQLITE)
    assert str.eq(dialect.render_ident(pg, "SELECT"), "")
    assert str.eq(dialect.render_ident(pg, "select"), "")
    assert str.eq(dialect.render_ident(pg, "Union"), "")
    assert str.eq(dialect.render_ident(pg, "COALESCE"), "")
    assert str.eq(dialect.render_ident(pg, "DROP"), "")
    assert str.eq(dialect.render_ident(pg, "OR"), "")
    assert str.eq(dialect.render_ident(pg, "AND"), "")
    assert str.eq(dialect.render_ident(pg, "NULL"), "")
    assert str.eq(dialect.render_ident(pg, "RETURNING"), "")
    assert str.eq(dialect.render_ident(pg, "VALUES"), "")
    assert str.eq(dialect.render_ident(pg, "TRUE"), "")
    assert str.eq(dialect.render_ident(sq, "INSERT"), "")
    assert str.eq(dialect.render_ident(sq, "password"), "")
    assert str.eq(dialect.render_ident(sq, "when"), "")
    assert str.eq(dialect.render_ident(pg, ""), "")
    assert str.eq(dialect.render_ident(pg, "1items"), "")
    assert str.eq(dialect.render_ident(pg, "items;DROP"), "")
    assert str.eq(dialect.render_ident(pg, "a b"), "")
    assert str.eq(dialect.render_ident(pg, "a'b"), "")
    assert str.eq(dialect.render_ident(pg, "a\"b"), "")
    assert str.eq(dialect.render_ident(pg, "表名"), "")
    assert str.eq(dialect.render_ident(pg, str.repeat("a", 65)), "")
    let bad = dialect.for_name("invalid")
    assert str.eq(dialect.render_ident(bad, "items"), "")
}

test "quote_int emits only non-negative decimal digits" {
    assert str.eq(dialect.quote_int(0), "0")
    assert str.eq(dialect.quote_int(1), "1")
    assert str.eq(dialect.quote_int(200), "200")
    assert str.eq(dialect.quote_int(1000000000), "1000000000")
    assert str.eq(dialect.quote_int(-1), "")
    assert str.eq(dialect.quote_int(-200), "")
}

test "report_json is valid JSON and redacted for every dialect value" {
    let pg = dialect.for_name(dialect.DIALECT_POSTGRES)
    let sq = dialect.for_name(dialect.DIALECT_SQLITE)
    let bad = dialect.for_name("sk-secret-tenant-acme")

    let pg_json = dialect.report_json(pg)
    assert json_valid(pg_json)
    assert str.contains(pg_json, "\"ok\":true")
    assert str.contains(pg_json, "\"name\":\"postgres\"")
    assert str.contains(pg_json, "\"placeholder\":\"$\"")

    let sq_json = dialect.report_json(sq)
    assert json_valid(sq_json)
    assert str.contains(sq_json, "\"ok\":true")
    assert str.contains(sq_json, "\"name\":\"sqlite\"")
    assert str.contains(sq_json, "\"placeholder\":\"?\"")

    let bad_json = dialect.report_json(bad)
    assert json_valid(bad_json)
    assert str.contains(bad_json, "\"ok\":false")
    assert !str.contains(bad_json, "sk-secret")
    assert !str.contains(bad_json, "tenant-acme")
}
