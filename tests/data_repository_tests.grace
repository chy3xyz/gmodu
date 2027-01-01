//! Parameterized CRUD repository, identifier whitelist and tenant isolation.

use std.str
use std.sqlite.{Sqlite}
use data.repository

const SCHEMA: str = "CREATE TABLE items(id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, name TEXT NOT NULL)"

fn seed_db() -> Sqlite {
    var db = Sqlite.open_memory()
    assert db.exec(SCHEMA)
    db
}

fn cols_three() -> StrVec {
    var c = StrVec.new()
    c.push("id")
    c.push("tenant")
    c.push("name")
    c
}

fn vals_three(take id: str, take tenant: str, take name: str) -> StrVec {
    var v = StrVec.new()
    v.push(id)
    v.push(tenant)
    v.push(name)
    v
}

test "identifier whitelist enforces ASCII, length and leading character" {
    assert repository.valid_ident("items")
    assert repository.valid_ident("tenant_col_2")
    assert repository.valid_ident("_private")
    assert !repository.valid_ident("")
    assert !repository.valid_ident("1items")
    assert !repository.valid_ident("bad-col")
    assert !repository.valid_ident("items;DROP")
    assert !repository.valid_ident("a b")
    assert !repository.valid_ident("a'b")
    assert !repository.valid_ident("表名")
    assert repository.valid_ident(str.repeat("a", 64))
    assert !repository.valid_ident(str.repeat("a", 65))
}

test "insert and find_tenant round-trip a row" {
    var db = seed_db()
    let ins = repository.insert(db, "items", cols_three(), vals_three("1", "acme", "widget"))
    assert ins.ok
    assert ins.rows == 1
    assert ins.last_id == 1
    assert str.eq(ins.code, "")

    let rows = repository.find_tenant(db, "items", 1, "tenant", "acme")
    assert rows.len() == 1
    assert rows.i64(0, 0) == 1
    assert str.eq(rows.str(0, 1), "acme")
    assert str.eq(rows.str(0, 2), "widget")
}

test "cross-tenant reads are invisible" {
    var db = seed_db()
    assert repository.insert(db, "items", cols_three(), vals_three("1", "acme", "alpha")).ok
    assert repository.insert(db, "items", cols_three(), vals_three("2", "beta", "beta-name")).ok
    assert repository.find_tenant(db, "items", 1, "tenant", "beta").len() == 0
    assert repository.find_tenant(db, "items", 2, "tenant", "acme").len() == 0
    assert repository.find_tenant(db, "items", 99, "tenant", "acme").len() == 0
    assert repository.find_tenant(db, "items; DROP TABLE items", 1, "tenant", "acme").len() == 0
    assert repository.find_tenant(db, "items", 1, "tenant OR 1=1", "acme").len() == 0
    assert db.row_count("items") == 2
}

test "update_tenant and delete_tenant stay scoped to one tenant" {
    var db = seed_db()
    assert repository.insert(db, "items", cols_three(), vals_three("1", "acme", "first")).ok
    assert repository.insert(db, "items", cols_three(), vals_three("2", "beta", "second")).ok

    let u0 = repository.update_tenant(db, "items", 1, "tenant", "beta", "name", "hijack")
    assert u0.ok
    assert u0.rows == 0
    assert str.eq(repository.find_tenant(db, "items", 1, "tenant", "acme").str(0, 2), "first")

    let u1 = repository.update_tenant(db, "items", 1, "tenant", "acme", "name", "updated")
    assert u1.ok
    assert u1.rows == 1
    assert str.eq(repository.find_tenant(db, "items", 1, "tenant", "acme").str(0, 2), "updated")

    let d0 = repository.delete_tenant(db, "items", 2, "tenant", "acme")
    assert d0.ok
    assert d0.rows == 0
    assert db.row_count("items") == 2

    let d1 = repository.delete_tenant(db, "items", 2, "tenant", "beta")
    assert d1.ok
    assert d1.rows == 1
    assert db.row_count("items") == 1
    assert repository.find_tenant(db, "items", 1, "tenant", "acme").len() == 1
}

test "quoted literals survive without SQL injection" {
    var db = seed_db()
    let evil = "a'; DROP TABLE items; --"
    assert repository.insert(db, "items", cols_three(), vals_three("1", "acme", str.concat(evil, ""))).ok
    assert db.has_table("items")
    assert str.eq(repository.find_tenant(db, "items", 1, "tenant", "acme").str(0, 2), evil)

    let u = repository.update_tenant(db, "items", 1, "tenant", "acme", "name", "x'' OR '1'='1")
    assert u.ok
    assert u.rows == 1
    assert str.eq(repository.find_tenant(db, "items", 1, "tenant", "acme").str(0, 2), "x'' OR '1'='1")

    assert repository.find_tenant(db, "items", 1, "tenant", "acme'; OR '1'='1").len() == 0
    assert db.row_count("items") == 1
}

test "mismatched columns/values and invalid identifiers are rejected" {
    var db = seed_db()
    var c1 = StrVec.new()
    c1.push("id")
    c1.push("tenant")
    var v1 = StrVec.new()
    v1.push("1")
    let short = repository.insert(db, "items", c1, v1)
    assert !short.ok
    assert short.rows == 0
    assert str.eq(short.code, "invalid_identifier")

    var c2 = StrVec.new()
    c2.push("id); DROP TABLE items; --")
    var v2 = StrVec.new()
    v2.push("1")
    let bad_col = repository.insert(db, "items", c2, v2)
    assert !bad_col.ok
    assert str.eq(bad_col.code, "invalid_identifier")

    let empty = repository.insert(db, "items", StrVec.new(), StrVec.new())
    assert !empty.ok
    assert str.eq(empty.code, "invalid_identifier")

    let u = repository.update_tenant(db, "items; DROP", 1, "tenant", "acme", "name", "x")
    assert !u.ok
    assert str.eq(u.code, "invalid_identifier")

    let d = repository.delete_tenant(db, "items", 1, "1bad", "acme")
    assert !d.ok
    assert str.eq(d.code, "invalid_identifier")
    assert db.row_count("items") == 0
}
