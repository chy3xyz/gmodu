// Bounded OpenAPI JSON Schema builder.

use std.str
use std.json.{JsonDoc, validate}
use api.schema.{SchemaBuilder}

test "schema builder emits valid OpenAPI object schema" {
    var sb = SchemaBuilder.new(4)
    assert sb.string("title", "order title", true)
    assert sb.integer("qty", "quantity", true)
    assert sb.boolean("gift", "", false)
    let json = sb.finish()
    assert validate(json)
    let doc = JsonDoc.parse(json)
    assert doc.is_valid()
    assert str.eq(doc.get_str("type"), "object")
    assert str.eq(doc.get_path("properties.title.type"), "string")
    assert str.eq(doc.get_path("properties.qty.type"), "integer")
    assert str.eq(doc.get_path("properties.gift.type"), "boolean")
    assert str.contains(json, "\"required\":[\"title\",\"qty\"]")
    assert str.contains(sb.stats_json(), "\"fields\":3")
}

test "schema builder rejects beyond capacity without silent growth" {
    var sb = SchemaBuilder.new(1)
    assert sb.string("a", "", true)
    assert !sb.string("b", "", false)
    assert !sb.integer("c", "", false)
    assert sb.rejected == 2
    let json = sb.finish()
    assert validate(json)
    assert str.contains(json, "\"properties\":{\"a\":")
    assert !str.contains(json, "\"b\"")
}

test "schema builder escapes field names and descriptions" {
    var sb = SchemaBuilder.new(2)
    assert sb.string("a\"b", "line\nbreak", true)
    let json = sb.finish()
    assert validate(json)
    assert str.contains(json, "\\\"")
    assert str.contains(json, "\\n")
}
