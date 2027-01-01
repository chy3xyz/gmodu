// Module graph, lifecycle preflight, problem details and bounded event bus.

use std.str
use core.module.{ModuleGraph, ModuleSpec}
use core.app.{Application}
use core.problem
use core.eventbus.{EventBus, Event}

static mut g_seen: StrVec = 0

fn collect(ev: Event) {
    g_seen.push(ev.topic + ":" + ev.key)
}

test "module graph validates order and rejects missing or cyclic deps" {
    var g = ModuleGraph.new()
    g.add(ModuleSpec.new("core", "foundation"))
    g.add(ModuleSpec.new("auth", "identity").depends("core"))
    g.add(ModuleSpec.new("orders", "orders").depends("core").depends("auth"))
    assert g.validate()
    assert g.ok()
    assert g.order.len() == 3
    assert str.eq(g.order.get(0), "core")
    assert str.eq(g.order.get(1), "auth")
    assert str.eq(g.order.get(2), "orders")

    var missing = ModuleGraph.new()
    missing.add(ModuleSpec.new("a", "").depends("ghost"))
    assert !missing.validate()
    assert str.contains(missing.report(), "missing_dependency")

    var cyclic = ModuleGraph.new()
    cyclic.add(ModuleSpec.new("a", "").depends("b"))
    cyclic.add(ModuleSpec.new("b", "").depends("c"))
    cyclic.add(ModuleSpec.new("c", "").depends("a"))
    assert !cyclic.validate()
    assert str.contains(cyclic.report(), "cycle")

    var dup = ModuleGraph.new()
    dup.add(ModuleSpec.new("a", ""))
    dup.add(ModuleSpec.new("a", ""))
    assert !dup.validate()
    assert str.contains(dup.report(), "duplicate_name")

    var selfdep = ModuleGraph.new()
    selfdep.add(ModuleSpec.new("a", "").depends("a"))
    assert !selfdep.validate()
    assert str.contains(selfdep.report(), "self_dependency")
}

test "module graph enforces allowed dependencies and internal boundaries" {
    var g = ModuleGraph.new()
    g.add(ModuleSpec.new("core", ""))
    g.add(ModuleSpec.new("api", "").depends("core").allow("core"))
    assert g.validate()

    var internal_ok = ModuleGraph.new()
    internal_ok.add(ModuleSpec.new("core", ""))
    internal_ok.add(ModuleSpec.new("secret", "").set_internal().depends("core"))
    assert internal_ok.validate()

    var bad = ModuleGraph.new()
    bad.add(ModuleSpec.new("core", "").set_internal())
    bad.add(ModuleSpec.new("api", "").depends("core").allow("other"))
    assert !bad.validate()
    assert str.contains(bad.report(), "dependency_not_allowed")

    var bad_internal = ModuleGraph.new()
    bad_internal.add(ModuleSpec.new("secret", "").set_internal())
    bad_internal.add(ModuleSpec.new("public", "").depends("secret"))
    assert !bad_internal.validate()
    assert str.contains(bad_internal.report(), "internal_dependency")
}

test "application refuses to start on invalid graph" {
    var bad = ModuleGraph.new()
    bad.add(ModuleSpec.new("a", "").depends("b"))
    bad.add(ModuleSpec.new("b", "").depends("a"))
    var app = Application.from_graph("shop", take bad)
    assert !app.start()
    assert !app.started
    assert !app.preflight_ok()

    var ok_graph = ModuleGraph.new()
    ok_graph.add(ModuleSpec.new("core", ""))
    ok_graph.add(ModuleSpec.new("api", "").depends("core"))
    var good = Application.from_graph("shop", take ok_graph)
    assert good.start()
    assert good.started
    assert str.contains(good.status_json(), "core,api")
    good.stop()
    assert !good.started && good.stopped
}

test "problem details serialize RFC 7807 fields" {
    let p = problem.Problem.new(403, problem.ERR_FORBIDDEN, "forbidden", "denied").in_module("orders")
    let j = p.to_json()
    assert str.contains(j, "\"status\":403")
    assert str.contains(j, "\"code\":\"forbidden\"")
    assert str.contains(j, "\"module\":\"orders\"")
}

test "event bus is bounded and replays journals deterministically" {
    g_seen = StrVec.new()
    var bus = EventBus.new(2)
    bus.on("tick", collect)
    assert bus.publish(Event.new("tick", "1", "a")) == 1
    assert bus.publish(Event.new("tick", "2", "b")) == 1
    assert bus.publish(Event.new("tick", "3", "c")) == -1
    assert bus.rejected == 1
    assert g_seen.len() == 2

    g_seen.clear()
    assert bus.replay(1) == 1
    assert g_seen.len() == 1
    assert str.eq(g_seen.get(0), "tick:2")
}
