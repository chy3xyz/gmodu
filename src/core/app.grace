//! Application lifecycle and the pre-serve gate.
//!
//! `Application` takes ownership of a `ModuleGraph` at construction, runs the
//! full structural validation once, and stores only pure-value results. This
//! avoids shallow-copying RAII handles across struct fields under Grace's
//! ownership model, and makes the preflight report immutable evidence that a
//! reviewer or CI gate can inspect after startup is refused.

use core.module.{ModuleGraph}
use std.str
use std.json.{JsonBuilder}

pub struct Application {
    pub name: str,
    pub report: str,
    pub start_order: str,
    pub started: bool,
    pub stopped: bool,
}

impl Application {
    /// Consumes `graph`, validates it, and produces an immutable preflight.
    pub fn from_graph(take name: str, take graph: ModuleGraph) -> Application {
        let ok = graph.validate()
        let report = if ok {
            ""
        } else {
            "gmodu preflight failed for '" + name + "':\n" + graph.report()
        }
        let order = graph.order.join(",")
        Application {
            name: name,
            report: report,
            start_order: order,
            started: false,
            stopped: false,
        }
    }

    pub fn preflight_ok(self) -> bool {
        str.len(self.report) == 0
    }

    /// Starts the application iff the preflight passed. Never binds a listener
    /// on a fatal graph finding.
    pub fn start(mut self) -> bool {
        if str.len(self.report) > 0 {
            eprintln(self.report)
            return false
        }
        self.started = true
        self.stopped = false
        true
    }

    pub fn stop(mut self) {
        self.started = false
        self.stopped = true
    }

    pub fn status_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("name", self.name)
        jb.kv_bool("started", self.started)
        jb.kv_bool("preflight_ok", str.len(self.report) == 0)
        jb.kv_str("start_order", self.start_order)
        jb.end_obj()
        jb.finish()
    }
}
