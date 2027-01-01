//! Module contract & dependency graph — ported from zmodu's `core/ModuleGraph`
//! to Grace's explicit ownership model.
//!
//! `Application` refuses to start on a missing, self, duplicate, disallowed,
//! or circular dependency. Unlike a runtime-only check, `gmodu check` runs the
//! same analyzer as a pre-serve gate: the graph is data that a CLI can print,
//! a test can assert on, and a reviewer can read without starting a server.
//!
//! Findings are encoded as `severity|kind|subject|detail` so both humans and
//! automated gates consume the same stream. `fatal` blocks startup; `warn` is
//! advisory (orphan / oversized fan-out).

use std.str

pub struct ModuleSpec {
    pub name: str,
    pub description: str,
    pub dependencies: StrVec,
    pub allowed: StrVec,
    pub internal: bool,
}

impl ModuleSpec {
    pub fn new(take name: str, take description: str) -> ModuleSpec {
        ModuleSpec {
            name: name,
            description: description,
            dependencies: StrVec.new(),
            allowed: StrVec.new(),
            internal: false,
        }
    }

    pub fn depends(take self, take dep: str) -> ModuleSpec {
        self.dependencies.push(dep)
        self
    }

    /// Tightens the allowed dependency set. Empty means no restriction.
    pub fn allow(take self, take dep: str) -> ModuleSpec {
        self.allowed.push(dep)
        self
    }

    pub fn set_internal(take self) -> ModuleSpec {
        self.internal = true
        self
    }

    pub fn has_dep(self, dep: str) -> bool {
        var i: i64 = 0
        while i < self.dependencies.len() {
            if str.eq(self.dependencies.get(i), dep) { return true }
            i += 1
        }
        false
    }
}

pub struct ModuleGraph {
    pub nodes: Vec[ModuleSpec],
    pub findings: StrVec,
    pub order: StrVec,
}

impl ModuleGraph {
    pub fn new() -> ModuleGraph {
        ModuleGraph {
            nodes: Vec[ModuleSpec].new(),
            findings: StrVec.new(),
            order: StrVec.new(),
        }
    }

    pub fn add(mut self, take spec: ModuleSpec) {
        self.nodes.push(spec)
    }

    pub fn find(self, name: str) -> i64 {
        var i: i64 = 0
        while i < self.nodes.len() {
            if str.eq(self.nodes[i].name, name) { return i }
            i += 1
        }
        -1
    }

    pub fn ok(self) -> bool {
        var i: i64 = 0
        while i < self.findings.len() {
            let f = self.findings.get(i)
            if str.starts_with(f, "fatal|") { return false }
            i += 1
        }
        true
    }

    pub fn report(self) -> str {
        self.findings.join("\n")
    }

    /// Runs all structural checks and computes a topological init order.
    /// Returns `true` iff no fatal findings exist.
    pub fn validate(mut self) -> bool {
        self.findings.clear()
        self.order.clear()
        let n = self.nodes.len()

        var i: i64 = 0
        while i < n {
            let node = self.nodes[i]
            var seen: i64 = 0
            var k: i64 = 0
            while k < i {
                if str.eq(self.nodes[k].name, node.name) { seen += 1 }
                k += 1
            }
            if seen > 0 {
                push_finding(mut self, "fatal", "duplicate_name", node.name, "module name already registered")
            }

            var j: i64 = 0
            while j < node.dependencies.len() {
                let dep = node.dependencies.get(j)
                if str.eq(dep, node.name) {
                    push_finding(mut self, "fatal", "self_dependency", node.name, dep)
                } else {
                    let di = self.find(dep)
                    if di < 0 {
                        push_finding(mut self, "fatal", "missing_dependency", node.name, dep)
                    } else {
                        if node.allowed.len() > 0 && !str_vec_contains(node.allowed, dep) {
                            push_finding(mut self, "fatal", "dependency_not_allowed", node.name, dep)
                        }
                        if self.nodes[di].internal && !node.internal {
                            push_finding(mut self, "fatal", "internal_dependency", node.name, dep)
                        }
                    }
                }
                j += 1
            }
            i += 1
        }

        // Kahn topological sort (iterative, no recursion or hidden stack).
        var placed = Vec[i64].zeroed(n)
        var loop_guard: i64 = 0
        var progress = true
        while progress && loop_guard <= n {
            progress = false
            var a: i64 = 0
            while a < n {
                if placed[a] == 0 {
                    let node = self.nodes[a]
                    var ready = true
                    var b: i64 = 0
                    while b < node.dependencies.len() {
                        let di = self.find(node.dependencies.get(b))
                        if di >= 0 && di < n && placed[di] == 0 { ready = false }
                        b += 1
                    }
                    if ready {
                        placed[a] = 1
                        self.order.push(node.name)
                        progress = true
                    }
                }
                a += 1
            }
            loop_guard += 1
        }

        var cycle = StrVec.new()
        var c: i64 = 0
        while c < n {
            if placed[c] == 0 { cycle.push(self.nodes[c].name) }
            c += 1
        }
        if cycle.len() > 0 {
            let path = cycle.join(" -> ") + " -> " + cycle.get(0)
            push_finding(mut self, "fatal", "cycle", cycle.get(0), path)
        }

        // Advisory size / isolation checks.
        var m: i64 = 0
        while m < n {
            let node = self.nodes[m]
            if node.dependencies.len() > 8 {
                push_finding(mut self, "warn", "too_many_dependencies", node.name, str.from_i64(node.dependencies.len()))
            }
            if n > 1 && node.dependencies.len() == 0 && in_degree(self, node.name) == 0 {
                push_finding(mut self, "warn", "orphan", node.name, "no incoming or outgoing edges")
            }
            m += 1
        }
        self.ok()
    }
}

fn push_finding(mut g: ModuleGraph, sev: str, kind: str, subject: str, detail: str) {
    g.findings.push(sev + "|" + kind + "|" + subject + "|" + detail)
}

fn str_vec_contains(v: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < v.len() {
        if str.eq(v.get(i), needle) { return true }
        i += 1
    }
    false
}

fn in_degree(g: ModuleGraph, name: str) -> i64 {
    var count: i64 = 0
    var i: i64 = 0
    while i < g.nodes.len() {
        if str_vec_contains(g.nodes[i].dependencies, name) { count += 1 }
        i += 1
    }
    count
}
