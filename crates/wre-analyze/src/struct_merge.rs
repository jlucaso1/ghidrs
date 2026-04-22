//! Cross-function struct layout consolidation.
//!
//! Per-function struct layouts from [`crate::struct_recover`] treat every
//! `(function, local)` pair as its own struct. In reality, a callee's
//! parameter 0 and the caller's local that was passed in are the *same
//! struct*. This module builds a union-find over the call graph and
//! merges all layouts whose locals are linked by argument-passing, so the
//! combined layout reflects every field access observed across callers
//! and callees.
//!
//! Algorithm:
//! 1. Lift every defined function once, record per-local layouts.
//! 2. For every `Call { func, args }` statement: for each `args[k]` that is
//!    `LocalGet(p)` or `LocalTee(p, …)`, union `(caller, p)` with
//!    `(callee, k)`.
//! 3. Build clusters from the union-find. Merge all per-local layouts of
//!    members in each cluster.
//! 4. Sort clusters by size descending and assign synthetic IDs `S0..`.
//!
//! Limitations (honest):
//! - A local that gets reused within a function for unrelated roles
//!   still shows as one struct — the merged layout then looks noisy.
//! - `call_indirect` is ignored (target unknown without element-table
//!   resolution).
//! - Return values that flow back into another function's param aren't
//!   linked — only arg passthrough is tracked.

use std::collections::{BTreeMap, HashMap};

use wre_core::Module;
use wre_ir::{Expr, Stmt};

use crate::struct_recover::{FieldAccess, FieldKind, StructLayout, recover_function};
use crate::xrefs;

/// Node in the union-find: `(function index, local index)`.
pub type Node = (u32, u32);

/// One consolidated struct resulting from merging all linked per-local layouts.
#[derive(Debug, Clone)]
pub struct MergedStruct {
    pub id: u32,
    pub members: Vec<Node>,
    pub layout: StructLayout,
    /// Number of times members of this cluster are passed as a function
    /// argument somewhere — a proxy for "how shared is this struct".
    pub total_passthroughs: u32,
}

/// Build consolidated structs by walking the call graph and unifying
/// (caller, arg-local) with (callee, param-idx).
pub fn merge_module(module: &Module) -> Vec<MergedStruct> {
    // Step 1: lift + recover layouts for every defined function. We also
    // const-prop each IR so that indirect call indices resolve where
    // possible — the Stmt/Expr `CallIndirect` will then be a plain
    // `Call(resolved_target, args)` in many cases (via const-prop after
    // lifting, indices that flow from `i32.const` become literal), and
    // our visitor downstream treats them as direct call links.
    let mut per_func: HashMap<u32, BTreeMap<u32, StructLayout>> = HashMap::new();
    let mut ir_cache: HashMap<u32, wre_ir::FunctionIr> = HashMap::new();
    for f in &module.functions {
        if f.is_import {
            continue;
        }
        let Ok(ir) = wre_ir::lift_function(module, f.idx) else {
            continue;
        };
        let ir = wre_ir::propagate_constants(ir);
        let layouts = recover_function(&ir);
        if !layouts.per_local.is_empty() {
            per_func.insert(f.idx.0, layouts.per_local);
        }
        ir_cache.insert(f.idx.0, ir);
    }

    // Build the element-table lookup so we can resolve `call_indirect` to a
    // concrete callee when the index is a const.
    let mut element_lookup: HashMap<(u32, u64), u32> = HashMap::new();
    for el in &module.elements {
        let Some(base) = el.offset else { continue };
        for (i, &fi) in el.func_indices.iter().enumerate() {
            element_lookup.insert((el.table_idx.0, base + i as u64), fi);
        }
    }

    // Pre-compute which callees are imports. Unioning through imports
    // (especially Emscripten's `invoke_*` trampolines) would collapse every
    // pointer ever passed into a single cluster. We skip those unions and
    // also only union when both endpoints show pointer evidence.
    let is_import: Vec<bool> = module.functions.iter().map(|f| f.is_import).collect();
    let _ = xrefs::build;

    // Step 2: build union-find by walking every Call stmt/expr.
    let mut uf = UnionFind::new();
    for (&caller_idx, ir) in &ir_cache {
        let mut v = LinkVisitor {
            caller: caller_idx,
            uf: &mut uf,
            is_import: &is_import,
            per_func: &per_func,
            element_lookup: &element_lookup,
        };
        for s in &ir.body {
            v.visit_stmt(s);
        }
    }

    // Step 3: collect clusters. Every (func, local) that has a non-empty
    // layout becomes a node.
    let mut cluster_of: HashMap<Node, Node> = HashMap::new();
    for (&fi, locals) in &per_func {
        for &li in locals.keys() {
            let n = (fi, li);
            let root = uf.find(n);
            cluster_of.insert(n, root);
        }
    }

    let mut by_root: HashMap<Node, Vec<Node>> = HashMap::new();
    for (&n, &root) in &cluster_of {
        by_root.entry(root).or_default().push(n);
    }

    // Step 4: merge layouts within each cluster.
    let mut clusters: Vec<MergedStruct> = Vec::with_capacity(by_root.len());
    for (root, mut members) in by_root {
        members.sort();
        let mut merged = StructLayout::default();
        let mut passthroughs = 0u32;
        for (fi, li) in &members {
            if let Some(locals) = per_func.get(fi)
                && let Some(layout) = locals.get(li)
            {
                merge_layout_into(&mut merged, layout);
                passthroughs += layout.passed_to_calls;
            }
        }
        let _ = root;
        if merged.is_empty() {
            continue;
        }
        clusters.push(MergedStruct {
            id: 0, // will assign after sort
            members,
            layout: merged,
            total_passthroughs: passthroughs,
        });
    }

    // Sort by (field count desc, passthrough count desc) — most impactful first.
    clusters.sort_by(|a, b| {
        b.layout
            .fields
            .len()
            .cmp(&a.layout.fields.len())
            .then(b.total_passthroughs.cmp(&a.total_passthroughs))
            .then(b.members.len().cmp(&a.members.len()))
    });
    for (i, c) in clusters.iter_mut().enumerate() {
        c.id = i as u32;
    }

    clusters
}

fn merge_layout_into(dst: &mut StructLayout, src: &StructLayout) {
    dst.has_dynamic_index |= src.has_dynamic_index;
    dst.passed_to_calls += src.passed_to_calls;
    for (&off, fa) in &src.fields {
        let d = dst.fields.entry(off).or_default();
        d.reads += fa.reads;
        d.writes += fa.writes;
        for (&k, &c) in &fa.kinds {
            *d.kinds.entry(k).or_insert(0) += c;
        }
    }
}

// ---- Visitor: walk IR, link caller locals to callee params ----

struct LinkVisitor<'a> {
    caller: u32,
    uf: &'a mut UnionFind,
    is_import: &'a [bool],
    per_func: &'a HashMap<u32, BTreeMap<u32, StructLayout>>,
    element_lookup: &'a HashMap<(u32, u64), u32>,
}

impl LinkVisitor<'_> {
    /// Resolve a `call_indirect` whose index is a constant into a concrete
    /// callee via the element table, then link args just like a direct call.
    fn link_indirect_call_args(&mut self, table: u32, index: &Expr, args: &[Expr]) {
        let Some(v) = extract_const(index) else {
            return;
        };
        let key = (table, v as u32 as u64);
        let Some(&callee) = self.element_lookup.get(&key) else {
            return;
        };
        self.link_call_args(callee, args);
    }

    fn link_call_args(&mut self, callee: u32, args: &[Expr]) {
        // Never union through imports: they're opaque and several Emscripten
        // imports (invoke_*, __cxa_*) receive every pointer in the program.
        if (callee as usize) < self.is_import.len() && self.is_import[callee as usize] {
            return;
        }
        for (k, a) in args.iter().enumerate() {
            let local = match a {
                Expr::LocalGet(p) => Some(*p),
                Expr::LocalTee(p, _) => Some(*p),
                _ => None,
            };
            let Some(p) = local else { continue };

            // Only union when BOTH sides show pointer evidence: otherwise
            // we pollute a callee struct with random scalars passed from
            // callers.
            let caller_has_layout = self
                .per_func
                .get(&self.caller)
                .and_then(|m| m.get(&p))
                .is_some_and(|l| !l.is_empty());
            let callee_has_layout = self
                .per_func
                .get(&callee)
                .and_then(|m| m.get(&(k as u32)))
                .is_some_and(|l| !l.is_empty());
            if !caller_has_layout || !callee_has_layout {
                continue;
            }

            self.uf.union((self.caller, p), (callee, k as u32));
        }
    }

    fn visit_stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Call { func, args } | Stmt::CallMulti { func, args, .. } => {
                self.link_call_args(*func, args);
                for a in args {
                    self.visit_expr(a);
                }
            }
            Stmt::CallIndirect {
                table, index, args, ..
            } => {
                self.link_indirect_call_args(*table, index, args);
                self.visit_expr(index);
                for a in args {
                    self.visit_expr(a);
                }
            }
            Stmt::Return(vs) => {
                for e in vs {
                    self.visit_expr(e);
                }
            }
            Stmt::LocalSet(_, e)
            | Stmt::GlobalSet(_, e)
            | Stmt::Drop(e)
            | Stmt::BrIf(e, _)
            | Stmt::BrTable(e, _, _) => self.visit_expr(e),
            Stmt::Store { addr, value, .. } => {
                self.visit_expr(addr);
                self.visit_expr(value);
            }
            Stmt::Block { body, .. } | Stmt::Loop { body, .. } => {
                for s in body {
                    self.visit_stmt(s);
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.visit_expr(cond);
                for s in then_body {
                    self.visit_stmt(s);
                }
                for s in else_body {
                    self.visit_stmt(s);
                }
            }
            Stmt::MemoryCopy { dst, src, len } => {
                self.visit_expr(dst);
                self.visit_expr(src);
                self.visit_expr(len);
            }
            Stmt::MemoryFill { dst, value, len } => {
                self.visit_expr(dst);
                self.visit_expr(value);
                self.visit_expr(len);
            }
            Stmt::Nop | Stmt::Unreachable | Stmt::Br(_) | Stmt::Unknown(_) => {}
        }
    }

    fn visit_expr(&mut self, e: &Expr) {
        match e {
            Expr::Call { func, args } => {
                self.link_call_args(*func, args);
                for a in args {
                    self.visit_expr(a);
                }
            }
            Expr::CallIndirect {
                table, index, args, ..
            } => {
                self.link_indirect_call_args(*table, index, args);
                self.visit_expr(index);
                for a in args {
                    self.visit_expr(a);
                }
            }
            Expr::LocalTee(_, inner) | Expr::Unary(_, inner) => self.visit_expr(inner),
            Expr::Binary(_, l, r) => {
                self.visit_expr(l);
                self.visit_expr(r);
            }
            Expr::Select(c, t, f) => {
                self.visit_expr(c);
                self.visit_expr(t);
                self.visit_expr(f);
            }
            Expr::Load { addr, .. } => self.visit_expr(addr),
            Expr::MemoryGrow(n) => self.visit_expr(n),
            _ => {}
        }
    }
}

fn extract_const(e: &Expr) -> Option<i64> {
    match e {
        Expr::ConstI32(v) => Some(*v as i64),
        Expr::ConstI64(v) => Some(*v),
        _ => None,
    }
}

// ---- Union-find ----

/// Maximum cluster size. If merging `a` and `b` would produce a cluster
/// larger than this, we refuse the union. Without this cap, a single
/// widely-shared helper (e.g. `memcpy`, `strcmp`, or a context getter)
/// causes every pointer that flows through it to collapse into one mega
/// cluster. The cap favours precision over recall.
const MAX_CLUSTER_SIZE: u32 = 40;

struct UnionFind {
    parent: HashMap<Node, Node>,
    rank: HashMap<Node, u32>,
    /// For each *root*, how many nodes live in its cluster.
    size: HashMap<Node, u32>,
}

impl UnionFind {
    fn new() -> Self {
        Self {
            parent: HashMap::new(),
            rank: HashMap::new(),
            size: HashMap::new(),
        }
    }

    fn find(&mut self, n: Node) -> Node {
        let p = *self.parent.entry(n).or_insert(n);
        if p == n {
            self.size.entry(n).or_insert(1);
            n
        } else {
            let root = self.find(p);
            self.parent.insert(n, root);
            root
        }
    }

    fn union(&mut self, a: Node, b: Node) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        let sa = *self.size.get(&ra).unwrap_or(&1);
        let sb = *self.size.get(&rb).unwrap_or(&1);
        if sa + sb > MAX_CLUSTER_SIZE {
            return;
        }
        let ka = *self.rank.get(&ra).unwrap_or(&0);
        let kb = *self.rank.get(&rb).unwrap_or(&0);
        let (winner, loser) = if ka < kb {
            (rb, ra)
        } else if ka > kb {
            (ra, rb)
        } else {
            self.rank.insert(ra, ka + 1);
            (ra, rb)
        };
        self.parent.insert(loser, winner);
        self.size.insert(winner, sa + sb);
        self.size.remove(&loser);
    }
}

/// Convenience wrapper so the CLI can render merged structs with the
/// same formatting as per-function ones.
pub fn render_struct_comment(m: &MergedStruct) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "struct S{} /* {} bytes, {} members, {} passthroughs",
        m.id,
        m.layout.size_bytes(),
        m.members.len(),
        m.total_passthroughs,
    ));
    if m.layout.has_dynamic_index {
        out.push_str(", +dynamic");
    }
    out.push_str(" */ {\n");

    let mut cursor: i64 = m.layout.fields.keys().next().copied().unwrap_or(0);
    let first = cursor;
    if first != 0 {
        out.push_str(&format!("    /* starting offset: {first} */\n"));
    }
    for (&off, fa) in &m.layout.fields {
        if off > cursor {
            let gap = off - cursor;
            out.push_str(&format!(
                "    uint8_t  _pad_{}[{}];\n",
                render_off(cursor),
                gap
            ));
        }
        let kind = fa.dominant_kind();
        out.push_str(&format!(
            "    {:<8} f_{};  /* reads={} writes={}",
            kind.c_type(),
            render_off(off),
            fa.reads,
            fa.writes
        ));
        if fa.kinds.len() > 1 {
            out.push_str(&format!(
                ", widths={}",
                fa.kinds
                    .iter()
                    .map(|(k, c)| format!("{}×{}", c, k.c_type()))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        out.push_str(" */\n");
        cursor = off + kind.size() as i64;
    }
    out.push_str("};\n");
    out
}

/// Helper: access `FieldAccess::kinds` without the outer crate having to
/// know the type map key details.
pub fn field_dominant(fa: &FieldAccess) -> FieldKind {
    fa.dominant_kind()
}

fn render_off(off: i64) -> String {
    if off < 0 {
        format!("neg_{:x}", -off)
    } else {
        format!("0x{:x}", off)
    }
}
