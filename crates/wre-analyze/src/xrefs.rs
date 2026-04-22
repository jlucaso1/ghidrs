//! Cross-reference analysis: who calls whom.
//!
//! For each defined function, scan its operator stream once and collect:
//! - **direct calls**: `call N` — records the target function index
//! - **indirect calls**: `call_indirect type=T table=X` — records the type
//!   signature only (the true target is runtime-determined; a future pass
//!   could narrow this via element-segment inspection)
//! - **constant references**: `i32.const V` — useful for a second pass that
//!   consumes strings or globals. Not collected here; use `wre-analyze::names`
//!   for string xrefs.

use std::collections::BTreeMap;

use wasmparser::{BinaryReader, Operator, OperatorsReader};
use wre_core::{FuncIdx, Module};

/// A single call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallSite {
    pub caller: FuncIdx,
    /// Absolute byte offset of the `call` opcode in the WASM module.
    pub offset: usize,
}

/// Full call-graph structure for a module.
#[derive(Debug, Default, Clone)]
pub struct CallGraph {
    /// target → [call sites] (direct calls only).
    callers_of: BTreeMap<u32, Vec<CallSite>>,
    /// caller → [targets]. Useful for "who does this function invoke".
    callees_of: BTreeMap<u32, Vec<u32>>,
    /// Number of `call_indirect` ops the caller contains (includes both
    /// resolved and unresolved).
    indirect_calls_of: BTreeMap<u32, u32>,
    /// caller → [targets resolved from `call_indirect` via const-prop + element table].
    resolved_indirect_callees: BTreeMap<u32, Vec<u32>>,
    /// target → [callers that reach it via resolved indirect].
    resolved_indirect_callers: BTreeMap<u32, Vec<u32>>,
    /// caller → count of unresolved indirect calls (dynamic index).
    unresolved_indirect_of: BTreeMap<u32, u32>,
}

impl CallGraph {
    pub fn callers(&self, target: FuncIdx) -> &[CallSite] {
        self.callers_of
            .get(&target.0)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn callees(&self, caller: FuncIdx) -> &[u32] {
        self.callees_of
            .get(&caller.0)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn indirect_call_count(&self, caller: FuncIdx) -> u32 {
        self.indirect_calls_of.get(&caller.0).copied().unwrap_or(0)
    }

    /// Targets reached from `caller` via `call_indirect` whose index was
    /// resolved to a constant and looked up in the element table.
    pub fn resolved_indirect_callees(&self, caller: FuncIdx) -> &[u32] {
        self.resolved_indirect_callees
            .get(&caller.0)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Functions known to reach `target` via a resolved indirect call.
    pub fn resolved_indirect_callers(&self, target: FuncIdx) -> &[u32] {
        self.resolved_indirect_callers
            .get(&target.0)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn unresolved_indirect_count(&self, caller: FuncIdx) -> u32 {
        self.unresolved_indirect_of
            .get(&caller.0)
            .copied()
            .unwrap_or(0)
    }

    /// All callees including resolved indirect ones. Direct callees come first.
    pub fn all_callees(&self, caller: FuncIdx) -> Vec<u32> {
        let mut out: Vec<u32> = self.callees(caller).to_vec();
        out.extend_from_slice(self.resolved_indirect_callees(caller));
        out.sort_unstable();
        out.dedup();
        out
    }

    /// All callers including resolved indirect ones (unique func indices).
    pub fn all_callers(&self, target: FuncIdx) -> Vec<u32> {
        let mut out: Vec<u32> = self.callers(target).iter().map(|s| s.caller.0).collect();
        out.extend_from_slice(self.resolved_indirect_callers(target));
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Set of all functions reachable from `start` via direct or
    /// resolved-indirect call edges. The starting function itself is
    /// always included.
    pub fn forward_reachable(&self, start: FuncIdx, max_depth: Option<u32>) -> BTreeMap<u32, u32> {
        use std::collections::VecDeque;
        let mut depth: BTreeMap<u32, u32> = BTreeMap::new();
        let mut q: VecDeque<(u32, u32)> = VecDeque::new();
        depth.insert(start.0, 0);
        q.push_back((start.0, 0));
        while let Some((f, d)) = q.pop_front() {
            if let Some(limit) = max_depth
                && d >= limit
            {
                continue;
            }
            // Direct callees.
            if let Some(callees) = self.callees_of.get(&f) {
                for &c in callees {
                    if let std::collections::btree_map::Entry::Vacant(e) = depth.entry(c) {
                        e.insert(d + 1);
                        q.push_back((c, d + 1));
                    }
                }
            }
            // Resolved indirect callees.
            if let Some(callees) = self.resolved_indirect_callees.get(&f) {
                for &c in callees {
                    if let std::collections::btree_map::Entry::Vacant(e) = depth.entry(c) {
                        e.insert(d + 1);
                        q.push_back((c, d + 1));
                    }
                }
            }
        }
        depth
    }

    /// Set of all functions that can transitively call `target` via direct
    /// or resolved-indirect edges.
    pub fn backward_reachable(
        &self,
        target: FuncIdx,
        max_depth: Option<u32>,
    ) -> BTreeMap<u32, u32> {
        use std::collections::VecDeque;
        let mut depth: BTreeMap<u32, u32> = BTreeMap::new();
        let mut q: VecDeque<(u32, u32)> = VecDeque::new();
        depth.insert(target.0, 0);
        q.push_back((target.0, 0));
        while let Some((f, d)) = q.pop_front() {
            if let Some(limit) = max_depth
                && d >= limit
            {
                continue;
            }
            if let Some(sites) = self.callers_of.get(&f) {
                for site in sites {
                    if let std::collections::btree_map::Entry::Vacant(e) =
                        depth.entry(site.caller.0)
                    {
                        e.insert(d + 1);
                        q.push_back((site.caller.0, d + 1));
                    }
                }
            }
            if let Some(callers) = self.resolved_indirect_callers.get(&f) {
                for &c in callers {
                    if let std::collections::btree_map::Entry::Vacant(e) = depth.entry(c) {
                        e.insert(d + 1);
                        q.push_back((c, d + 1));
                    }
                }
            }
        }
        depth
    }

    /// Functions on some path from `from` to `to` (forward ∩ backward).
    /// Useful for "what executes between receiving a packet and sending
    /// the response" kind of questions.
    pub fn between(&self, from: FuncIdx, to: FuncIdx) -> BTreeMap<u32, u32> {
        let fwd = self.forward_reachable(from, None);
        let bwd = self.backward_reachable(to, None);
        let mut out: BTreeMap<u32, u32> = BTreeMap::new();
        for (&k, &d) in &fwd {
            if bwd.contains_key(&k) {
                out.insert(k, d);
            }
        }
        out
    }
}

/// Build the call graph. First pass collects direct calls from the raw
/// operator stream (fast); a second pass lifts each function to IR, runs
/// constant propagation, and resolves any `call_indirect` whose index is
/// a concrete constant against the element table.
pub fn build(module: &Module) -> CallGraph {
    let mut g = CallGraph::default();
    collect_direct(&mut g, module);
    resolve_indirect(&mut g, module);

    // Sort caller lists by (caller-idx, offset) for deterministic output.
    for sites in g.callers_of.values_mut() {
        sites.sort_by_key(|s| (s.caller.0, s.offset));
    }
    // Dedup resolved lists.
    for v in g.resolved_indirect_callees.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    for v in g.resolved_indirect_callers.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    g
}

fn collect_direct(g: &mut CallGraph, module: &Module) {
    for f in &module.functions {
        if f.is_import {
            continue;
        }
        let Some(body) = &f.body else { continue };
        let bytes = &module.bytes[body.body_offset..body.body_offset + body.body_len];
        let reader = BinaryReader::new(bytes, body.body_offset);
        let ops = OperatorsReader::new(reader);

        let mut callees = Vec::new();
        let mut indirect = 0u32;

        for (pos_before, op) in (body.body_offset..).zip(ops) {
            let Ok(op) = op else { break };
            match op {
                Operator::Call { function_index } | Operator::ReturnCall { function_index } => {
                    g.callers_of
                        .entry(function_index)
                        .or_default()
                        .push(CallSite {
                            caller: f.idx,
                            offset: pos_before,
                        });
                    callees.push(function_index);
                }
                Operator::CallIndirect { .. } | Operator::ReturnCallIndirect { .. } => {
                    indirect += 1;
                }
                _ => {}
            }
        }

        callees.sort_unstable();
        callees.dedup();
        if !callees.is_empty() {
            g.callees_of.insert(f.idx.0, callees);
        }
        if indirect > 0 {
            g.indirect_calls_of.insert(f.idx.0, indirect);
        }
    }
}

/// Build the element-table lookup and then walk each function's IR (with
/// const-prop applied) to resolve `call_indirect` indices that are
/// actually constant at the call site. Also resolves Emscripten
/// `invoke_*(const_idx, …)` trampolines into the table entry they dispatch
/// to.
fn resolve_indirect(g: &mut CallGraph, module: &Module) {
    use std::collections::HashMap;
    let mut element_lookup: HashMap<(u32, u64), u32> = HashMap::new();
    for el in &module.elements {
        let Some(base) = el.offset else { continue };
        for (i, &fi) in el.func_indices.iter().enumerate() {
            element_lookup.insert((el.table_idx.0, base + i as u64), fi);
        }
    }
    let shims = crate::invoke_shims::InvokeShims::build(module);

    for f in &module.functions {
        if f.is_import {
            continue;
        }
        let Ok(ir) = wre_ir::lift_function(module, f.idx) else {
            continue;
        };
        let ir = wre_ir::propagate_constants(ir);

        let mut v = IndirectVisitor {
            caller: f.idx,
            element_lookup: &element_lookup,
            shims: &shims,
            resolved: Vec::new(),
            unresolved: 0,
        };
        for s in &ir.body {
            v.visit_stmt(s);
        }

        for callee in v.resolved {
            g.resolved_indirect_callees
                .entry(f.idx.0)
                .or_default()
                .push(callee);
            g.resolved_indirect_callers
                .entry(callee)
                .or_default()
                .push(f.idx.0);
        }
        if v.unresolved > 0 {
            g.unresolved_indirect_of.insert(f.idx.0, v.unresolved);
        }
    }
}

struct IndirectVisitor<'a> {
    caller: FuncIdx,
    element_lookup: &'a std::collections::HashMap<(u32, u64), u32>,
    shims: &'a crate::invoke_shims::InvokeShims,
    resolved: Vec<u32>,
    unresolved: u32,
}

impl IndirectVisitor<'_> {
    fn try_resolve(&mut self, table: u32, index: &wre_ir::Expr) {
        if let wre_ir::Expr::ConstI32(v) = index {
            let key = (table, *v as u32 as u64);
            if let Some(&callee) = self.element_lookup.get(&key) {
                self.resolved.push(callee);
                return;
            }
        }
        self.unresolved += 1;
    }

    /// Check if a `call func(args)` is really an Emscripten `invoke_*`
    /// shim with a constant first arg — if so, record the resolved
    /// target as if this were a direct indirect call.
    fn try_resolve_invoke(&mut self, callee: u32, args: &[wre_ir::Expr]) -> bool {
        if let Some((target, _rest)) = self.shims.resolve(callee, args) {
            self.resolved.push(target);
            true
        } else if self.shims.is_shim(callee) {
            // Shim call but index wasn't constant.
            self.unresolved += 1;
            true
        } else {
            false
        }
    }

    fn visit_stmt(&mut self, s: &wre_ir::Stmt) {
        use wre_ir::Stmt::*;
        match s {
            CallIndirect {
                table, index, args, ..
            } => {
                self.try_resolve(*table, index);
                for a in args {
                    self.visit_expr(a);
                }
            }
            Call { func, args } => {
                self.try_resolve_invoke(*func, args);
                for a in args {
                    self.visit_expr(a);
                }
            }
            CallMulti { args, .. } => {
                for a in args {
                    self.visit_expr(a);
                }
            }
            Block { body, .. } | Loop { body, .. } => {
                for s in body {
                    self.visit_stmt(s);
                }
            }
            If {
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
            LocalSet(_, e) | GlobalSet(_, e) | Drop(e) | BrIf(e, _) | BrTable(e, _, _) => {
                self.visit_expr(e);
            }
            Store { addr, value, .. } => {
                self.visit_expr(addr);
                self.visit_expr(value);
            }
            Return(vs) => {
                for e in vs {
                    self.visit_expr(e);
                }
            }
            MemoryCopy { dst, src, len } => {
                self.visit_expr(dst);
                self.visit_expr(src);
                self.visit_expr(len);
            }
            MemoryFill { dst, value, len } => {
                self.visit_expr(dst);
                self.visit_expr(value);
                self.visit_expr(len);
            }
            Nop | Unreachable | Br(_) | Unknown(_) => {}
        }
    }

    fn visit_expr(&mut self, e: &wre_ir::Expr) {
        use wre_ir::Expr::*;
        match e {
            CallIndirect {
                table, index, args, ..
            } => {
                self.try_resolve(*table, index);
                for a in args {
                    self.visit_expr(a);
                }
            }
            Call { func, args } => {
                self.try_resolve_invoke(*func, args);
                for a in args {
                    self.visit_expr(a);
                }
            }
            LocalTee(_, inner) | Unary(_, inner) => self.visit_expr(inner),
            Binary(_, a, b) => {
                self.visit_expr(a);
                self.visit_expr(b);
            }
            Select(c, t, f) => {
                self.visit_expr(c);
                self.visit_expr(t);
                self.visit_expr(f);
            }
            Load { addr, .. } => self.visit_expr(addr),
            MemoryGrow(n) => self.visit_expr(n),
            _ => {}
        }
    }
}

impl core::fmt::Debug for IndirectVisitor<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IndirectVisitor")
            .field("caller", &self.caller)
            .field("resolved", &self.resolved.len())
            .field("unresolved", &self.unresolved)
            .finish()
    }
}
