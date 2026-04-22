//! Backward taint: given a sink, find every function that writes to the
//! data that eventually lands there.
//!
//! Complements the forward taint in [`crate::taint`]. Where forward taint
//! asks "starting from source S, where do its bytes flow?", backward
//! taint asks "arriving at sink K, where did those bytes come from?".
//!
//! Algorithm (inter-procedural BFS in reverse):
//!
//! 1. Seed: a sink is specified as `{ import, arg_idx }` (the argument
//!    position of an import whose incoming bytes we care about, e.g. the
//!    buffer passed to `send`).
//!
//! 2. For every defined function `F` that directly calls the import,
//!    identify the call-site and the expression tree of `args[arg_idx]`.
//!    Map that expression back to the parameter(s) of `F` it depends on.
//!    Those parameters become the next level of sinks: "data flowing
//!    into param P of F reaches the original sink".
//!
//! 3. Iterate: for each (func, param) sink, find every caller of that
//!    function; for each caller, inspect its `call F(args)` site; the
//!    argument at position `param` becomes a new expression to resolve
//!    to local(s). Repeat.
//!
//! 4. Along the way, record every **write site** — `Store { addr, value }`
//!    or `LocalSet(L, v)` — whose destination is transitively a sink.
//!    These are the "writers" the caller of the backward analysis wants.
//!
//! Limitations:
//! - Expression-to-local resolution: we only resolve `LocalGet(p)`,
//!   `LocalTee(p, _)`, and `LocalGet(p) ± const`. More complex pointer
//!   arithmetic (e.g. `p + q` with both tainted) widens to "any write
//!   to p or q contributes".
//! - We don't propagate through structures written via `memory.copy`
//!   into an already-sunk buffer — those are emitted as bulk-write
//!   sites but without byte-level precision.
//! - `call_indirect` is resolved when the index is const (via invoke_*
//!   trampolines handled by [`crate::invoke_shims`]); otherwise the
//!   trail stops at the dispatch boundary.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;

use wre_core::{FuncIdx, Module};
use wre_ir::{BinOp, Expr, FunctionIr, Stmt};

/// A place where data "lands": the argument of an import, the parameter
/// of a defined function, or a specific memory location.
#[derive(Debug, Clone)]
pub enum SinkSpec {
    /// Every caller of the given import that passes data as `arg_idx` of it.
    Import { import: u32, arg_idx: u32 },
    /// Parameter of a specific defined function.
    FuncParam { func: FuncIdx, param: u32 },
}

/// One write observed while walking back from the sink.
#[derive(Debug, Clone)]
pub struct WriteSite {
    pub func: FuncIdx,
    pub kind: WriteKind,
    /// Which level of the back-propagation is this: 0 = same function as
    /// the direct caller of the sink, 1 = caller of that, etc.
    pub depth: u32,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteKind {
    /// `*(tainted_addr + offset) = value` — writes a field of the
    /// sink-bound buffer.
    Store {
        offset: i64,
        width: u32,
        is_store_of_const: bool,
    },
    /// `local.set(L, v)` where L is a sink-local.
    LocalAssign { local: u32 },
    /// `memory.copy(dst_is_sink, src, n)` — bulk fill.
    BulkWrite { len_hint: Option<u32> },
    /// `call target(..., sink_local, ...)` — the sink value was passed
    /// through; we record this so the trail is visible.
    PassedFurther { callee: u32, arg_idx: u32 },
}

#[derive(Debug, Clone)]
pub struct BackwardReport {
    pub sink: String,
    /// Every function along the back-propagation, at what depth.
    pub funcs: BTreeMap<u32, u32>,
    pub sites: Vec<WriteSite>,
}

/// Run backward taint analysis from the given sink. Returns every write
/// site observed back along the call graph, up to `max_depth` levels.
pub fn analyse(module: &Module, sink: SinkSpec, max_depth: u32) -> BackwardReport {
    let mut driver = Driver::new(module);
    driver.seed(sink.clone());
    driver.run(max_depth);
    driver.finish(sink)
}

// -------------------------------------------------------------------------
// Internals
// -------------------------------------------------------------------------

/// A back-sink entry: "param `param` of function `func` receives data
/// that eventually reaches the original sink".
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SinkEntry {
    func: FuncIdx,
    /// Either a specific parameter or "any write to this local".
    local: u32,
}

struct Driver<'a> {
    module: &'a Module,
    ir_cache: HashMap<u32, Rc<FunctionIr>>,
    shims: crate::invoke_shims::InvokeShims,

    queue: VecDeque<(SinkEntry, u32)>,
    visited: HashSet<SinkEntry>,
    funcs_seen: BTreeMap<u32, u32>,
    sites: Vec<WriteSite>,
}

impl<'a> Driver<'a> {
    fn new(module: &'a Module) -> Self {
        Self {
            module,
            ir_cache: HashMap::new(),
            shims: crate::invoke_shims::InvokeShims::build(module),
            queue: VecDeque::new(),
            visited: HashSet::new(),
            funcs_seen: BTreeMap::new(),
            sites: Vec::new(),
        }
    }

    fn ir_for(&mut self, idx: FuncIdx) -> Option<Rc<FunctionIr>> {
        if let Some(ir) = self.ir_cache.get(&idx.0) {
            return Some(Rc::clone(ir));
        }
        let ir = wre_ir::lift_function(self.module, idx).ok()?;
        let ir = Rc::new(wre_ir::propagate_constants(ir));
        self.ir_cache.insert(idx.0, Rc::clone(&ir));
        Some(ir)
    }

    fn seed(&mut self, sink: SinkSpec) {
        match sink {
            SinkSpec::Import { import, arg_idx } => {
                // For each function that directly calls `import`, find the
                // local(s) whose value flows into the `arg_idx` slot.
                let defined_funcs: Vec<FuncIdx> = self
                    .module
                    .functions
                    .iter()
                    .filter(|f| !f.is_import)
                    .map(|f| f.idx)
                    .collect();
                for fi in defined_funcs {
                    let Some(ir) = self.ir_for(fi) else { continue };
                    let mut found: Vec<u32> = Vec::new();
                    find_locals_reaching_callarg(
                        &ir.body,
                        import,
                        arg_idx,
                        &self.shims,
                        &mut found,
                    );
                    for local in found {
                        let entry = SinkEntry { func: fi, local };
                        self.queue.push_back((entry, 0));
                    }
                }
            }
            SinkSpec::FuncParam { func, param } => {
                let entry = SinkEntry { func, local: param };
                self.queue.push_back((entry, 0));
            }
        }
    }

    fn run(&mut self, max_depth: u32) {
        while let Some((entry, depth)) = self.queue.pop_front() {
            if !self.visited.insert(entry.clone()) {
                continue;
            }
            self.funcs_seen
                .entry(entry.func.0)
                .and_modify(|d| {
                    if depth < *d {
                        *d = depth;
                    }
                })
                .or_insert(depth);

            let Some(ir) = self.ir_for(entry.func) else {
                continue;
            };

            // Record writes to `entry.local` within this function.
            record_writes_to_local(&ir.body, entry.func, entry.local, depth, &mut self.sites);

            // Only walk upward to callers if the entry's local is a param
            // (not a regular local) — otherwise we'd scan callers for writes
            // to our internal locals, which isn't meaningful inter-procedurally.
            if entry.local >= ir.num_params {
                continue;
            }

            if depth >= max_depth {
                continue;
            }

            // Find callers that pass data as this parameter.
            for caller in &self.module.functions {
                if caller.is_import {
                    continue;
                }
                let caller_idx = caller.idx;
                if caller_idx == entry.func {
                    continue;
                }
                let Some(caller_ir) = self.ir_for(caller_idx) else {
                    continue;
                };
                let mut found: Vec<u32> = Vec::new();
                find_locals_reaching_callarg(
                    &caller_ir.body,
                    entry.func.0,
                    entry.local,
                    &self.shims,
                    &mut found,
                );
                for local in found {
                    let next_entry = SinkEntry {
                        func: caller_idx,
                        local,
                    };
                    if self.visited.contains(&next_entry) {
                        continue;
                    }
                    self.sites.push(WriteSite {
                        func: caller_idx,
                        depth,
                        kind: WriteKind::PassedFurther {
                            callee: entry.func.0,
                            arg_idx: entry.local,
                        },
                        note: format!(
                            "{} passes local {} as arg {} to {}",
                            self.module.func_display_name(caller_idx),
                            local,
                            entry.local,
                            self.module.func_display_name(entry.func)
                        ),
                    });
                    self.queue.push_back((next_entry, depth + 1));
                }
            }
        }
    }

    fn finish(self, sink: SinkSpec) -> BackwardReport {
        let desc = match &sink {
            SinkSpec::Import { import, arg_idx } => format!(
                "import {} arg {arg_idx}",
                self.module.func_display_name(FuncIdx(*import))
            ),
            SinkSpec::FuncParam { func, param } => {
                format!("{} param {param}", self.module.func_display_name(*func))
            }
        };
        BackwardReport {
            sink: desc,
            funcs: self.funcs_seen,
            sites: self.sites,
        }
    }
}

/// Walk a function's body and record every write whose destination is the
/// given local. Writes include stores with `LocalGet(local) ± const`
/// addresses, direct `LocalSet(local, ...)`, and memory.copy/fill with
/// the local as destination.
fn record_writes_to_local(
    body: &[Stmt],
    func: FuncIdx,
    local: u32,
    depth: u32,
    sites: &mut Vec<WriteSite>,
) {
    fn visit(body: &[Stmt], func: FuncIdx, local: u32, depth: u32, sites: &mut Vec<WriteSite>) {
        for s in body {
            match s {
                Stmt::Store {
                    op,
                    addr,
                    value,
                    offset,
                } => {
                    if let Some((l, base_off)) = pointer_base(addr)
                        && l == local
                    {
                        let width = store_width(*op);
                        let total_off = base_off + *offset as i64;
                        let is_const = matches!(
                            value,
                            Expr::ConstI32(_)
                                | Expr::ConstI64(_)
                                | Expr::ConstF32(_)
                                | Expr::ConstF64(_)
                        );
                        sites.push(WriteSite {
                            func,
                            depth,
                            kind: WriteKind::Store {
                                offset: total_off,
                                width,
                                is_store_of_const: is_const,
                            },
                            note: format!(
                                "store {} to sink[{}..{}]",
                                store_mnemonic(*op),
                                total_off,
                                total_off + width as i64
                            ),
                        });
                    }
                }
                Stmt::LocalSet(i, _) if *i == local => {
                    sites.push(WriteSite {
                        func,
                        depth,
                        kind: WriteKind::LocalAssign { local: *i },
                        note: format!("local {} = <expr>", i),
                    });
                }
                Stmt::MemoryCopy { dst, len, .. } | Stmt::MemoryFill { dst, len, .. } => {
                    if let Some((l, _)) = pointer_base(dst)
                        && l == local
                    {
                        let hint = match len {
                            Expr::ConstI32(v) => Some(*v as u32),
                            Expr::ConstI64(v) => Some(*v as u32),
                            _ => None,
                        };
                        sites.push(WriteSite {
                            func,
                            depth,
                            kind: WriteKind::BulkWrite { len_hint: hint },
                            note: format!(
                                "bulk write to sink[0..{}]",
                                hint.map(|v| v.to_string()).unwrap_or_else(|| "?".into())
                            ),
                        });
                    }
                }
                Stmt::Block { body, .. } | Stmt::Loop { body, .. } => {
                    visit(body, func, local, depth, sites);
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    visit(then_body, func, local, depth, sites);
                    visit(else_body, func, local, depth, sites);
                }
                _ => {}
            }
        }
    }
    visit(body, func, local, depth, sites);
}

/// Walk a function's body looking for call sites whose `arg_idx`-th
/// argument resolves to one of the function's locals. Appends each
/// resolved local index to `out`.
///
/// Handles direct `Call` and Emscripten `invoke_*` shim calls.
fn find_locals_reaching_callarg(
    body: &[Stmt],
    callee: u32,
    arg_idx: u32,
    shims: &crate::invoke_shims::InvokeShims,
    out: &mut Vec<u32>,
) {
    fn visit_expr(
        e: &Expr,
        callee: u32,
        arg_idx: u32,
        shims: &crate::invoke_shims::InvokeShims,
        out: &mut Vec<u32>,
    ) {
        match e {
            Expr::Call { func, args } => {
                if *func == callee {
                    if let Some(arg) = args.get(arg_idx as usize)
                        && let Some(local) = expr_to_local(arg)
                    {
                        out.push(local);
                    }
                } else if let Some((resolved, rest)) = shims.resolve(*func, args)
                    && resolved == callee
                    && let Some(arg) = rest.get(arg_idx as usize)
                    && let Some(local) = expr_to_local(arg)
                {
                    out.push(local);
                }
                for a in args {
                    visit_expr(a, callee, arg_idx, shims, out);
                }
            }
            Expr::CallIndirect { args, .. } => {
                for a in args {
                    visit_expr(a, callee, arg_idx, shims, out);
                }
            }
            Expr::Binary(_, l, r) => {
                visit_expr(l, callee, arg_idx, shims, out);
                visit_expr(r, callee, arg_idx, shims, out);
            }
            Expr::Unary(_, inner) | Expr::LocalTee(_, inner) => {
                visit_expr(inner, callee, arg_idx, shims, out);
            }
            Expr::Select(c, t, f) => {
                visit_expr(c, callee, arg_idx, shims, out);
                visit_expr(t, callee, arg_idx, shims, out);
                visit_expr(f, callee, arg_idx, shims, out);
            }
            Expr::Load { addr, .. } => visit_expr(addr, callee, arg_idx, shims, out),
            Expr::MemoryGrow(n) => visit_expr(n, callee, arg_idx, shims, out),
            _ => {}
        }
    }
    fn visit_stmt(
        s: &Stmt,
        callee: u32,
        arg_idx: u32,
        shims: &crate::invoke_shims::InvokeShims,
        out: &mut Vec<u32>,
    ) {
        match s {
            Stmt::Call { func, args } | Stmt::CallMulti { func, args, .. } => {
                if *func == callee {
                    if let Some(arg) = args.get(arg_idx as usize)
                        && let Some(local) = expr_to_local(arg)
                    {
                        out.push(local);
                    }
                } else if let Some((resolved, rest)) = shims.resolve(*func, args)
                    && resolved == callee
                    && let Some(arg) = rest.get(arg_idx as usize)
                    && let Some(local) = expr_to_local(arg)
                {
                    out.push(local);
                }
                for a in args {
                    visit_expr(a, callee, arg_idx, shims, out);
                }
            }
            Stmt::CallIndirect { index, args, .. } => {
                visit_expr(index, callee, arg_idx, shims, out);
                for a in args {
                    visit_expr(a, callee, arg_idx, shims, out);
                }
            }
            Stmt::Block { body, .. } | Stmt::Loop { body, .. } => {
                for s in body {
                    visit_stmt(s, callee, arg_idx, shims, out);
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                visit_expr(cond, callee, arg_idx, shims, out);
                for s in then_body {
                    visit_stmt(s, callee, arg_idx, shims, out);
                }
                for s in else_body {
                    visit_stmt(s, callee, arg_idx, shims, out);
                }
            }
            Stmt::Store { addr, value, .. } => {
                visit_expr(addr, callee, arg_idx, shims, out);
                visit_expr(value, callee, arg_idx, shims, out);
            }
            Stmt::LocalSet(_, e)
            | Stmt::GlobalSet(_, e)
            | Stmt::Drop(e)
            | Stmt::BrIf(e, _)
            | Stmt::BrTable(e, _, _) => visit_expr(e, callee, arg_idx, shims, out),
            Stmt::Return(vs) => {
                for e in vs {
                    visit_expr(e, callee, arg_idx, shims, out);
                }
            }
            Stmt::MemoryCopy { dst, src, len } => {
                visit_expr(dst, callee, arg_idx, shims, out);
                visit_expr(src, callee, arg_idx, shims, out);
                visit_expr(len, callee, arg_idx, shims, out);
            }
            Stmt::MemoryFill { dst, value, len } => {
                visit_expr(dst, callee, arg_idx, shims, out);
                visit_expr(value, callee, arg_idx, shims, out);
                visit_expr(len, callee, arg_idx, shims, out);
            }
            _ => {}
        }
    }
    let mut collected: Vec<u32> = Vec::new();
    for s in body {
        visit_stmt(s, callee, arg_idx, shims, &mut collected);
    }
    // Dedup.
    let set: BTreeSet<u32> = collected.into_iter().collect();
    out.extend(set);
}

/// Resolve a pointer expression to `Some((local, offset))` when it's of the
/// form `LocalGet(l)`, `LocalTee(l, _)`, or `LocalGet(l) ± const`.
fn pointer_base(e: &Expr) -> Option<(u32, i64)> {
    match e {
        Expr::LocalGet(p) => Some((*p, 0)),
        Expr::LocalTee(p, _) => Some((*p, 0)),
        Expr::Binary(op, lhs, rhs)
            if matches!(
                op,
                BinOp::I32Add | BinOp::I64Add | BinOp::I32Sub | BinOp::I64Sub
            ) =>
        {
            let sign = if matches!(op, BinOp::I32Sub | BinOp::I64Sub) {
                -1
            } else {
                1
            };
            if let (Expr::LocalGet(p), Some(k)) = (lhs.as_ref(), const_of(rhs)) {
                return Some((*p, sign * k));
            }
            if matches!(op, BinOp::I32Add | BinOp::I64Add) {
                if let (Some(k), Expr::LocalGet(p)) = (const_of(lhs), rhs.as_ref()) {
                    return Some((*p, k));
                }
            }
            None
        }
        _ => None,
    }
}

/// True if `e` is a direct local reference (possibly with a constant offset).
fn expr_to_local(e: &Expr) -> Option<u32> {
    match e {
        Expr::LocalGet(p) => Some(*p),
        Expr::LocalTee(p, _) => Some(*p),
        Expr::Binary(BinOp::I32Add | BinOp::I64Add | BinOp::I32Sub | BinOp::I64Sub, lhs, rhs) => {
            match (lhs.as_ref(), rhs.as_ref()) {
                (Expr::LocalGet(p), Expr::ConstI32(_))
                | (Expr::LocalGet(p), Expr::ConstI64(_))
                | (Expr::ConstI32(_), Expr::LocalGet(p))
                | (Expr::ConstI64(_), Expr::LocalGet(p))
                | (Expr::LocalTee(p, _), Expr::ConstI32(_))
                | (Expr::LocalTee(p, _), Expr::ConstI64(_)) => Some(*p),
                _ => None,
            }
        }
        _ => None,
    }
}

fn const_of(e: &Expr) -> Option<i64> {
    match e {
        Expr::ConstI32(v) => Some(*v as i64),
        Expr::ConstI64(v) => Some(*v),
        _ => None,
    }
}

fn store_width(op: wre_ir::StoreOp) -> u32 {
    use wre_ir::StoreOp::*;
    match op {
        I32_8 | I64_8 => 1,
        I32_16 | I64_16 => 2,
        I32 | I64_32 | F32 => 4,
        I64 | F64 => 8,
    }
}

fn store_mnemonic(op: wre_ir::StoreOp) -> &'static str {
    use wre_ir::StoreOp::*;
    match op {
        I32 => "i32",
        I64 => "i64",
        F32 => "f32",
        F64 => "f64",
        I32_8 => "i8",
        I32_16 => "i16",
        I64_8 => "i8",
        I64_16 => "i16",
        I64_32 => "i32",
    }
}
