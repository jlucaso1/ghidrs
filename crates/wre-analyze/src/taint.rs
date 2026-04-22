//! Taint tracking: propagate markers through the IR to discover how bytes
//! from a source (a function parameter, an import's buffer argument, a
//! memory region) flow through the code.
//!
//! Core concept: each value carries a [`TaintValue`] — `Clean` or
//! `Offset { source, offset }`. Pointer arithmetic keeps the source with
//! a shifted offset; loads inherit the taint with the memarg offset folded
//! in; stores to tainted addresses are recorded as write sites.
//!
//! The driver performs a **bounded inter-procedural BFS** over the call
//! graph: when a tainted value is passed as argument to a defined function,
//! that callee is queued for analysis with the corresponding parameter
//! initialised as tainted. Memoisation on `(func, tainted_params_bitset,
//! source_offsets)` prevents unbounded re-analysis.
//!
//! Scope limitations (honest):
//! - Loops are handled conservatively: taint propagates through the body
//!   but values written inside loops aren't remembered after the loop
//!   (since our const-prop-lite state already clears at control-flow
//!   boundaries).
//! - `call_indirect` targets are resolved through the call graph when
//!   possible; otherwise the call is reported as a "tainted indirect sink".
//! - Returns: a callee's return value is marked tainted if any of its
//!   tainted parameters reach the return statement (intra-procedural
//!   summary), but we don't propagate that back through caller-side
//!   state tracking in v1 (would require iterating until fixpoint).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;

use wre_core::{FuncIdx, Module};
use wre_ir::{BinOp, Expr, FunctionIr, Stmt};

// ------------------------------------------------------------------------
// Public data model
// ------------------------------------------------------------------------

/// Source of taint. Every live source gets a stable [`SourceId`] for
/// cross-referencing in the report.
#[derive(Debug, Clone)]
pub enum TaintSource {
    /// Treat the given parameter of the given function as tainted bytes.
    /// Example: `FunctionParam { func: "handle_packet", param: 0 }`.
    FunctionParam { func: FuncIdx, param: u32 },

    /// For every caller of `import`, mark the given argument as tainted on
    /// entry to that caller. This is the common "start at an I/O import"
    /// mode: use `ThroughImport { import: env.recv, arg: 1 }` to find every
    /// function that receives bytes from `recv`.
    ThroughImport { import: u32, arg: u32 },
}

/// Stable identifier for a taint source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SourceId(pub u32);

/// Abstract value tracked per local. The representation is deliberately
/// small: either clean, a single `(source, offset)` pair, or a "widened"
/// union when two flows meet — we don't track arbitrarily-many sources
/// per value, instead flattening to `Tainted` without an offset once the
/// set grows beyond one element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaintValue {
    Clean,
    /// Value is at `offset` bytes into the source. Pointer arithmetic keeps
    /// this shape; arbitrary transforms (multiplies, reinterprets, non-add
    /// binary ops on tainted values) widen to [`TaintValue::Derived`].
    Offset {
        source: SourceId,
        offset: i64,
    },
    /// Value was derived from one or more sources but the offset is no
    /// longer tracked precisely (e.g. after a multiply, or after a load
    /// whose address was derived from two taints).
    Derived {
        sources: Vec<SourceId>,
    },
}

impl TaintValue {
    pub fn is_tainted(&self) -> bool {
        !matches!(self, TaintValue::Clean)
    }

    pub fn sources(&self) -> Vec<SourceId> {
        match self {
            TaintValue::Clean => Vec::new(),
            TaintValue::Offset { source, .. } => vec![*source],
            TaintValue::Derived { sources } => sources.clone(),
        }
    }

    /// Join two taint values at a control-flow merge point.
    ///
    /// Semantics:
    /// - Clean ⊔ Clean = Clean
    /// - Clean ⊔ Tainted = **Derived** over the tainted side's sources.
    ///   ("Possibly tainted" preserves the sink-reaching property but
    ///   drops offset precision — we can't point to a single field.)
    /// - Offset{s,o} ⊔ Offset{s,o} (same) = Offset
    /// - Divergent taints = Derived over union of sources.
    pub fn join(a: &TaintValue, b: &TaintValue) -> TaintValue {
        match (a, b) {
            (TaintValue::Clean, TaintValue::Clean) => TaintValue::Clean,
            (TaintValue::Clean, other) | (other, TaintValue::Clean) => {
                let srcs = other.sources();
                if srcs.is_empty() {
                    TaintValue::Clean
                } else {
                    TaintValue::Derived { sources: srcs }
                }
            }
            (
                TaintValue::Offset {
                    source: sa,
                    offset: oa,
                },
                TaintValue::Offset {
                    source: sb,
                    offset: ob,
                },
            ) if sa == sb && oa == ob => a.clone(),
            _ => {
                let mut set: BTreeSet<SourceId> = BTreeSet::new();
                set.extend(a.sources());
                set.extend(b.sources());
                TaintValue::Derived {
                    sources: set.into_iter().collect(),
                }
            }
        }
    }
}

/// A single observed taint event.
#[derive(Debug, Clone)]
pub struct TaintSite {
    pub func: FuncIdx,
    pub kind: SiteKind,
    pub source: SourceId,
    /// Byte offset inside the source, when known.
    pub offset: Option<i64>,
    /// Access width in bytes (for loads/stores) or 0 otherwise.
    pub width: u32,
    /// Free-form description for display.
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteKind {
    /// Loaded a value from an address that was tainted (reading a field
    /// of the source buffer).
    ReadField,
    /// Stored something into a tainted address (writing a field of the
    /// source buffer — protocol builder/encoder).
    WriteField,
    /// Wrote a tainted value somewhere non-tainted (exfil of bytes).
    StoreTaintedValue,
    /// A tainted value was passed as argument to another function. The
    /// callee may or may not have been followed (see `followed`).
    PassedToCall {
        callee: u32,
        arg_idx: u32,
        is_import: bool,
        followed: bool,
    },
    /// A tainted value was returned from this function.
    ReturnedTainted,
    /// `memory.copy` or `memory.fill` with a tainted destination.
    BulkWrite { len_hint: Option<u32> },
    /// `memory.copy` with a tainted source.
    BulkRead { len_hint: Option<u32> },
}

#[derive(Debug, Clone)]
pub struct TaintReport {
    pub sources: Vec<TaintSourceRecord>,
    pub sites: Vec<TaintSite>,
    /// functions we traversed during this analysis
    pub funcs_analysed: Vec<FuncIdx>,
    /// functions skipped because of depth / memoisation / unresolved indirect
    pub funcs_skipped: Vec<(FuncIdx, String)>,
}

#[derive(Debug, Clone)]
pub struct TaintSourceRecord {
    pub id: SourceId,
    pub description: String,
    /// Where it originated (e.g. `entry of func[391], param 0`).
    pub entry: TaintEntry,
}

/// An "entry": a function plus a map of which of its params are tainted
/// and with which `(source, offset)`. Used for both BFS queueing and
/// memoisation keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TaintEntry {
    pub func: FuncIdx,
    /// `param_idx -> (source, offset)`. Only params with taint appear.
    pub tainted: BTreeMap<u32, (SourceId, i64)>,
}

// ------------------------------------------------------------------------
// Driver
// ------------------------------------------------------------------------

/// Run taint analysis starting from the given sources. `max_depth` caps
/// the inter-procedural BFS depth (0 = source functions only, 1 = + direct
/// callees, etc.).
pub fn analyse(module: &Module, sources: &[TaintSource], max_depth: u32) -> TaintReport {
    let mut driver = Driver::new(module);
    for src in sources {
        driver.add_source(src.clone());
    }
    driver.run(max_depth);
    driver.finish()
}

/// Analysis summary for one `TaintEntry`. Computed during the BFS pass
/// and consulted by the walker in subsequent passes when encountering
/// `Expr::Call` to propagate tainted return values back into callers.
#[derive(Debug, Clone, Default)]
pub struct CallSummary {
    /// Values returned by this function when invoked with the
    /// `tainted` parameters from the entry. `None` means no tainted
    /// returns were observed; otherwise the most specific value seen.
    pub return_taint: Option<TaintValue>,
    /// Raw `(source, offset)` pairs observed at `return` sites — kept
    /// for debugging / union recomputation.
    pub tainted_returns: Vec<(SourceId, i64)>,
}

struct Driver<'a> {
    module: &'a Module,
    ir_cache: HashMap<u32, Rc<FunctionIr>>,
    shims: crate::invoke_shims::InvokeShims,

    next_source_id: u32,
    source_records: Vec<TaintSourceRecord>,

    /// BFS queue of (entry, remaining depth).
    queue: VecDeque<(TaintEntry, u32)>,
    /// Summary per analysed entry. Populated during pass 1; consulted by
    /// walker in pass 2+ to propagate return-value taints.
    analysed: HashMap<TaintEntry, CallSummary>,
    skipped: Vec<(FuncIdx, String)>,
    sites: Vec<TaintSite>,
}

impl<'a> Driver<'a> {
    fn new(module: &'a Module) -> Self {
        Self {
            module,
            ir_cache: HashMap::new(),
            shims: crate::invoke_shims::InvokeShims::build(module),
            next_source_id: 0,
            source_records: Vec::new(),
            queue: VecDeque::new(),
            analysed: HashMap::new(),
            skipped: Vec::new(),
            sites: Vec::new(),
        }
    }

    fn fresh_source_id(&mut self) -> SourceId {
        let id = SourceId(self.next_source_id);
        self.next_source_id += 1;
        id
    }

    fn add_source(&mut self, src: TaintSource) {
        match src {
            TaintSource::FunctionParam { func, param } => {
                let sid = self.fresh_source_id();
                let mut tainted = BTreeMap::new();
                tainted.insert(param, (sid, 0));
                let entry = TaintEntry { func, tainted };
                let desc = format!("{} param {param}", self.module.func_display_name(func));
                self.source_records.push(TaintSourceRecord {
                    id: sid,
                    description: desc,
                    entry: entry.clone(),
                });
                self.queue.push_back((entry, u32::MAX));
            }
            TaintSource::ThroughImport { import, arg } => {
                // For every defined function, if it directly calls this
                // import passing arg through a parameter, treat that
                // parameter as the source. Common case: a caller wrapping
                // recv(..., buf, len) where `buf` is the caller's param.
                //
                // For simplicity v1: we seed all defined-function *params*
                // that appear to flow into the import's argument as roots.
                // Discovering this precisely is itself a dataflow problem,
                // so for now we use a syntactic heuristic: look for direct
                // calls to the import and check whether `args[arg]` is
                // `LocalGet(p)` (or LocalTee).
                let sid = self.fresh_source_id();
                let desc = format!(
                    "through import {}, arg {arg}",
                    self.module
                        .functions
                        .get(import as usize)
                        .map(|_| self.module.func_display_name(FuncIdx(import)))
                        .unwrap_or_else(|| format!("func[{import}]"))
                );
                let mut any_entry = false;
                for f in &self.module.functions {
                    if f.is_import {
                        continue;
                    }
                    let Ok(ir) = self.ir_for(f.idx) else { continue };
                    if let Some(param) = find_import_arg_passthrough(&ir, import, arg) {
                        let mut tainted = BTreeMap::new();
                        tainted.insert(param, (sid, 0));
                        let entry = TaintEntry {
                            func: f.idx,
                            tainted,
                        };
                        any_entry = true;
                        self.queue.push_back((entry, u32::MAX));
                    }
                }
                self.source_records.push(TaintSourceRecord {
                    id: sid,
                    description: desc.clone(),
                    entry: TaintEntry {
                        func: FuncIdx(import),
                        tainted: BTreeMap::new(),
                    },
                });
                if !any_entry {
                    self.skipped.push((
                        FuncIdx(import),
                        format!("no direct passthrough callers of import {import} arg {arg}"),
                    ));
                }
            }
        }
    }

    fn ir_for(&mut self, idx: FuncIdx) -> Result<Rc<FunctionIr>, ()> {
        if let Some(ir) = self.ir_cache.get(&idx.0) {
            return Ok(Rc::clone(ir));
        }
        let ir = wre_ir::lift_function(self.module, idx).map_err(|_| ())?;
        let ir = Rc::new(wre_ir::propagate_constants(ir));
        self.ir_cache.insert(idx.0, Rc::clone(&ir));
        Ok(ir)
    }

    fn run(&mut self, max_depth: u32) {
        // ── Pass 1 ─── BFS: analyse each reachable entry once, collect
        // initial summaries. Sites recorded here may be stale (return-value
        // taints will be empty because callees aren't summarised yet) —
        // we clear them before the final pass.
        while let Some((entry, depth_budget)) = self.queue.pop_front() {
            if self.analysed.contains_key(&entry) {
                continue;
            }
            // Insert placeholder to break cycles (recursion sees None return).
            self.analysed.insert(entry.clone(), CallSummary::default());

            let (discovered, summary) = self.walk_entry_pass(&entry, /*record_sites=*/ false);
            // Key already present from the placeholder insert above; overwrite
            // in place to avoid re-cloning the BTreeMap inside `entry`.
            if let Some(slot) = self.analysed.get_mut(&entry) {
                *slot = summary;
            }

            if depth_budget > 0 {
                for d in discovered {
                    if d.is_import {
                        continue;
                    }
                    let next = TaintEntry {
                        func: FuncIdx(d.callee),
                        tainted: d.tainted_params,
                    };
                    if self.analysed.contains_key(&next) {
                        continue;
                    }
                    let next_depth = if depth_budget == u32::MAX {
                        max_depth
                    } else {
                        depth_budget.saturating_sub(1)
                    };
                    self.queue.push_back((next, next_depth));
                }
            }
        }

        // After BFS, the keyset of `analysed` is stable: `walk_entry_pass`
        // only reads summaries, and from here on we only overwrite existing
        // slots. Collect entries once and reuse for fixpoint + final pass.
        let entries: Vec<TaintEntry> = self.analysed.keys().cloned().collect();

        // ── Passes 2..N ─── Iterate: re-walk each entry using the
        // summaries from the previous pass. Stop when summaries stop
        // changing or we hit a bound. Three passes propagates return taint
        // up three call levels, which covers almost all real patterns.
        const MAX_FIXPOINT_PASSES: u32 = 3;
        for _ in 0..MAX_FIXPOINT_PASSES {
            let mut changed = false;
            for entry in &entries {
                let (_discovered, new_summary) =
                    self.walk_entry_pass(entry, /*record_sites=*/ false);
                let old_taint = self.analysed.get(entry).map(|s| &s.return_taint);
                if old_taint != Some(&new_summary.return_taint)
                    && let Some(slot) = self.analysed.get_mut(entry)
                {
                    *slot = new_summary;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        // ── Final pass ─── Walk once more, THIS time recording sites
        // using the converged summaries. Sites collected during pass 1
        // are discarded since they lacked return-taint propagation.
        self.sites.clear();
        for entry in &entries {
            self.walk_entry_pass(entry, /*record_sites=*/ true);
        }
    }

    /// Single walk of one entry. Returns discovered calls and a summary
    /// derived from the returns observed during the walk.
    fn walk_entry_pass(
        &mut self,
        entry: &TaintEntry,
        record_sites: bool,
    ) -> (Vec<DiscoveredCall>, CallSummary) {
        let Ok(ir) = self.ir_for(entry.func) else {
            self.skipped.push((entry.func, "could not lift".into()));
            return (Vec::new(), CallSummary::default());
        };

        let mut state: HashMap<u32, TaintValue> = HashMap::new();
        for (&param, &(sid, off)) in &entry.tainted {
            state.insert(
                param,
                TaintValue::Offset {
                    source: sid,
                    offset: off,
                },
            );
        }

        let mut walker = Walker {
            driver: self,
            current_func: entry.func,
            state,
            discovered: Vec::new(),
            tainted_returns: Vec::new(),
            record_sites,
        };
        for stmt in &ir.body {
            walker.visit_stmt(stmt);
        }
        let discovered = std::mem::take(&mut walker.discovered);
        let tainted_returns = std::mem::take(&mut walker.tainted_returns);
        let return_taint = derive_return_taint(&tainted_returns);
        let summary = CallSummary {
            return_taint,
            tainted_returns,
        };
        (discovered, summary)
    }

    fn finish(self) -> TaintReport {
        let mut analysed: Vec<FuncIdx> = self.analysed.keys().map(|e| e.func).collect();
        analysed.sort();
        analysed.dedup();
        TaintReport {
            sources: self.source_records,
            sites: self.sites,
            funcs_analysed: analysed,
            funcs_skipped: self.skipped,
        }
    }
}

/// Summarise a list of `(source, offset)` returns into a [`TaintValue`].
///
/// Behaviour:
/// - Empty list → `None` (no tainted returns observed).
/// - All pairs identical → `Offset{source, offset}` (precise single-source
///   return).
/// - Same source, different offsets → `Offset{source, offset}` using the
///   most common offset, else `Derived` over that one source.
/// - Multiple sources → `Derived` over the set.
fn derive_return_taint(returns: &[(SourceId, i64)]) -> Option<TaintValue> {
    if returns.is_empty() {
        return None;
    }
    let sources: BTreeSet<SourceId> = returns.iter().map(|(s, _)| *s).collect();
    if sources.len() == 1 {
        // Single source — see if all offsets agree.
        let first = returns[0];
        if returns.iter().all(|r| r.1 == first.1) {
            return Some(TaintValue::Offset {
                source: first.0,
                offset: first.1,
            });
        }
        // Divergent offsets from same source: widen to Derived.
        return Some(TaintValue::Derived {
            sources: sources.into_iter().collect(),
        });
    }
    Some(TaintValue::Derived {
        sources: sources.into_iter().collect(),
    })
}

/// True if the statement unconditionally transfers control out of the
/// containing basic block, making any state after it dead.
fn is_terminator(s: &Stmt) -> bool {
    matches!(
        s,
        Stmt::Br(_) | Stmt::Return(_) | Stmt::Unreachable | Stmt::BrTable(_, _, _)
    )
}

/// Return `Some(param_idx)` if `func`'s body has a direct call to `import`
/// where `args[arg_idx]` is `LocalGet(param_idx)`. Used to seed
/// [`TaintSource::ThroughImport`] entries.
fn find_import_arg_passthrough(ir: &FunctionIr, import: u32, arg_idx: u32) -> Option<u32> {
    fn scan_expr(e: &Expr, import: u32, arg_idx: u32) -> Option<u32> {
        match e {
            Expr::Call { func, args } if *func == import => {
                args.get(arg_idx as usize).and_then(local_of)
            }
            Expr::Call { args, .. } | Expr::CallIndirect { args, .. } => {
                args.iter().find_map(|a| scan_expr(a, import, arg_idx))
            }
            Expr::LocalTee(_, inner) | Expr::Unary(_, inner) => scan_expr(inner, import, arg_idx),
            Expr::Binary(_, a, b) => {
                scan_expr(a, import, arg_idx).or_else(|| scan_expr(b, import, arg_idx))
            }
            Expr::Select(c, t, f) => scan_expr(c, import, arg_idx)
                .or_else(|| scan_expr(t, import, arg_idx))
                .or_else(|| scan_expr(f, import, arg_idx)),
            Expr::Load { addr, .. } => scan_expr(addr, import, arg_idx),
            Expr::MemoryGrow(n) => scan_expr(n, import, arg_idx),
            _ => None,
        }
    }
    fn scan_stmt(s: &Stmt, import: u32, arg_idx: u32) -> Option<u32> {
        match s {
            Stmt::Call { func, args } if *func == import => {
                args.get(arg_idx as usize).and_then(local_of)
            }
            Stmt::Call { args, .. } | Stmt::CallMulti { args, .. } => {
                args.iter().find_map(|a| scan_expr(a, import, arg_idx))
            }
            Stmt::CallIndirect { index, args, .. } => scan_expr(index, import, arg_idx)
                .or_else(|| args.iter().find_map(|a| scan_expr(a, import, arg_idx))),
            Stmt::LocalSet(_, e)
            | Stmt::GlobalSet(_, e)
            | Stmt::Drop(e)
            | Stmt::BrIf(e, _)
            | Stmt::BrTable(e, _, _) => scan_expr(e, import, arg_idx),
            Stmt::Store { addr, value, .. } => {
                scan_expr(addr, import, arg_idx).or_else(|| scan_expr(value, import, arg_idx))
            }
            Stmt::Return(vs) => vs.iter().find_map(|e| scan_expr(e, import, arg_idx)),
            Stmt::Block { body, .. } | Stmt::Loop { body, .. } => {
                body.iter().find_map(|s| scan_stmt(s, import, arg_idx))
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => scan_expr(cond, import, arg_idx)
                .or_else(|| then_body.iter().find_map(|s| scan_stmt(s, import, arg_idx)))
                .or_else(|| else_body.iter().find_map(|s| scan_stmt(s, import, arg_idx))),
            Stmt::MemoryCopy { dst, src, len } => scan_expr(dst, import, arg_idx)
                .or_else(|| scan_expr(src, import, arg_idx))
                .or_else(|| scan_expr(len, import, arg_idx)),
            Stmt::MemoryFill { dst, value, len } => scan_expr(dst, import, arg_idx)
                .or_else(|| scan_expr(value, import, arg_idx))
                .or_else(|| scan_expr(len, import, arg_idx)),
            Stmt::Nop | Stmt::Unreachable | Stmt::Br(_) | Stmt::Unknown(_) => None,
        }
    }
    /// Accept `LocalGet(p)`, `LocalTee(p, ...)`, `LocalGet(p) + const`,
    /// and similar "pass a pointer derived from a local" patterns. Returns
    /// `p` so the caller seeds `p` as the tainted parameter; the +const
    /// offset is preserved by the taint walker later via pointer arithmetic.
    fn local_of(e: &Expr) -> Option<u32> {
        match e {
            Expr::LocalGet(p) => Some(*p),
            Expr::LocalTee(p, _) => Some(*p),
            Expr::Binary(BinOp::I32Add | BinOp::I32Sub | BinOp::I64Add | BinOp::I64Sub, lhs, rhs) => {
                match (lhs.as_ref(), rhs.as_ref()) {
                    (Expr::LocalGet(p), Expr::ConstI32(_))
                    | (Expr::LocalGet(p), Expr::ConstI64(_))
                    | (Expr::ConstI32(_), Expr::LocalGet(p))
                    | (Expr::ConstI64(_), Expr::LocalGet(p))
                    | (Expr::LocalTee(p, _), Expr::ConstI32(_))
                    | (Expr::LocalTee(p, _), Expr::ConstI64(_))
                    | (Expr::ConstI32(_), Expr::LocalTee(p, _))
                    | (Expr::ConstI64(_), Expr::LocalTee(p, _)) => Some(*p),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    ir.body.iter().find_map(|s| scan_stmt(s, import, arg_idx))
}

// ------------------------------------------------------------------------
// Walker (per-function)
// ------------------------------------------------------------------------

struct Walker<'a, 'b> {
    driver: &'a mut Driver<'b>,
    current_func: FuncIdx,
    state: HashMap<u32, TaintValue>,
    discovered: Vec<DiscoveredCall>,
    tainted_returns: Vec<(SourceId, i64)>,
    /// When `false`, the walk still populates `tainted_returns` / discovered
    /// calls but suppresses `self.driver.sites` appending. Pass 1 and
    /// fixpoint iterations use `false`; only the final pass records sites.
    record_sites: bool,
}

#[derive(Debug, Clone)]
struct DiscoveredCall {
    callee: u32,
    is_import: bool,
    tainted_params: BTreeMap<u32, (SourceId, i64)>,
}

impl Walker<'_, '_> {
    fn record(
        &mut self,
        kind: SiteKind,
        source: SourceId,
        offset: Option<i64>,
        width: u32,
        note: impl Into<String>,
    ) {
        if !self.record_sites {
            return;
        }
        self.driver.sites.push(TaintSite {
            func: self.current_func,
            kind,
            source,
            offset,
            width,
            note: note.into(),
        });
    }

    /// Best-effort evaluation of `expr`, producing its [`TaintValue`] in the
    /// current abstract state. Recurses into children so nested loads and
    /// call args are also reported.
    fn eval_expr(&mut self, e: &Expr) -> TaintValue {
        match e {
            Expr::Undef => TaintValue::Clean,
            Expr::ConstI32(_) | Expr::ConstI64(_) | Expr::ConstF32(_) | Expr::ConstF64(_) => {
                TaintValue::Clean
            }
            Expr::GlobalGet(_) | Expr::MemorySize | Expr::CallResult(_, _) => TaintValue::Clean,
            Expr::LocalGet(p) => self.state.get(p).cloned().unwrap_or(TaintValue::Clean),
            Expr::LocalTee(p, inner) => {
                let t = self.eval_expr(inner);
                self.state.insert(*p, t.clone());
                t
            }
            Expr::Unary(_, inner) => {
                // Unary ops generally destroy offset precision but keep source.
                let t = self.eval_expr(inner);
                widen_offset(t)
            }
            Expr::Binary(op, lhs, rhs) => {
                let lt = self.eval_expr(lhs);
                let rt = self.eval_expr(rhs);
                self.binary_taint(*op, &lt, &rt, lhs.as_ref(), rhs.as_ref())
            }
            Expr::Select(cond, t, f) => {
                let _ct = self.eval_expr(cond);
                let tt = self.eval_expr(t);
                let ft = self.eval_expr(f);
                TaintValue::join(&tt, &ft)
            }
            Expr::Load { addr, offset, op } => {
                let addr_t = self.eval_expr(addr);
                let width = op_width(*op);
                if let TaintValue::Offset {
                    source,
                    offset: base,
                } = &addr_t
                {
                    let total_off = base + *offset as i64;
                    self.record(
                        SiteKind::ReadField,
                        *source,
                        Some(total_off),
                        width,
                        format!(
                            "load {} from source[{total_off}..{end}]",
                            op_mnemonic(*op),
                            end = total_off + width as i64
                        ),
                    );
                    // The loaded value is itself tainted with the source and
                    // the same computed offset (we don't know the memory's
                    // contents but it came from the source region).
                    TaintValue::Offset {
                        source: *source,
                        offset: total_off,
                    }
                } else if addr_t.is_tainted() {
                    // Multi-source or widened — record without offset.
                    for sid in addr_t.sources() {
                        self.record(
                            SiteKind::ReadField,
                            sid,
                            None,
                            width,
                            format!("load {} from derived-tainted address", op_mnemonic(*op)),
                        );
                    }
                    TaintValue::Derived {
                        sources: addr_t.sources(),
                    }
                } else {
                    TaintValue::Clean
                }
            }
            Expr::MemoryGrow(n) => {
                self.eval_expr(n);
                TaintValue::Clean
            }
            Expr::Call { func, args } => {
                // Returns the callee's summarised return taint when available.
                self.handle_call(*func, args)
            }
            Expr::CallIndirect { args, .. } => {
                for a in args {
                    self.eval_expr(a);
                }
                TaintValue::Clean
            }
            Expr::Unknown(_, args) => {
                for a in args {
                    self.eval_expr(a);
                }
                TaintValue::Clean
            }
        }
    }

    fn binary_taint(
        &mut self,
        op: BinOp,
        lt: &TaintValue,
        rt: &TaintValue,
        lhs: &Expr,
        rhs: &Expr,
    ) -> TaintValue {
        use BinOp::*;
        // Pointer arithmetic: add/sub with constant keeps offset precision.
        match op {
            I32Add | I64Add => {
                if let (TaintValue::Offset { source, offset }, Some(k)) = (lt, const_of(rhs)) {
                    return TaintValue::Offset {
                        source: *source,
                        offset: offset + k,
                    };
                }
                if let (Some(k), TaintValue::Offset { source, offset }) = (const_of(lhs), rt) {
                    return TaintValue::Offset {
                        source: *source,
                        offset: offset + k,
                    };
                }
            }
            I32Sub | I64Sub => {
                if let (TaintValue::Offset { source, offset }, Some(k)) = (lt, const_of(rhs)) {
                    return TaintValue::Offset {
                        source: *source,
                        offset: offset - k,
                    };
                }
            }
            _ => {}
        }
        // Anything else collapses to derived taint (or clean).
        if lt.is_tainted() || rt.is_tainted() {
            let mut srcs: BTreeSet<SourceId> = BTreeSet::new();
            srcs.extend(lt.sources());
            srcs.extend(rt.sources());
            TaintValue::Derived {
                sources: srcs.into_iter().collect(),
            }
        } else {
            TaintValue::Clean
        }
    }

    fn handle_call(&mut self, callee: u32, args: &[Expr]) -> TaintValue {
        // If this call is an Emscripten `invoke_*` shim with a constant
        // first arg, redirect it as if the caller had directly invoked the
        // resolved target with the remaining args. This lets taint flow
        // through the C++ exception trampolines that embind emits.
        if let Some((resolved, rest)) = self.driver.shims.resolve(callee, args) {
            // Still evaluate the function-index arg so any stale taint on
            // it is visited (offsets only — it's a plain const though).
            if let Some(first) = args.first() {
                self.eval_expr(first);
            }
            let rest_cloned: Vec<Expr> = rest.to_vec();
            return self.handle_resolved_call(resolved, &rest_cloned, Some(callee));
        }
        self.handle_resolved_call(callee, args, None)
    }

    fn handle_resolved_call(
        &mut self,
        callee: u32,
        args: &[Expr],
        via_shim: Option<u32>,
    ) -> TaintValue {
        let is_import = self
            .driver
            .module
            .functions
            .get(callee as usize)
            .is_some_and(|f| f.is_import);

        let mut tainted_params: BTreeMap<u32, (SourceId, i64)> = BTreeMap::new();
        for (i, a) in args.iter().enumerate() {
            let t = self.eval_expr(a);
            match &t {
                TaintValue::Clean => {}
                TaintValue::Offset { source, offset } => {
                    let via_note = match via_shim {
                        Some(s) => {
                            format!(" via {}", self.driver.module.func_display_name(FuncIdx(s)))
                        }
                        None => String::new(),
                    };
                    self.record(
                        SiteKind::PassedToCall {
                            callee,
                            arg_idx: i as u32,
                            is_import,
                            followed: !is_import,
                        },
                        *source,
                        Some(*offset),
                        0,
                        format!(
                            "tainted value at source[{offset}] passed as arg {i} to {}{via_note}",
                            self.driver.module.func_display_name(FuncIdx(callee))
                        ),
                    );
                    tainted_params.insert(i as u32, (*source, *offset));
                }
                TaintValue::Derived { sources } => {
                    for sid in sources {
                        self.record(
                            SiteKind::PassedToCall {
                                callee,
                                arg_idx: i as u32,
                                is_import,
                                followed: !is_import,
                            },
                            *sid,
                            None,
                            0,
                            format!(
                                "derived-tainted value passed as arg {i} to {}",
                                self.driver.module.func_display_name(FuncIdx(callee))
                            ),
                        );
                    }
                }
            }
        }

        if !is_import && !tainted_params.is_empty() {
            self.discovered.push(DiscoveredCall {
                callee,
                is_import,
                tainted_params: tainted_params.clone(),
            });
        }

        // Look up the callee's summary to propagate its return taint back
        // into the caller's expression tree. Imports have no summary;
        // they return Clean.
        if is_import {
            return TaintValue::Clean;
        }
        let key = TaintEntry {
            func: FuncIdx(callee),
            tainted: tainted_params,
        };
        self.driver
            .analysed
            .get(&key)
            .and_then(|s| s.return_taint.clone())
            .unwrap_or(TaintValue::Clean)
    }

    fn visit_stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Nop | Stmt::Unreachable | Stmt::Br(_) | Stmt::Unknown(_) => {}
            Stmt::LocalSet(p, e) => {
                let t = self.eval_expr(e);
                self.state.insert(*p, t);
            }
            Stmt::GlobalSet(_, e) => {
                let t = self.eval_expr(e);
                if t.is_tainted() {
                    for sid in t.sources() {
                        self.record(
                            SiteKind::StoreTaintedValue,
                            sid,
                            offset_of(&t),
                            0,
                            "tainted value written to global".to_string(),
                        );
                    }
                }
            }
            Stmt::Store {
                op,
                addr,
                value,
                offset,
            } => {
                let addr_t = self.eval_expr(addr);
                let value_t = self.eval_expr(value);
                let width = store_op_width(*op);
                if let TaintValue::Offset {
                    source,
                    offset: base,
                } = &addr_t
                {
                    let total_off = base + *offset as i64;
                    self.record(
                        SiteKind::WriteField,
                        *source,
                        Some(total_off),
                        width,
                        format!(
                            "store {} to source[{total_off}..{end}]",
                            store_op_mnemonic(*op),
                            end = total_off + width as i64
                        ),
                    );
                }
                if value_t.is_tainted() {
                    for sid in value_t.sources() {
                        self.record(
                            SiteKind::StoreTaintedValue,
                            sid,
                            offset_of(&value_t),
                            width,
                            String::from("tainted value written to memory"),
                        );
                    }
                }
            }
            Stmt::Drop(e) => {
                self.eval_expr(e);
            }
            Stmt::Call { func, args } => {
                // Return value discarded at statement level, but side
                // effects (records + summary update) still flow.
                let _ = self.handle_call(*func, args);
            }
            Stmt::CallMulti { func, args, .. } => {
                let _ = self.handle_call(*func, args);
            }
            Stmt::CallIndirect { index, args, .. } => {
                self.eval_expr(index);
                for a in args {
                    self.eval_expr(a);
                }
            }
            Stmt::Return(vs) => {
                for e in vs {
                    let t = self.eval_expr(e);
                    match &t {
                        TaintValue::Offset { source, offset } => {
                            self.record(
                                SiteKind::ReturnedTainted,
                                *source,
                                Some(*offset),
                                0,
                                format!("returned tainted value at source[{offset}]"),
                            );
                            self.tainted_returns.push((*source, *offset));
                        }
                        TaintValue::Derived { sources } => {
                            // Capture derived taint too — record one site per
                            // source and, critically, contribute each source
                            // to `tainted_returns` so the summary widens to
                            // Derived. Offset is lost (join collapsed it).
                            for sid in sources {
                                self.record(
                                    SiteKind::ReturnedTainted,
                                    *sid,
                                    None,
                                    0,
                                    String::from("returned derived-tainted value"),
                                );
                                // Sentinel offset of 0 is a best effort; the
                                // summariser uses the set of unique sources
                                // to widen regardless of offset.
                                self.tainted_returns.push((*sid, 0));
                            }
                        }
                        TaintValue::Clean => {}
                    }
                }
            }
            Stmt::Block { body, .. } => {
                // WASM locals are function-scoped; `block ... end` is purely a
                // branch target, not a variable scope. Assignments inside
                // persist after the block. For a `br` exit mid-block we'd
                // lose the intermediate state — but taint only flows forward,
                // so the worst case is slight over-approximation.
                for st in body {
                    self.visit_stmt(st);
                }
            }
            Stmt::Loop { body, .. } => {
                // Loops: values inside can be overwritten on each iteration.
                // Walking once gives a reasonable snapshot; any local that
                // was tainted before the loop stays tainted after, plus
                // anything the body sets persists.
                for st in body {
                    self.visit_stmt(st);
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.eval_expr(cond);
                let saved = self.state.clone();

                // Then-branch: track whether it terminated in a way that
                // makes its post-state irrelevant (br/return/unreachable).
                let then_state = {
                    let mut terminated = false;
                    for st in then_body {
                        self.visit_stmt(st);
                        if is_terminator(st) {
                            terminated = true;
                            break;
                        }
                    }
                    if terminated {
                        None
                    } else {
                        Some(self.state.clone())
                    }
                };

                // Reset for else-branch.
                self.state = saved.clone();
                let else_state = {
                    let mut terminated = false;
                    let has_else = !else_body.is_empty();
                    for st in else_body {
                        self.visit_stmt(st);
                        if is_terminator(st) {
                            terminated = true;
                            break;
                        }
                    }
                    if !has_else {
                        // No else-branch: fall-through state = saved.
                        Some(saved)
                    } else if terminated {
                        None
                    } else {
                        Some(self.state.clone())
                    }
                };

                // Merge live branch states. If both terminated, the
                // post-if state is unreachable — leave state empty.
                match (then_state, else_state) {
                    (Some(t), Some(e)) => {
                        let mut merged: HashMap<u32, TaintValue> = HashMap::new();
                        let keys: HashSet<u32> = t.keys().chain(e.keys()).copied().collect();
                        for k in keys {
                            let a = t.get(&k).cloned().unwrap_or(TaintValue::Clean);
                            let b = e.get(&k).cloned().unwrap_or(TaintValue::Clean);
                            let j = TaintValue::join(&a, &b);
                            if j != TaintValue::Clean {
                                merged.insert(k, j);
                            }
                        }
                        self.state = merged;
                    }
                    (Some(s), None) | (None, Some(s)) => {
                        // Only one branch falls through — its state wins.
                        self.state = s;
                    }
                    (None, None) => {
                        self.state.clear();
                    }
                }
            }
            Stmt::BrIf(e, _) => {
                self.eval_expr(e);
            }
            Stmt::BrTable(e, _, _) => {
                self.eval_expr(e);
            }
            Stmt::MemoryCopy { dst, src, len } => {
                let dst_t = self.eval_expr(dst);
                let src_t = self.eval_expr(src);
                self.eval_expr(len);
                let len_hint = const_of(len).and_then(|v| u32::try_from(v).ok());
                if let TaintValue::Offset { source, offset } = &dst_t {
                    self.record(
                        SiteKind::BulkWrite { len_hint },
                        *source,
                        Some(*offset),
                        len_hint.unwrap_or(0),
                        format!("memory.copy: dst=source[{offset}..]"),
                    );
                }
                if let TaintValue::Offset { source, offset } = &src_t {
                    self.record(
                        SiteKind::BulkRead { len_hint },
                        *source,
                        Some(*offset),
                        len_hint.unwrap_or(0),
                        format!("memory.copy: src=source[{offset}..]"),
                    );
                }
            }
            Stmt::MemoryFill { dst, value, len } => {
                let dst_t = self.eval_expr(dst);
                self.eval_expr(value);
                let len_hint = const_of(len).and_then(|v| u32::try_from(v).ok());
                if let TaintValue::Offset { source, offset } = &dst_t {
                    self.record(
                        SiteKind::BulkWrite { len_hint },
                        *source,
                        Some(*offset),
                        len_hint.unwrap_or(0),
                        format!("memory.fill: dst=source[{offset}..]"),
                    );
                }
            }
        }
    }
}

// ------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------

fn widen_offset(v: TaintValue) -> TaintValue {
    match v {
        TaintValue::Offset { source, .. } => TaintValue::Derived {
            sources: vec![source],
        },
        other => other,
    }
}

fn offset_of(v: &TaintValue) -> Option<i64> {
    match v {
        TaintValue::Offset { offset, .. } => Some(*offset),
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

fn op_width(op: wre_ir::LoadOp) -> u32 {
    use wre_ir::LoadOp::*;
    match op {
        I32_8S | I32_8U | I64_8S | I64_8U => 1,
        I32_16S | I32_16U | I64_16S | I64_16U => 2,
        I32 | I64_32S | I64_32U | F32 => 4,
        I64 | F64 => 8,
    }
}

fn store_op_width(op: wre_ir::StoreOp) -> u32 {
    use wre_ir::StoreOp::*;
    match op {
        I32_8 | I64_8 => 1,
        I32_16 | I64_16 => 2,
        I32 | I64_32 | F32 => 4,
        I64 | F64 => 8,
    }
}

fn op_mnemonic(op: wre_ir::LoadOp) -> &'static str {
    use wre_ir::LoadOp::*;
    match op {
        I32 => "i32",
        I64 => "i64",
        F32 => "f32",
        F64 => "f64",
        I32_8S => "i8",
        I32_8U => "u8",
        I32_16S => "i16",
        I32_16U => "u16",
        I64_8S => "i8",
        I64_8U => "u8",
        I64_16S => "i16",
        I64_16U => "u16",
        I64_32S => "i32",
        I64_32U => "u32",
    }
}

fn store_op_mnemonic(op: wre_ir::StoreOp) -> &'static str {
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

// ------------------------------------------------------------------------
// Report summarisation
// ------------------------------------------------------------------------

/// Collapse a [`TaintReport`] into a per-function summary with inferred
/// struct layouts where byte-range coverage is dense.
pub fn summarise(report: &TaintReport) -> TaintSummary {
    use std::collections::BTreeMap as Map;
    let mut per_func: Map<u32, FuncSummary> = Map::new();
    for s in &report.sites {
        let f = per_func.entry(s.func.0).or_default();
        match &s.kind {
            SiteKind::ReadField => {
                if let Some(off) = s.offset {
                    f.reads.push((off, s.width, s.source));
                }
            }
            SiteKind::WriteField => {
                if let Some(off) = s.offset {
                    f.writes.push((off, s.width, s.source));
                }
            }
            SiteKind::PassedToCall {
                callee,
                arg_idx,
                is_import,
                followed,
            } => {
                f.passes.push(CallPass {
                    callee: *callee,
                    arg_idx: *arg_idx,
                    offset: s.offset,
                    source: s.source,
                    is_import: *is_import,
                    followed: *followed,
                });
            }
            SiteKind::BulkWrite { len_hint } => {
                if let Some(off) = s.offset {
                    f.bulk_writes.push((off, *len_hint, s.source));
                }
            }
            SiteKind::BulkRead { len_hint } => {
                if let Some(off) = s.offset {
                    f.bulk_reads.push((off, *len_hint, s.source));
                }
            }
            SiteKind::StoreTaintedValue | SiteKind::ReturnedTainted => {
                f.exfiltration_sites += 1;
            }
        }
    }
    // Merge per-source per-func coverage into struct suggestions.
    for fs in per_func.values_mut() {
        fs.reads.sort();
        fs.writes.sort();
    }
    TaintSummary { per_func }
}

#[derive(Debug, Default, Clone)]
pub struct FuncSummary {
    pub reads: Vec<(i64, u32, SourceId)>,
    pub writes: Vec<(i64, u32, SourceId)>,
    pub passes: Vec<CallPass>,
    pub bulk_writes: Vec<(i64, Option<u32>, SourceId)>,
    pub bulk_reads: Vec<(i64, Option<u32>, SourceId)>,
    pub exfiltration_sites: u32,
}

#[derive(Debug, Clone)]
pub struct CallPass {
    pub callee: u32,
    pub arg_idx: u32,
    pub offset: Option<i64>,
    pub source: SourceId,
    pub is_import: bool,
    pub followed: bool,
}

#[derive(Debug, Clone)]
pub struct TaintSummary {
    pub per_func: std::collections::BTreeMap<u32, FuncSummary>,
}
