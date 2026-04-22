//! Stack-machine to expression-tree lifter.
//!
//! Single-pass: walks the operator stream and maintains a simulated value
//! stack. Each stack push is an [`Expr`]; side-effecting operators pop their
//! operands and emit a [`Stmt`]. Control-flow constructs (block/loop/if) are
//! kept structured — no CFG recovery needed because WASM already supplies the
//! structure.

use wasmparser::{BinaryReader, BlockType, Operator, OperatorsReader, ValType as WpValType};

use wre_core::{FuncIdx, FuncType, Module, ValType};

use crate::FunctionIr;
use crate::expr::{BinOp, Expr, LoadOp, UnOp};
use crate::stmt::{LabelId, Stmt, StoreOp};

#[derive(Debug)]
pub enum LiftError {
    NoBody,
    Read(String),
}

impl core::fmt::Display for LiftError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LiftError::NoBody => f.write_str("function has no body (import)"),
            LiftError::Read(s) => write!(f, "read error: {s}"),
        }
    }
}

impl std::error::Error for LiftError {}

/// Lift a single function from `module` into its [`FunctionIr`].
pub fn lift_function(module: &Module, idx: FuncIdx) -> Result<FunctionIr, LiftError> {
    let f = module
        .functions
        .get(idx.0 as usize)
        .ok_or(LiftError::NoBody)?;
    let body = f.body.as_ref().ok_or(LiftError::NoBody)?;
    let ftype = module
        .types
        .get(f.type_idx.0 as usize)
        .cloned()
        .unwrap_or_default();

    let mut locals: Vec<ValType> = ftype.params.clone();
    let num_params = locals.len() as u32;
    for (n, ty) in &body.locals {
        for _ in 0..*n {
            locals.push(*ty);
        }
    }
    let synth_base = locals.len() as u32;

    let bytes = module.body_slice(body);
    let reader = BinaryReader::new(bytes, body.body_offset);
    let ops = OperatorsReader::new(reader);

    let mut st = LifterState::new(module, synth_base);
    for op in ops {
        let op = op.map_err(|e| LiftError::Read(e.to_string()))?;
        st.step(&op);
    }

    let (body, warnings, synth_locals) = st.finish();
    // Append synth locals so the final `locals` array covers every index the
    // IR references.
    locals.extend(synth_locals);

    Ok(FunctionIr {
        func_idx: idx,
        locals,
        num_params,
        body,
        warnings,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Block,
    Loop,
    /// If-frame while we're in the `then` branch.
    IfThen,
    /// If-frame after we saw `else` and are in the `else` branch.
    IfElse,
}

struct BlockFrame {
    kind: FrameKind,
    label: LabelId,
    /// Statements accumulated in the *outer* scope before this block opened.
    saved_stmts: Vec<Stmt>,
    /// Stack depth at block entry. Values pushed inside the block are above this.
    saved_stack_depth: usize,
    /// Result values declared by this block (for block/if: result types; for
    /// loops: also result types — branches to the loop label use *param*
    /// types, tracked separately).
    result_tys: Vec<ValType>,
    /// Synthetic local indices (in the function's local index space) holding
    /// the result values of this block. One per element of `result_tys`. Used
    /// by `br`/fall-through to assign into, and by the outer scope to read out.
    result_locals: Vec<u32>,
    /// For loops: parameter types (values carried by `br $loop`). Empty for
    /// block/if.
    loop_param_tys: Vec<ValType>,
    /// Synthetic locals for loop-param carry (same length as loop_param_tys).
    loop_param_locals: Vec<u32>,
    /// `if`-specific: condition captured at block open.
    if_cond: Option<Expr>,
    /// `if`-specific: `then` statements captured when transitioning to `else`.
    if_then_stmts: Option<Vec<Stmt>>,
    /// Outer scope's `unreachable` flag, restored on close.
    saved_unreachable: bool,
}

impl BlockFrame {
    /// Number of values a `br` to this frame carries:
    /// - block/if: the result arity
    /// - loop: the param arity (br to loop label means "jump to top")
    fn br_arity(&self) -> usize {
        match self.kind {
            FrameKind::Loop => self.loop_param_tys.len(),
            _ => self.result_tys.len(),
        }
    }

    fn br_target_locals(&self) -> &[u32] {
        match self.kind {
            FrameKind::Loop => &self.loop_param_locals,
            _ => &self.result_locals,
        }
    }
}

struct LifterState<'a> {
    module: &'a Module,
    sim_stack: Vec<Expr>,
    current_stmts: Vec<Stmt>,
    block_stack: Vec<BlockFrame>,
    next_label: LabelId,
    warnings: Vec<String>,
    multi_call_id: u32,
    /// True when we're inside a region the WASM validator treats as
    /// "polymorphic stack" — after an `unreachable`, `br`, `br_table`,
    /// `return`, or `return_call*`. In that state we silently replace
    /// stack underflows with [`Expr::Undef`] instead of warning.
    unreachable: bool,
    /// Count of pops from an empty, *reachable* stack — genuine bugs.
    reachable_underflows: u32,
    /// Synthetic locals introduced by the lifter, beyond the function's
    /// WASM-declared locals. Holds block-result values and br-carrier temps.
    /// Indices start at `synth_base` in the function's local index space.
    synth_locals: Vec<ValType>,
    /// First synthetic local index (= num_params + num_declared_locals).
    synth_base: u32,
}

impl<'a> LifterState<'a> {
    fn new(module: &'a Module, synth_base: u32) -> Self {
        Self {
            module,
            sim_stack: Vec::with_capacity(16),
            current_stmts: Vec::new(),
            block_stack: Vec::new(),
            next_label: 0,
            warnings: Vec::new(),
            multi_call_id: 0,
            unreachable: false,
            reachable_underflows: 0,
            synth_locals: Vec::new(),
            synth_base,
        }
    }

    fn fresh_synth(&mut self, ty: ValType) -> u32 {
        let idx = self.synth_base + self.synth_locals.len() as u32;
        self.synth_locals.push(ty);
        idx
    }

    /// Convert wasmparser's blocktype to `(param_tys, result_tys)`.
    fn block_sig(&self, bt: &BlockType) -> (Vec<ValType>, Vec<ValType>) {
        match bt {
            BlockType::Empty => (Vec::new(), Vec::new()),
            BlockType::Type(vt) => (Vec::new(), vec![conv_val_type(vt)]),
            BlockType::FuncType(ti) => {
                let ft = self.type_by_idx(*ti).cloned().unwrap_or_default();
                (ft.params, ft.results)
            }
        }
    }

    fn finish(mut self) -> (Vec<Stmt>, Vec<String>, Vec<ValType>) {
        if !self.block_stack.is_empty() {
            self.warnings.push(format!(
                "unbalanced blocks at function end: {} open",
                self.block_stack.len()
            ));
        }
        if self.reachable_underflows > 0 {
            self.warnings.push(format!(
                "{} pop(s) from empty stack in reachable code — likely lifter bug",
                self.reachable_underflows
            ));
        }
        let body = core::mem::take(&mut self.current_stmts);
        (body, self.warnings, self.synth_locals)
    }

    fn emit(&mut self, s: Stmt) {
        self.current_stmts.push(s);
    }

    fn warn(&mut self, msg: impl Into<String>) {
        self.warnings.push(msg.into());
    }

    fn pop(&mut self) -> Expr {
        match self.sim_stack.pop() {
            Some(e) => e,
            None => {
                if !self.unreachable {
                    self.reachable_underflows += 1;
                }
                Expr::Undef
            }
        }
    }

    fn pop_n(&mut self, n: usize) -> Vec<Expr> {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(self.pop());
        }
        v.reverse();
        v
    }

    fn push(&mut self, e: Expr) {
        self.sim_stack.push(e);
    }

    fn func_type(&self, func_idx: u32) -> Option<&FuncType> {
        let f = self.module.functions.get(func_idx as usize)?;
        self.module.types.get(f.type_idx.0 as usize)
    }

    fn type_by_idx(&self, ti: u32) -> Option<&FuncType> {
        self.module.types.get(ti as usize)
    }

    fn fresh_label(&mut self) -> LabelId {
        let id = self.next_label;
        self.next_label += 1;
        id
    }

    fn open_block(&mut self, kind: FrameKind, bt: &BlockType, cond: Option<Expr>) {
        let label = self.fresh_label();
        let saved = core::mem::take(&mut self.current_stmts);
        let (param_tys, result_tys) = self.block_sig(bt);

        // For block parameters (common only with multi-value / typed blocks):
        // pop them from the stack here, emit assignments to synth locals,
        // and push LocalGets back. This way params behave as named values.
        let mut param_locals: Vec<u32> = Vec::with_capacity(param_tys.len());
        if !param_tys.is_empty() {
            // Pop in reverse (top of stack is last param).
            let mut vals: Vec<Expr> = (0..param_tys.len()).map(|_| self.pop()).collect();
            vals.reverse();
            for (v, ty) in vals.into_iter().zip(param_tys.iter().copied()) {
                let sl = self.fresh_synth(ty);
                self.current_stmts.push(Stmt::LocalSet(sl, v));
                param_locals.push(sl);
            }
            // Push the params back onto the stack as LocalGets so the block
            // body reads them like ordinary values.
            for sl in &param_locals {
                self.sim_stack.push(Expr::LocalGet(*sl));
            }
        }

        // Result locals: one synth local per declared result.
        let mut result_locals: Vec<u32> = Vec::with_capacity(result_tys.len());
        for ty in &result_tys {
            result_locals.push(self.fresh_synth(*ty));
        }

        let loop_param_tys = if matches!(kind, FrameKind::Loop) {
            param_tys.clone()
        } else {
            Vec::new()
        };
        let loop_param_locals = if matches!(kind, FrameKind::Loop) {
            param_locals.clone()
        } else {
            Vec::new()
        };

        let depth = self.sim_stack.len();
        let saved_unreachable = self.unreachable;
        self.block_stack.push(BlockFrame {
            kind,
            label,
            saved_stmts: saved,
            saved_stack_depth: depth,
            result_tys,
            result_locals,
            loop_param_tys,
            loop_param_locals,
            if_cond: cond,
            if_then_stmts: None,
            saved_unreachable,
        });
        // Entry to a block is *not* automatically reachable: if the outer
        // scope was dead (after a prior `br`/`unreachable`), the block is
        // dead too. We keep `self.unreachable` at its current value so
        // pops inside stay silent.
    }

    fn close_block(&mut self) {
        let Some(frame) = self.block_stack.pop() else {
            self.emit(Stmt::Unknown("stray end".into()));
            return;
        };

        let arity = frame.result_tys.len();
        let depth = frame.saved_stack_depth;
        let was_reachable_at_end = !self.unreachable;

        // If the block fell through normally (reachable at end) and declares
        // results, the top `arity` values on the sim stack are the block's
        // output. Emit assignments to the pre-allocated result locals so the
        // outer scope can read them back via LocalGet.
        //
        // If the block ended with a terminator (unreachable, br, return…),
        // the result locals were already written by that terminator; we
        // don't emit anything here.
        if was_reachable_at_end && arity > 0 {
            if self.sim_stack.len() >= depth + arity {
                // Pop the result values (top-first), then emit LocalSet in
                // *source* order so the emitted code assigns left-to-right.
                let mut vals: Vec<Expr> = (0..arity).map(|_| self.pop()).collect();
                vals.reverse();
                for (i, v) in vals.into_iter().enumerate() {
                    self.current_stmts
                        .push(Stmt::LocalSet(frame.result_locals[i], v));
                }
            } else {
                // Validator would have rejected this, but we stay defensive.
                for sl in &frame.result_locals {
                    self.current_stmts.push(Stmt::LocalSet(*sl, Expr::Undef));
                }
            }
        }

        // Drop any remaining stack values above the pre-block depth (rare;
        // happens when the body left extras without declaring result arity).
        while self.sim_stack.len() > depth {
            let v = self.sim_stack.pop().unwrap();
            self.current_stmts.push(Stmt::Drop(v));
        }

        let body = core::mem::replace(&mut self.current_stmts, frame.saved_stmts);
        // After the block ends, reachability resumes from the outer scope's
        // state at block-open time.
        self.unreachable = frame.saved_unreachable;

        // The outer scope's view of this block: `arity` synth locals now
        // hold the block's result. Push them as LocalGets so the next
        // instruction can consume them.
        for sl in &frame.result_locals {
            self.sim_stack.push(Expr::LocalGet(*sl));
        }

        let stmt = match frame.kind {
            FrameKind::Block => Stmt::Block {
                label: frame.label,
                body,
            },
            FrameKind::Loop => Stmt::Loop {
                label: frame.label,
                body,
            },
            FrameKind::IfThen => Stmt::If {
                cond: frame
                    .if_cond
                    .unwrap_or(Expr::Unknown("<missing cond>".into(), Vec::new())),
                label: frame.label,
                then_body: body,
                else_body: Vec::new(),
            },
            FrameKind::IfElse => Stmt::If {
                cond: frame
                    .if_cond
                    .unwrap_or(Expr::Unknown("<missing cond>".into(), Vec::new())),
                label: frame.label,
                then_body: frame.if_then_stmts.unwrap_or_default(),
                else_body: body,
            },
        };
        self.emit(stmt);
    }

    fn step(&mut self, op: &Operator<'_>) {
        use Operator::*;
        match op {
            // --- Control flow ---
            Unreachable => {
                self.emit(Stmt::Unreachable);
                self.unreachable = true;
            }
            Nop => self.emit(Stmt::Nop),

            Block { blockty } => self.open_block(FrameKind::Block, blockty, None),
            Loop { blockty } => self.open_block(FrameKind::Loop, blockty, None),
            If { blockty } => {
                let cond = self.pop();
                self.open_block(FrameKind::IfThen, blockty, Some(cond));
            }
            Else => {
                // Capture the frame state we need without holding a mut borrow
                // while we call self.pop().
                let (saved_depth, outer_unreachable, result_locals, arity): (
                    usize,
                    bool,
                    Vec<u32>,
                    usize,
                ) = {
                    let Some(frame) = self.block_stack.last() else {
                        self.warn("stray else");
                        return;
                    };
                    if !matches!(frame.kind, FrameKind::IfThen) {
                        self.warn("else without matching if-then");
                        return;
                    }
                    (
                        frame.saved_stack_depth,
                        frame.saved_unreachable,
                        frame.result_locals.clone(),
                        frame.result_tys.len(),
                    )
                };

                // If the then-branch fell through reachably and the if has
                // result arity, commit the tops-of-stack into the shared
                // result locals before entering the else branch.
                if !self.unreachable
                    && arity > 0
                    && self.sim_stack.len() >= saved_depth + arity
                {
                    let mut vals: Vec<Expr> = (0..arity).map(|_| self.pop()).collect();
                    vals.reverse();
                    for (i, v) in vals.into_iter().enumerate() {
                        self.current_stmts.push(Stmt::LocalSet(result_locals[i], v));
                    }
                }

                // Transition the frame kind and stash then-body statements.
                let frame = self.block_stack.last_mut().expect("checked above");
                frame.kind = FrameKind::IfElse;
                let then_body = core::mem::take(&mut self.current_stmts);
                frame.if_then_stmts = Some(then_body);

                self.sim_stack.truncate(saved_depth);
                // Else branch reachability = outer reachability.
                self.unreachable = outer_unreachable;
            }
            End => {
                if self.block_stack.is_empty() {
                    // Function-level end: anything left on the stack is the
                    // implicit return value.
                    if !self.sim_stack.is_empty() {
                        let vals = core::mem::take(&mut self.sim_stack);
                        self.emit(Stmt::Return(vals));
                    }
                    return;
                }
                self.close_block();
            }

            Br { relative_depth } => {
                self.lift_br(*relative_depth);
                self.unreachable = true;
            }
            BrIf { relative_depth } => {
                let cond = self.pop();
                self.lift_br_if(cond, *relative_depth);
            }
            BrTable { targets } => {
                let key = self.pop();
                let default = targets.default();
                let mut tgts: Vec<u32> = Vec::with_capacity(targets.len() as usize);
                for t in targets.targets().flatten() {
                    tgts.push(t);
                }
                // br_table targets all share the same arity. Use the default
                // target as the reference.
                let arity = self
                    .block_stack
                    .iter()
                    .rev()
                    .nth(default as usize)
                    .map(|f| f.br_arity())
                    .unwrap_or(0);
                if arity > 0 {
                    // We don't model per-case carrier routing yet.
                    self.warn("br_table with result arity >0 — targets lose carrier values");
                }
                self.emit(Stmt::BrTable(key, tgts, default));
                self.unreachable = true;
            }
            Return => {
                let vals = core::mem::take(&mut self.sim_stack);
                self.emit(Stmt::Return(vals));
                self.unreachable = true;
            }

            Call { function_index } => {
                let ft = self
                    .func_type(*function_index)
                    .cloned()
                    .unwrap_or_default();
                let args = self.pop_n(ft.params.len());
                match ft.results.len() {
                    0 => self.emit(Stmt::Call {
                        func: *function_index,
                        args,
                    }),
                    1 => self.push(Expr::Call {
                        func: *function_index,
                        args,
                    }),
                    n => {
                        let id = self.multi_call_id;
                        self.multi_call_id += 1;
                        self.emit(Stmt::CallMulti {
                            id,
                            func: *function_index,
                            args,
                        });
                        for i in 0..n as u32 {
                            self.push(Expr::CallResult(id, i));
                        }
                    }
                }
            }
            CallIndirect {
                type_index,
                table_index,
            } => {
                let ft = self.type_by_idx(*type_index).cloned().unwrap_or_default();
                let idx = self.pop();
                let args = self.pop_n(ft.params.len());
                match ft.results.len() {
                    0 => self.emit(Stmt::CallIndirect {
                        type_idx: *type_index,
                        table: *table_index,
                        index: idx,
                        args,
                    }),
                    1 => self.push(Expr::CallIndirect {
                        type_idx: *type_index,
                        table: *table_index,
                        index: Box::new(idx),
                        args,
                    }),
                    _ => {
                        self.warn("multi-result call_indirect not modelled — dropped");
                        self.emit(Stmt::Unknown(format!(
                            "multi-result call_indirect type={} table={}",
                            type_index, table_index
                        )));
                    }
                }
            }
            ReturnCall { function_index } => {
                let ft = self
                    .func_type(*function_index)
                    .cloned()
                    .unwrap_or_default();
                let args = self.pop_n(ft.params.len());
                self.emit(Stmt::Return(vec![Expr::Call {
                    func: *function_index,
                    args,
                }]));
                self.unreachable = true;
            }
            ReturnCallIndirect {
                type_index,
                table_index,
            } => {
                let ft = self.type_by_idx(*type_index).cloned().unwrap_or_default();
                let idx = self.pop();
                let args = self.pop_n(ft.params.len());
                self.emit(Stmt::Return(vec![Expr::CallIndirect {
                    type_idx: *type_index,
                    table: *table_index,
                    index: Box::new(idx),
                    args,
                }]));
                self.unreachable = true;
            }

            // --- Parametric ---
            Drop => {
                let v = self.pop();
                self.emit(Stmt::Drop(v));
            }
            Select | TypedSelect { .. } => {
                let c = self.pop();
                let f = self.pop();
                let t = self.pop();
                self.push(Expr::Select(Box::new(c), Box::new(t), Box::new(f)));
            }

            // --- Variable access ---
            LocalGet { local_index } => self.push(Expr::LocalGet(*local_index)),
            LocalSet { local_index } => {
                let v = self.pop();
                self.emit(Stmt::LocalSet(*local_index, v));
            }
            LocalTee { local_index } => {
                let v = self.pop();
                self.push(Expr::LocalTee(*local_index, Box::new(v)));
            }
            GlobalGet { global_index } => self.push(Expr::GlobalGet(*global_index)),
            GlobalSet { global_index } => {
                let v = self.pop();
                self.emit(Stmt::GlobalSet(*global_index, v));
            }

            // --- Constants ---
            I32Const { value } => self.push(Expr::ConstI32(*value)),
            I64Const { value } => self.push(Expr::ConstI64(*value)),
            F32Const { value } => self.push(Expr::ConstF32(value.bits())),
            F64Const { value } => self.push(Expr::ConstF64(value.bits())),

            // --- Memory (loads) ---
            I32Load { memarg } => self.lift_load(LoadOp::I32, memarg.offset),
            I64Load { memarg } => self.lift_load(LoadOp::I64, memarg.offset),
            F32Load { memarg } => self.lift_load(LoadOp::F32, memarg.offset),
            F64Load { memarg } => self.lift_load(LoadOp::F64, memarg.offset),
            I32Load8S { memarg } => self.lift_load(LoadOp::I32_8S, memarg.offset),
            I32Load8U { memarg } => self.lift_load(LoadOp::I32_8U, memarg.offset),
            I32Load16S { memarg } => self.lift_load(LoadOp::I32_16S, memarg.offset),
            I32Load16U { memarg } => self.lift_load(LoadOp::I32_16U, memarg.offset),
            I64Load8S { memarg } => self.lift_load(LoadOp::I64_8S, memarg.offset),
            I64Load8U { memarg } => self.lift_load(LoadOp::I64_8U, memarg.offset),
            I64Load16S { memarg } => self.lift_load(LoadOp::I64_16S, memarg.offset),
            I64Load16U { memarg } => self.lift_load(LoadOp::I64_16U, memarg.offset),
            I64Load32S { memarg } => self.lift_load(LoadOp::I64_32S, memarg.offset),
            I64Load32U { memarg } => self.lift_load(LoadOp::I64_32U, memarg.offset),

            // --- Memory (stores) ---
            I32Store { memarg } => self.lift_store(StoreOp::I32, memarg.offset),
            I64Store { memarg } => self.lift_store(StoreOp::I64, memarg.offset),
            F32Store { memarg } => self.lift_store(StoreOp::F32, memarg.offset),
            F64Store { memarg } => self.lift_store(StoreOp::F64, memarg.offset),
            I32Store8 { memarg } => self.lift_store(StoreOp::I32_8, memarg.offset),
            I32Store16 { memarg } => self.lift_store(StoreOp::I32_16, memarg.offset),
            I64Store8 { memarg } => self.lift_store(StoreOp::I64_8, memarg.offset),
            I64Store16 { memarg } => self.lift_store(StoreOp::I64_16, memarg.offset),
            I64Store32 { memarg } => self.lift_store(StoreOp::I64_32, memarg.offset),

            MemorySize { .. } => self.push(Expr::MemorySize),
            MemoryGrow { .. } => {
                let n = self.pop();
                self.push(Expr::MemoryGrow(Box::new(n)));
            }
            MemoryCopy { .. } => {
                let len = self.pop();
                let src = self.pop();
                let dst = self.pop();
                self.emit(Stmt::MemoryCopy { dst, src, len });
            }
            MemoryFill { .. } => {
                let len = self.pop();
                let value = self.pop();
                let dst = self.pop();
                self.emit(Stmt::MemoryFill { dst, value, len });
            }

            // --- Integer / float compares and arithmetic ---
            I32Eqz => self.lift_unary(UnOp::I32Eqz),
            I64Eqz => self.lift_unary(UnOp::I64Eqz),

            I32Eq => self.lift_binary(BinOp::I32Eq),
            I32Ne => self.lift_binary(BinOp::I32Ne),
            I32LtS => self.lift_binary(BinOp::I32LtS),
            I32LtU => self.lift_binary(BinOp::I32LtU),
            I32GtS => self.lift_binary(BinOp::I32GtS),
            I32GtU => self.lift_binary(BinOp::I32GtU),
            I32LeS => self.lift_binary(BinOp::I32LeS),
            I32LeU => self.lift_binary(BinOp::I32LeU),
            I32GeS => self.lift_binary(BinOp::I32GeS),
            I32GeU => self.lift_binary(BinOp::I32GeU),
            I64Eq => self.lift_binary(BinOp::I64Eq),
            I64Ne => self.lift_binary(BinOp::I64Ne),
            I64LtS => self.lift_binary(BinOp::I64LtS),
            I64LtU => self.lift_binary(BinOp::I64LtU),
            I64GtS => self.lift_binary(BinOp::I64GtS),
            I64GtU => self.lift_binary(BinOp::I64GtU),
            I64LeS => self.lift_binary(BinOp::I64LeS),
            I64LeU => self.lift_binary(BinOp::I64LeU),
            I64GeS => self.lift_binary(BinOp::I64GeS),
            I64GeU => self.lift_binary(BinOp::I64GeU),
            F32Eq => self.lift_binary(BinOp::F32Eq),
            F32Ne => self.lift_binary(BinOp::F32Ne),
            F32Lt => self.lift_binary(BinOp::F32Lt),
            F32Gt => self.lift_binary(BinOp::F32Gt),
            F32Le => self.lift_binary(BinOp::F32Le),
            F32Ge => self.lift_binary(BinOp::F32Ge),
            F64Eq => self.lift_binary(BinOp::F64Eq),
            F64Ne => self.lift_binary(BinOp::F64Ne),
            F64Lt => self.lift_binary(BinOp::F64Lt),
            F64Gt => self.lift_binary(BinOp::F64Gt),
            F64Le => self.lift_binary(BinOp::F64Le),
            F64Ge => self.lift_binary(BinOp::F64Ge),

            I32Clz => self.lift_unary(UnOp::I32Clz),
            I32Ctz => self.lift_unary(UnOp::I32Ctz),
            I32Popcnt => self.lift_unary(UnOp::I32Popcnt),
            I32Add => self.lift_binary(BinOp::I32Add),
            I32Sub => self.lift_binary(BinOp::I32Sub),
            I32Mul => self.lift_binary(BinOp::I32Mul),
            I32DivS => self.lift_binary(BinOp::I32DivS),
            I32DivU => self.lift_binary(BinOp::I32DivU),
            I32RemS => self.lift_binary(BinOp::I32RemS),
            I32RemU => self.lift_binary(BinOp::I32RemU),
            I32And => self.lift_binary(BinOp::I32And),
            I32Or => self.lift_binary(BinOp::I32Or),
            I32Xor => self.lift_binary(BinOp::I32Xor),
            I32Shl => self.lift_binary(BinOp::I32Shl),
            I32ShrS => self.lift_binary(BinOp::I32ShrS),
            I32ShrU => self.lift_binary(BinOp::I32ShrU),
            I32Rotl => self.lift_binary(BinOp::I32Rotl),
            I32Rotr => self.lift_binary(BinOp::I32Rotr),

            I64Clz => self.lift_unary(UnOp::I64Clz),
            I64Ctz => self.lift_unary(UnOp::I64Ctz),
            I64Popcnt => self.lift_unary(UnOp::I64Popcnt),
            I64Add => self.lift_binary(BinOp::I64Add),
            I64Sub => self.lift_binary(BinOp::I64Sub),
            I64Mul => self.lift_binary(BinOp::I64Mul),
            I64DivS => self.lift_binary(BinOp::I64DivS),
            I64DivU => self.lift_binary(BinOp::I64DivU),
            I64RemS => self.lift_binary(BinOp::I64RemS),
            I64RemU => self.lift_binary(BinOp::I64RemU),
            I64And => self.lift_binary(BinOp::I64And),
            I64Or => self.lift_binary(BinOp::I64Or),
            I64Xor => self.lift_binary(BinOp::I64Xor),
            I64Shl => self.lift_binary(BinOp::I64Shl),
            I64ShrS => self.lift_binary(BinOp::I64ShrS),
            I64ShrU => self.lift_binary(BinOp::I64ShrU),
            I64Rotl => self.lift_binary(BinOp::I64Rotl),
            I64Rotr => self.lift_binary(BinOp::I64Rotr),

            F32Abs => self.lift_unary(UnOp::F32Abs),
            F32Neg => self.lift_unary(UnOp::F32Neg),
            F32Ceil => self.lift_unary(UnOp::F32Ceil),
            F32Floor => self.lift_unary(UnOp::F32Floor),
            F32Trunc => self.lift_unary(UnOp::F32Trunc),
            F32Nearest => self.lift_unary(UnOp::F32Nearest),
            F32Sqrt => self.lift_unary(UnOp::F32Sqrt),
            F32Add => self.lift_binary(BinOp::F32Add),
            F32Sub => self.lift_binary(BinOp::F32Sub),
            F32Mul => self.lift_binary(BinOp::F32Mul),
            F32Div => self.lift_binary(BinOp::F32Div),
            F32Min => self.lift_binary(BinOp::F32Min),
            F32Max => self.lift_binary(BinOp::F32Max),
            F32Copysign => self.lift_binary(BinOp::F32Copysign),

            F64Abs => self.lift_unary(UnOp::F64Abs),
            F64Neg => self.lift_unary(UnOp::F64Neg),
            F64Ceil => self.lift_unary(UnOp::F64Ceil),
            F64Floor => self.lift_unary(UnOp::F64Floor),
            F64Trunc => self.lift_unary(UnOp::F64Trunc),
            F64Nearest => self.lift_unary(UnOp::F64Nearest),
            F64Sqrt => self.lift_unary(UnOp::F64Sqrt),
            F64Add => self.lift_binary(BinOp::F64Add),
            F64Sub => self.lift_binary(BinOp::F64Sub),
            F64Mul => self.lift_binary(BinOp::F64Mul),
            F64Div => self.lift_binary(BinOp::F64Div),
            F64Min => self.lift_binary(BinOp::F64Min),
            F64Max => self.lift_binary(BinOp::F64Max),
            F64Copysign => self.lift_binary(BinOp::F64Copysign),

            I32WrapI64 => self.lift_unary(UnOp::I32WrapI64),
            I64ExtendI32S => self.lift_unary(UnOp::I64ExtendI32S),
            I64ExtendI32U => self.lift_unary(UnOp::I64ExtendI32U),
            I32Extend8S => self.lift_unary(UnOp::I32Extend8S),
            I32Extend16S => self.lift_unary(UnOp::I32Extend16S),
            I64Extend8S => self.lift_unary(UnOp::I64Extend8S),
            I64Extend16S => self.lift_unary(UnOp::I64Extend16S),
            I64Extend32S => self.lift_unary(UnOp::I64Extend32S),
            I32TruncF32S => self.lift_unary(UnOp::I32TruncF32S),
            I32TruncF32U => self.lift_unary(UnOp::I32TruncF32U),
            I32TruncF64S => self.lift_unary(UnOp::I32TruncF64S),
            I32TruncF64U => self.lift_unary(UnOp::I32TruncF64U),
            I64TruncF32S => self.lift_unary(UnOp::I64TruncF32S),
            I64TruncF32U => self.lift_unary(UnOp::I64TruncF32U),
            I64TruncF64S => self.lift_unary(UnOp::I64TruncF64S),
            I64TruncF64U => self.lift_unary(UnOp::I64TruncF64U),
            F32ConvertI32S => self.lift_unary(UnOp::F32ConvertI32S),
            F32ConvertI32U => self.lift_unary(UnOp::F32ConvertI32U),
            F32ConvertI64S => self.lift_unary(UnOp::F32ConvertI64S),
            F32ConvertI64U => self.lift_unary(UnOp::F32ConvertI64U),
            F64ConvertI32S => self.lift_unary(UnOp::F64ConvertI32S),
            F64ConvertI32U => self.lift_unary(UnOp::F64ConvertI32U),
            F64ConvertI64S => self.lift_unary(UnOp::F64ConvertI64S),
            F64ConvertI64U => self.lift_unary(UnOp::F64ConvertI64U),
            F32DemoteF64 => self.lift_unary(UnOp::F32DemoteF64),
            F64PromoteF32 => self.lift_unary(UnOp::F64PromoteF32),
            I32ReinterpretF32 => self.lift_unary(UnOp::I32ReinterpretF32),
            I64ReinterpretF64 => self.lift_unary(UnOp::I64ReinterpretF64),
            F32ReinterpretI32 => self.lift_unary(UnOp::F32ReinterpretI32),
            F64ReinterpretI64 => self.lift_unary(UnOp::F64ReinterpretI64),

            // --- Catch-all ---
            other => {
                // We don't know arity — push a 0-arg unknown. This is a known
                // limitation for SIMD / atomics / reference types in v0.2.
                let dbg = format!("{other:?}");
                self.warn(format!("unsupported op: {}", truncate(&dbg, 80)));
                self.push(Expr::Unknown(dbg, Vec::new()));
            }
        }
    }

    /// `br N`: pop the target's carrier values, assign to its result/param
    /// locals, then emit the branch. Carrier count is `br_arity()` of the
    /// target frame.
    fn lift_br(&mut self, depth: u32) {
        let info = self.br_target_info(depth);
        let arity = info.carry_locals.len();
        if arity > 0 {
            let mut vals: Vec<Expr> = (0..arity).map(|_| self.pop()).collect();
            vals.reverse();
            for (i, v) in vals.into_iter().enumerate() {
                self.emit(Stmt::LocalSet(info.carry_locals[i], v));
            }
        }
        self.emit(Stmt::Br(depth));
    }

    /// `br_if N (cond)`: when `arity == 0`, simple. Otherwise, materialise
    /// the top `arity` values into fresh temps, emit a conditional that
    /// copies them into the target's carry locals and branches, then push
    /// the temps back as LocalGet so fall-through code keeps working.
    fn lift_br_if(&mut self, cond: Expr, depth: u32) {
        let info = self.br_target_info(depth);
        let arity = info.carry_tys.len();
        if arity == 0 {
            self.emit(Stmt::BrIf(cond, depth));
            return;
        }

        // Pop the carrier values (bottom-first in source order).
        let mut vals: Vec<Expr> = (0..arity).map(|_| self.pop()).collect();
        vals.reverse();

        // Materialise each into a fresh synth local.
        let mut temps: Vec<u32> = Vec::with_capacity(arity);
        for (v, ty) in vals.into_iter().zip(info.carry_tys.iter().copied()) {
            let t = self.fresh_synth(ty);
            self.emit(Stmt::LocalSet(t, v));
            temps.push(t);
        }

        // Push temps back for fall-through.
        for t in &temps {
            self.sim_stack.push(Expr::LocalGet(*t));
        }

        // Emit `if (cond) { target_locals[i] = temps[i]; br depth; }`.
        let mut then_body: Vec<Stmt> = Vec::with_capacity(arity + 1);
        for (i, t) in temps.iter().enumerate() {
            then_body.push(Stmt::LocalSet(info.carry_locals[i], Expr::LocalGet(*t)));
        }
        then_body.push(Stmt::Br(depth));

        let if_label = self.fresh_label();
        self.emit(Stmt::If {
            cond,
            label: if_label,
            then_body,
            else_body: Vec::new(),
        });
    }

    /// Resolve a `br` target: which synth locals receive the carrier values,
    /// and what are their types.
    fn br_target_info(&self, depth: u32) -> BrTargetInfo {
        let idx = self.block_stack.len().checked_sub(1 + depth as usize);
        match idx {
            None => BrTargetInfo::empty(),
            Some(i) => {
                let f = &self.block_stack[i];
                BrTargetInfo {
                    carry_locals: f.br_target_locals().to_vec(),
                    carry_tys: match f.kind {
                        FrameKind::Loop => f.loop_param_tys.clone(),
                        _ => f.result_tys.clone(),
                    },
                }
            }
        }
    }

    fn lift_unary(&mut self, op: UnOp) {
        let a = self.pop();
        self.push(Expr::Unary(op, Box::new(a)));
    }

    fn lift_binary(&mut self, op: BinOp) {
        let rhs = self.pop();
        let lhs = self.pop();
        self.push(Expr::Binary(op, Box::new(lhs), Box::new(rhs)));
    }

    fn lift_load(&mut self, op: LoadOp, offset: u64) {
        let addr = self.pop();
        self.push(Expr::Load {
            op,
            addr: Box::new(addr),
            offset,
        });
    }

    fn lift_store(&mut self, op: StoreOp, offset: u64) {
        let value = self.pop();
        let addr = self.pop();
        self.emit(Stmt::Store {
            op,
            addr,
            value,
            offset,
        });
    }
}

fn truncate(s: &str, n: usize) -> &str {
    if s.len() <= n { s } else { &s[..n] }
}

fn conv_val_type(v: &WpValType) -> ValType {
    match v {
        WpValType::I32 => ValType::I32,
        WpValType::I64 => ValType::I64,
        WpValType::F32 => ValType::F32,
        WpValType::F64 => ValType::F64,
        WpValType::V128 => ValType::V128,
        WpValType::Ref(r) => {
            if r.is_func_ref() {
                ValType::FuncRef
            } else if r.is_extern_ref() {
                ValType::ExternRef
            } else {
                ValType::Other
            }
        }
    }
}

struct BrTargetInfo {
    carry_locals: Vec<u32>,
    carry_tys: Vec<ValType>,
}

impl BrTargetInfo {
    fn empty() -> Self {
        Self {
            carry_locals: Vec::new(),
            carry_tys: Vec::new(),
        }
    }
}
