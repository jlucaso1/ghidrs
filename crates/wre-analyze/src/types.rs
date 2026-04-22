//! Lightweight type inference for function locals.
//!
//! WASM's declared types are always `i32/i64/f32/f64`. To reconstruct
//! C-level intent we look at how each local is *used*. If a local is
//! dereferenced (as the address of a load or store), it's a pointer —
//! and the store/load width tells us the pointee type.
//!
//! This is a weak inference: if a local is used both as a pointer and
//! as an integer (unlikely but possible in hand-written assembly), we
//! report whichever had more evidence.
//!
//! Output is purely advisory. The decompiler consumes it as comments
//! on declarations; it does not rewrite expressions (pointer arithmetic
//! semantics differ from integer arithmetic in C, so a transparent
//! rewrite would require elaborate address-scaling work).

use std::collections::HashMap;

use wre_core::ValType;
use wre_ir::{BinOp, Expr, FunctionIr, LoadOp, Stmt, StoreOp, UnOp};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PointeeHint {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    F32,
    F64,
    /// Pointer is used but the pointee type is ambiguous across several widths.
    Any,
}

impl PointeeHint {
    fn from_load(op: LoadOp) -> Self {
        match op {
            LoadOp::I32 => PointeeHint::I32,
            LoadOp::I64 => PointeeHint::I64,
            LoadOp::F32 => PointeeHint::F32,
            LoadOp::F64 => PointeeHint::F64,
            LoadOp::I32_8S | LoadOp::I64_8S => PointeeHint::I8,
            LoadOp::I32_8U | LoadOp::I64_8U => PointeeHint::U8,
            LoadOp::I32_16S | LoadOp::I64_16S => PointeeHint::I16,
            LoadOp::I32_16U | LoadOp::I64_16U => PointeeHint::U16,
            LoadOp::I64_32S => PointeeHint::I32,
            LoadOp::I64_32U => PointeeHint::U32,
        }
    }

    fn from_store(op: StoreOp) -> Self {
        match op {
            StoreOp::I32 => PointeeHint::I32,
            StoreOp::I64 => PointeeHint::I64,
            StoreOp::F32 => PointeeHint::F32,
            StoreOp::F64 => PointeeHint::F64,
            StoreOp::I32_8 | StoreOp::I64_8 => PointeeHint::U8,
            StoreOp::I32_16 | StoreOp::I64_16 => PointeeHint::U16,
            StoreOp::I64_32 => PointeeHint::U32,
        }
    }

    pub fn c_type(&self) -> &'static str {
        match self {
            PointeeHint::I8 => "int8_t",
            PointeeHint::U8 => "uint8_t",
            PointeeHint::I16 => "int16_t",
            PointeeHint::U16 => "uint16_t",
            PointeeHint::I32 => "int32_t",
            PointeeHint::U32 => "uint32_t",
            PointeeHint::I64 => "int64_t",
            PointeeHint::F32 => "float",
            PointeeHint::F64 => "double",
            PointeeHint::Any => "void",
        }
    }
}

/// Evidence accumulated for one local slot.
#[derive(Debug, Clone, Default)]
pub struct LocalEvidence {
    pub pointer_uses: u32,
    pub arith_uses: u32,
    /// Most frequent pointee hint (weighted by observation count).
    pub hint_counts: HashMap<PointeeHint, u32>,
    /// True if the local is used as a function argument (call/call_indirect) —
    /// not by itself informative, but used by some downstream heuristics.
    pub passed_to_call: bool,
}

impl LocalEvidence {
    pub fn dominant_hint(&self) -> Option<PointeeHint> {
        self.hint_counts
            .iter()
            .max_by_key(|(_, c)| *c)
            .map(|(h, _)| *h)
    }
}

/// Result of analysing one function.
#[derive(Debug, Clone, Default)]
pub struct FunctionTypeHints {
    /// local-index → evidence
    pub locals: HashMap<u32, LocalEvidence>,
    /// Declared types (from the IR) for locals that have no pointer evidence.
    pub declared: HashMap<u32, ValType>,
}

impl FunctionTypeHints {
    /// Returns `true` if this local is more likely a pointer than a scalar.
    pub fn is_pointer(&self, idx: u32) -> bool {
        let Some(ev) = self.locals.get(&idx) else {
            return false;
        };
        ev.pointer_uses > 0 && ev.pointer_uses >= ev.arith_uses
    }

    pub fn pointee(&self, idx: u32) -> Option<PointeeHint> {
        self.locals.get(&idx).and_then(|e| e.dominant_hint())
    }
}

/// Infer type hints for every local in the given IR.
pub fn infer(ir: &FunctionIr) -> FunctionTypeHints {
    let mut h = FunctionTypeHints::default();
    for (i, ty) in ir.locals.iter().enumerate() {
        h.declared.insert(i as u32, *ty);
    }
    let mut v = Visitor { hints: &mut h };
    for s in &ir.body {
        v.visit_stmt(s);
    }
    h
}

struct Visitor<'a> {
    hints: &'a mut FunctionTypeHints,
}

impl Visitor<'_> {
    fn evidence(&mut self, idx: u32) -> &mut LocalEvidence {
        self.hints.locals.entry(idx).or_default()
    }

    fn visit_stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::LocalSet(_, e) | Stmt::GlobalSet(_, e) => self.visit_expr(e),
            Stmt::Store {
                op, addr, value, ..
            } => {
                self.record_pointer_use(addr, PointeeHint::from_store(*op));
                self.visit_expr(value);
            }
            Stmt::Call { args, .. } | Stmt::CallMulti { args, .. } => {
                for a in args {
                    if let Some(p) = param_only(a) {
                        self.evidence(p).passed_to_call = true;
                    }
                    self.visit_expr(a);
                }
            }
            Stmt::CallIndirect { index, args, .. } => {
                self.visit_expr(index);
                for a in args {
                    if let Some(p) = param_only(a) {
                        self.evidence(p).passed_to_call = true;
                    }
                    self.visit_expr(a);
                }
            }
            Stmt::Drop(e) => self.visit_expr(e),
            Stmt::Return(vs) => {
                for e in vs {
                    self.visit_expr(e);
                }
            }
            Stmt::Block { body, .. } | Stmt::Loop { body, .. } => {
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
                self.visit_expr(cond);
                for st in then_body {
                    self.visit_stmt(st);
                }
                for st in else_body {
                    self.visit_stmt(st);
                }
            }
            Stmt::BrIf(cond, _) => self.visit_expr(cond),
            Stmt::BrTable(key, _, _) => self.visit_expr(key),
            Stmt::MemoryCopy { dst, src, len } => {
                self.record_pointer_use(dst, PointeeHint::Any);
                self.record_pointer_use(src, PointeeHint::Any);
                self.visit_expr(len);
            }
            Stmt::MemoryFill { dst, value, len } => {
                self.record_pointer_use(dst, PointeeHint::U8);
                self.visit_expr(value);
                self.visit_expr(len);
            }
            Stmt::Nop | Stmt::Unreachable | Stmt::Br(_) | Stmt::Unknown(_) => {}
        }
    }

    fn visit_expr(&mut self, e: &Expr) {
        match e {
            Expr::LocalGet(_) | Expr::GlobalGet(_) | Expr::Undef => {}
            Expr::ConstI32(_) | Expr::ConstI64(_) | Expr::ConstF32(_) | Expr::ConstF64(_) => {}
            Expr::LocalTee(_, inner) => self.visit_expr(inner),
            Expr::Unary(_, a) => self.visit_expr(a),
            Expr::Binary(op, lhs, rhs) => {
                // An `i32.add` where one side is a bare local and the other
                // is a constant *might* be pointer arithmetic, but we only
                // bias that way if the result feeds a load/store. So here we
                // just mark arithmetic uses of locals — pointer evidence
                // comes from the Load/Store visit below.
                if let Some(p) = param_only(lhs) {
                    // Shift/compare operators are rarely applied to pointers.
                    if !matches!(
                        op,
                        BinOp::I32Add | BinOp::I32Sub | BinOp::I64Add | BinOp::I64Sub
                    ) {
                        self.evidence(p).arith_uses += 1;
                    }
                }
                if let Some(p) = param_only(rhs) {
                    if !matches!(
                        op,
                        BinOp::I32Add | BinOp::I32Sub | BinOp::I64Add | BinOp::I64Sub
                    ) {
                        self.evidence(p).arith_uses += 1;
                    }
                }
                self.visit_expr(lhs);
                self.visit_expr(rhs);
            }
            Expr::Load { op, addr, .. } => {
                self.record_pointer_use(addr, PointeeHint::from_load(*op));
            }
            Expr::Select(c, t, f) => {
                self.visit_expr(c);
                self.visit_expr(t);
                self.visit_expr(f);
            }
            Expr::Call { args, .. } | Expr::CallIndirect { args, .. } => {
                for a in args {
                    if let Some(p) = param_only(a) {
                        self.evidence(p).passed_to_call = true;
                    }
                    self.visit_expr(a);
                }
                if let Expr::CallIndirect { index, .. } = e {
                    self.visit_expr(index);
                }
            }
            Expr::MemorySize => {}
            Expr::MemoryGrow(n) => self.visit_expr(n),
            Expr::CallResult(_, _) | Expr::Unknown(_, _) => {}
        }
        let _ = UnOp::I32Eqz;
    }

    /// Record that `e` is being used as a pointer. Recognises `LocalGet(p)`
    /// directly, `LocalGet(p) + const` (field access), and `LocalTee(p, ...)`
    /// (write-through).
    fn record_pointer_use(&mut self, addr: &Expr, hint: PointeeHint) {
        if let Some(p) = pointer_base(addr) {
            let ev = self.evidence(p);
            ev.pointer_uses += 1;
            *ev.hint_counts.entry(hint).or_insert(0) += 1;
        }
        // Still visit addr itself so nested pointer-of-pointer uses are recorded.
        self.visit_expr(addr);
    }
}

/// If `e` is `LocalGet(p)`, `LocalTee(p, ...)`, or `LocalGet(p) + const`,
/// return `p`. These are the common "pointer base" patterns in lifted output.
fn pointer_base(e: &Expr) -> Option<u32> {
    match e {
        Expr::LocalGet(p) => Some(*p),
        Expr::LocalTee(p, _) => Some(*p),
        Expr::Binary(BinOp::I32Add | BinOp::I64Add | BinOp::I32Sub | BinOp::I64Sub, lhs, rhs) => {
            if let Expr::LocalGet(p) = lhs.as_ref()
                && matches!(rhs.as_ref(), Expr::ConstI32(_) | Expr::ConstI64(_))
            {
                return Some(*p);
            }
            if let Expr::LocalGet(p) = rhs.as_ref()
                && matches!(lhs.as_ref(), Expr::ConstI32(_) | Expr::ConstI64(_))
            {
                return Some(*p);
            }
            None
        }
        _ => None,
    }
}

/// If `e` is exactly `LocalGet(p)`, return `p`.
fn param_only(e: &Expr) -> Option<u32> {
    if let Expr::LocalGet(p) = e {
        Some(*p)
    } else {
        None
    }
}
