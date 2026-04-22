//! Struct layout recovery from lifted IR.
//!
//! For every *local* that behaves like a pointer (is dereferenced via
//! `Load` or `Store`, possibly at `LocalGet(p) + const` offsets), we record
//! the set of offsets it's accessed at, along with the width/signedness of
//! each access. The result is a rough C-struct layout — enough to see
//! "offset 0 is a u8 (read 5×), offset 1 is a u16 (written once), offset
//! 4 is an i32 (read 12×)" without any type information at all.
//!
//! This is the single most useful primitive for protocol reverse
//! engineering, where parsers and builders touch fields of a wire-format
//! struct repeatedly.
//!
//! Scope for v0.4:
//! - Per-function layouts (one layout per pointer-typed local).
//! - Offsets expressed as `base + const`. Dynamic indexing (`base + i*N`)
//!   is *not* recognised here — it's tracked as a separate "array-like"
//!   flag, future work.
//! - No cross-function propagation yet (v0.5): each function is analysed
//!   independently, so the same wire struct touched by five functions
//!   produces five layout snippets. A merge pass is the obvious next step.

use std::collections::BTreeMap;

use wre_core::FuncIdx;
use wre_ir::{BinOp, Expr, FunctionIr, LoadOp, Stmt, StoreOp};

/// Natural-width access (what the compiler emitted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FieldKind {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
}

impl FieldKind {
    pub fn size(self) -> u32 {
        use FieldKind::*;
        match self {
            I8 | U8 => 1,
            I16 | U16 => 2,
            I32 | U32 | F32 => 4,
            I64 | U64 | F64 => 8,
        }
    }

    pub fn c_type(self) -> &'static str {
        use FieldKind::*;
        match self {
            I8 => "int8_t",
            U8 => "uint8_t",
            I16 => "int16_t",
            U16 => "uint16_t",
            I32 => "int32_t",
            U32 => "uint32_t",
            I64 => "int64_t",
            U64 => "uint64_t",
            F32 => "float",
            F64 => "double",
        }
    }

    fn from_load(op: LoadOp) -> Self {
        match op {
            LoadOp::I32 => FieldKind::I32,
            LoadOp::I64 => FieldKind::I64,
            LoadOp::F32 => FieldKind::F32,
            LoadOp::F64 => FieldKind::F64,
            LoadOp::I32_8S | LoadOp::I64_8S => FieldKind::I8,
            LoadOp::I32_8U | LoadOp::I64_8U => FieldKind::U8,
            LoadOp::I32_16S | LoadOp::I64_16S => FieldKind::I16,
            LoadOp::I32_16U | LoadOp::I64_16U => FieldKind::U16,
            LoadOp::I64_32S => FieldKind::I32,
            LoadOp::I64_32U => FieldKind::U32,
        }
    }

    fn from_store(op: StoreOp) -> Self {
        match op {
            StoreOp::I32 => FieldKind::I32,
            StoreOp::I64 => FieldKind::I64,
            StoreOp::F32 => FieldKind::F32,
            StoreOp::F64 => FieldKind::F64,
            StoreOp::I32_8 | StoreOp::I64_8 => FieldKind::U8,
            StoreOp::I32_16 | StoreOp::I64_16 => FieldKind::U16,
            StoreOp::I64_32 => FieldKind::U32,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FieldAccess {
    pub reads: u32,
    pub writes: u32,
    /// Observed widths at this offset. Multiple kinds means the field is
    /// reinterpreted (union, byte-swap, etc.) — we keep them all and pick
    /// the dominant one for display.
    pub kinds: BTreeMap<FieldKind, u32>,
}

impl FieldAccess {
    pub fn dominant_kind(&self) -> FieldKind {
        self.kinds
            .iter()
            .max_by_key(|(_, c)| *c)
            .map(|(k, _)| *k)
            .unwrap_or(FieldKind::U8)
    }

    pub fn dominant_size(&self) -> u32 {
        self.dominant_kind().size()
    }
}

#[derive(Debug, Clone, Default)]
pub struct StructLayout {
    /// `offset -> access evidence`. Offsets are in bytes, signed to allow
    /// pre-struct-header patterns (rare; would be a bug signal).
    pub fields: BTreeMap<i64, FieldAccess>,
    /// `true` if the pointer is used with dynamic (non-constant) index
    /// arithmetic — suggests array-like access, not a fixed struct.
    pub has_dynamic_index: bool,
    /// Number of times the pointer is passed to another function. If > 0,
    /// the struct is likely shared between `func` and those callees.
    pub passed_to_calls: u32,
}

impl StructLayout {
    pub fn size_bytes(&self) -> u64 {
        self.fields
            .iter()
            .filter(|(off, _)| **off >= 0)
            .map(|(off, f)| *off as u64 + f.dominant_size() as u64)
            .max()
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

/// One function's recovered layouts, keyed by local-index.
#[derive(Debug, Clone)]
pub struct FunctionLayouts {
    pub func: FuncIdx,
    pub per_local: BTreeMap<u32, StructLayout>,
}

/// Recover per-local struct layouts for one function.
pub fn recover_function(ir: &FunctionIr) -> FunctionLayouts {
    let mut out = FunctionLayouts {
        func: ir.func_idx,
        per_local: BTreeMap::new(),
    };
    let mut v = Visitor { layouts: &mut out };
    for s in &ir.body {
        v.visit_stmt(s);
    }
    out
}

struct Visitor<'a> {
    layouts: &'a mut FunctionLayouts,
}

impl Visitor<'_> {
    fn layout(&mut self, local: u32) -> &mut StructLayout {
        self.layouts.per_local.entry(local).or_default()
    }

    fn record_load(&mut self, addr: &Expr, kind: FieldKind) {
        if let Some((local, off)) = base_offset(addr) {
            let l = self.layout(local);
            let f = l.fields.entry(off).or_default();
            f.reads += 1;
            *f.kinds.entry(kind).or_insert(0) += 1;
        } else if let Some(local) = dynamic_base(addr) {
            let l = self.layout(local);
            l.has_dynamic_index = true;
        }
    }

    fn record_store(&mut self, addr: &Expr, kind: FieldKind) {
        if let Some((local, off)) = base_offset(addr) {
            let l = self.layout(local);
            let f = l.fields.entry(off).or_default();
            f.writes += 1;
            *f.kinds.entry(kind).or_insert(0) += 1;
        } else if let Some(local) = dynamic_base(addr) {
            let l = self.layout(local);
            l.has_dynamic_index = true;
        }
    }

    fn record_call_passthrough(&mut self, e: &Expr) {
        if let Expr::LocalGet(p) = e {
            let l = self.layout(*p);
            l.passed_to_calls += 1;
        }
    }

    fn visit_stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::LocalSet(_, e) | Stmt::GlobalSet(_, e) | Stmt::Drop(e) => self.visit_expr(e),
            Stmt::Store {
                op,
                addr,
                value,
                offset,
            } => {
                self.record_store(&addr_with_memarg(addr, *offset), FieldKind::from_store(*op));
                self.visit_expr(value);
            }
            Stmt::Return(vs) => {
                for e in vs {
                    self.visit_expr(e);
                }
            }
            Stmt::Call { args, .. } | Stmt::CallMulti { args, .. } => {
                for a in args {
                    self.record_call_passthrough(a);
                    self.visit_expr(a);
                }
            }
            Stmt::CallIndirect { index, args, .. } => {
                self.visit_expr(index);
                for a in args {
                    self.record_call_passthrough(a);
                    self.visit_expr(a);
                }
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
            Stmt::BrIf(e, _) | Stmt::BrTable(e, _, _) => self.visit_expr(e),
            Stmt::MemoryCopy { dst, src, len } => {
                // Treat memcpy dst/src as opaque byte-arrays at offset 0.
                self.record_store(dst, FieldKind::U8);
                self.record_load(src, FieldKind::U8);
                self.visit_expr(len);
            }
            Stmt::MemoryFill { dst, value, len } => {
                self.record_store(dst, FieldKind::U8);
                self.visit_expr(value);
                self.visit_expr(len);
            }
            Stmt::Nop | Stmt::Unreachable | Stmt::Br(_) | Stmt::Unknown(_) => {}
        }
    }

    fn visit_expr(&mut self, e: &Expr) {
        match e {
            Expr::Load { op, addr, offset } => {
                self.record_load(&addr_with_memarg(addr, *offset), FieldKind::from_load(*op));
            }
            Expr::LocalTee(_, inner) | Expr::Unary(_, inner) => self.visit_expr(inner),
            Expr::Binary(_, a, b) => {
                self.visit_expr(a);
                self.visit_expr(b);
            }
            Expr::Select(c, t, f) => {
                self.visit_expr(c);
                self.visit_expr(t);
                self.visit_expr(f);
            }
            Expr::Call { args, .. } => {
                for a in args {
                    self.record_call_passthrough(a);
                    self.visit_expr(a);
                }
            }
            Expr::CallIndirect { index, args, .. } => {
                self.visit_expr(index);
                for a in args {
                    self.record_call_passthrough(a);
                    self.visit_expr(a);
                }
            }
            Expr::MemoryGrow(n) => self.visit_expr(n),
            _ => {}
        }
    }
}

/// A small wrapper expression so the visitor can fold the memarg offset
/// into the base expression without mutating the IR.
///
/// Semantically equivalent to `Binary(I32Add, addr, ConstI32(offset))`.
fn addr_with_memarg(addr: &Expr, offset: u64) -> Expr {
    if offset == 0 {
        addr.clone()
    } else {
        // Offsets are `u64` in wasmparser but practically always fit `i64`.
        Expr::Binary(
            BinOp::I32Add,
            Box::new(addr.clone()),
            Box::new(Expr::ConstI32(offset as i32)),
        )
    }
}

/// Try to parse `e` as `LocalGet(p)` or `LocalGet(p) + const` (or +const
/// wrapped via `LocalTee`), returning `(local, offset)`.
fn base_offset(e: &Expr) -> Option<(u32, i64)> {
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
                -1i64
            } else {
                1
            };
            // LocalGet(p) + const  (either order)
            if let (Expr::LocalGet(p), Some(k)) = (lhs.as_ref(), as_const(rhs)) {
                return Some((*p, sign * k));
            }
            if let (Expr::LocalTee(p, _), Some(k)) = (lhs.as_ref(), as_const(rhs)) {
                return Some((*p, sign * k));
            }
            // const + LocalGet(p) — commutative add only
            if matches!(op, BinOp::I32Add | BinOp::I64Add) {
                if let (Some(k), Expr::LocalGet(p)) = (as_const(lhs), rhs.as_ref()) {
                    return Some((*p, k));
                }
                if let (Some(k), Expr::LocalTee(p, _)) = (as_const(lhs), rhs.as_ref()) {
                    return Some((*p, k));
                }
            }
            // Nested: `(LocalGet p + const1) + const2` — fold through.
            if let Some((p, off1)) = base_offset(lhs)
                && let Some(k) = as_const(rhs)
            {
                return Some((p, off1 + sign * k));
            }
            None
        }
        _ => None,
    }
}

/// If the address is of form `LocalGet(p) + <non-constant>`, return `p`.
/// Used to flag dynamic (array-like) accesses.
fn dynamic_base(e: &Expr) -> Option<u32> {
    if let Expr::Binary(op, lhs, rhs) = e
        && matches!(op, BinOp::I32Add | BinOp::I64Add)
    {
        if let Expr::LocalGet(p) = lhs.as_ref()
            && as_const(rhs).is_none()
        {
            return Some(*p);
        }
        if let Expr::LocalGet(p) = rhs.as_ref()
            && as_const(lhs).is_none()
        {
            return Some(*p);
        }
    }
    None
}

fn as_const(e: &Expr) -> Option<i64> {
    match e {
        Expr::ConstI32(v) => Some(*v as i64),
        Expr::ConstI64(v) => Some(*v),
        _ => None,
    }
}
