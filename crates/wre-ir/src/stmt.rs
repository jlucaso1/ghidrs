//! Statements — side-effecting operations and control-flow constructs.

use crate::expr::Expr;

#[derive(Debug, Clone)]
pub enum Stmt {
    Nop,
    Unreachable,

    LocalSet(u32, Expr),
    GlobalSet(u32, Expr),

    Store {
        op: StoreOp,
        addr: Expr,
        value: Expr,
        offset: u64,
    },

    /// Call whose result (if any) is discarded — emitted for void calls or
    /// when the lifter sees the result not consumed on the stack at end of block.
    Call {
        func: u32,
        args: Vec<Expr>,
    },
    CallIndirect {
        type_idx: u32,
        table: u32,
        index: Expr,
        args: Vec<Expr>,
    },

    /// Expression whose value is explicitly discarded.
    Drop(Expr),

    Return(Vec<Expr>),

    /// `block $label ... end`. Branches to `label` jump *past* this block.
    Block {
        label: LabelId,
        body: Vec<Stmt>,
    },
    /// `loop $label ... end`. Branches to `label` jump *back* to the top.
    Loop {
        label: LabelId,
        body: Vec<Stmt>,
    },
    If {
        cond: Expr,
        label: LabelId,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
    },

    /// Unconditional branch to the enclosing block/loop at the given *relative* depth.
    Br(u32),
    BrIf(Expr, u32),
    BrTable(Expr, Vec<u32>, u32),

    /// Multi-result call that was materialised out-of-line. `results` names
    /// synthetic variables (`Expr::CallResult(id, idx)`) that later expressions
    /// can reference. Rare in practice.
    CallMulti {
        id: u32,
        func: u32,
        args: Vec<Expr>,
    },

    /// `memory.copy dst_mem src_mem`: `memcpy(dst, src, len)`.
    MemoryCopy {
        dst: Expr,
        src: Expr,
        len: Expr,
    },
    /// `memory.fill mem`: `memset(dst, value_byte, len)`.
    MemoryFill {
        dst: Expr,
        value: Expr,
        len: Expr,
    },

    /// Dropped fallback for operators the lifter couldn't map yet.
    Unknown(String),
}

/// Distinct label per control-flow construct, so the pretty printer can
/// pick meaningful names without relying on lexical depth.
pub type LabelId = u32;

/// Store operator — parallels [`crate::expr::LoadOp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreOp {
    I32,
    I64,
    F32,
    F64,
    I32_8,
    I32_16,
    I64_8,
    I64_16,
    I64_32,
}

impl StoreOp {
    pub fn c_cast(&self) -> &'static str {
        use StoreOp::*;
        match self {
            I32 => "int*",
            I64 => "int64_t*",
            F32 => "float*",
            F64 => "double*",
            I32_8 => "int8_t*",
            I32_16 => "int16_t*",
            I64_8 => "int8_t*",
            I64_16 => "int16_t*",
            I64_32 => "int32_t*",
        }
    }
}
