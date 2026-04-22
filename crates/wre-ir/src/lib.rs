//! Expression-tree intermediate representation for WASM functions.
//!
//! WASM is a stack machine with *structured* control flow (block/loop/if),
//! which means we don't need classic CFG recovery + structuring. The lifter
//! in [`lifter`] converts the operator stream into a nested
//! [`Stmt`]/[`Expr`] tree that preserves the original block structure. Each
//! stack push becomes an expression whose children are the expressions of
//! the popped operands. This produces output close to what the original
//! compiler emitted, with minimal semantic distortion.

pub mod const_prop;
pub mod expr;
pub mod lifter;
pub mod stmt;

pub use const_prop::propagate as propagate_constants;
pub use expr::{BinOp, BinOpForm, Expr, LoadOp, UnOp, UnOpForm};
pub use lifter::{LiftError, lift_function};
pub use stmt::{Stmt, StoreOp};

use wre_core::{FuncIdx, ValType};

/// Lifted function: locals layout plus a body of statements.
#[derive(Debug, Clone)]
pub struct FunctionIr {
    pub func_idx: FuncIdx,
    /// Params come first, then local declarations. Each entry is one local
    /// slot (already expanded from WASM's run-length `(count, type)` form).
    pub locals: Vec<ValType>,
    pub num_params: u32,
    pub body: Vec<Stmt>,
    /// Diagnostic flags encountered during lifting (stack underflow, unsupported op, etc.).
    pub warnings: Vec<String>,
}

impl FunctionIr {
    pub fn local_ty(&self, idx: u32) -> Option<ValType> {
        self.locals.get(idx as usize).copied()
    }

    pub fn is_param(&self, idx: u32) -> bool {
        idx < self.num_params
    }
}
