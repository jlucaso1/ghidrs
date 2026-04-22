//! Straight-line constant propagation and folding over the lifted IR.
//!
//! This is a conservative, structure-aware pass: it tracks known-constant
//! values of locals along the fall-through edge of each basic block and
//! substitutes them into subsequent reads. Folding is applied when both
//! operands of a binary or unary op are constant.
//!
//! Control flow:
//! - `block` / `loop` / `if`: the env entering each child is the current
//!   env; the env after is **cleared** (conservative — we don't compute
//!   meet points). In practice this still surfaces most magic-number uses
//!   because WASM tends to set → use within the same block.
//! - `br` / `br_if` / `br_table` / `return` / `unreachable`: the env is
//!   kept for the fall-through path (which is unreachable anyway after
//!   `br`/`return`/`unreachable`, but the recursive walk handles that).
//!
//! Output: a fresh [`FunctionIr`] with folded expressions and substituted
//! local reads. The original IR is untouched.

use std::collections::HashMap;

use crate::FunctionIr;
use crate::expr::{BinOp, Expr, UnOp};
use crate::stmt::Stmt;

/// Const-prop the whole function, mutating in place. Takes ownership to
/// avoid cloning the IR tree; callers that still need the original should
/// clone beforehand.
pub fn propagate(mut ir: FunctionIr) -> FunctionIr {
    let mut env: HashMap<u32, Expr> = HashMap::new();
    walk(&mut ir.body, &mut env);
    ir
}

fn walk(body: &mut Vec<Stmt>, env: &mut HashMap<u32, Expr>) {
    for s in body {
        walk_stmt(s, env);
    }
}

fn walk_stmt(s: &mut Stmt, env: &mut HashMap<u32, Expr>) {
    match s {
        Stmt::Nop | Stmt::Unreachable | Stmt::Br(_) => {}
        Stmt::LocalSet(i, e) => {
            walk_expr(e, env);
            if is_propagable_const(e) {
                env.insert(*i, e.clone());
            } else {
                env.remove(i);
            }
        }
        Stmt::GlobalSet(_, e) => walk_expr(e, env),
        Stmt::Drop(e) => walk_expr(e, env),
        Stmt::BrIf(e, _) => walk_expr(e, env),
        Stmt::BrTable(e, _, _) => walk_expr(e, env),
        Stmt::Return(vs) => {
            for e in vs {
                walk_expr(e, env);
            }
        }
        Stmt::Store { addr, value, .. } => {
            walk_expr(addr, env);
            walk_expr(value, env);
        }
        Stmt::Call { args, .. } | Stmt::CallMulti { args, .. } => {
            for a in args {
                walk_expr(a, env);
            }
        }
        Stmt::CallIndirect { index, args, .. } => {
            walk_expr(index, env);
            for a in args {
                walk_expr(a, env);
            }
        }
        Stmt::MemoryCopy { dst, src, len } => {
            walk_expr(dst, env);
            walk_expr(src, env);
            walk_expr(len, env);
        }
        Stmt::MemoryFill { dst, value, len } => {
            walk_expr(dst, env);
            walk_expr(value, env);
            walk_expr(len, env);
        }
        Stmt::Block { body, .. } => {
            // Body is unconditionally entered; we carry env in, but after
            // the block (which may be exited via br) we can't trust env.
            walk(body, env);
            env.clear();
        }
        Stmt::Loop { body, .. } => {
            // Body can be re-entered with arbitrary values from `br $loop`.
            env.clear();
            walk(body, env);
            env.clear();
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            walk_expr(cond, env);
            // Snapshot, walk then-branch, restore, walk else-branch, clear.
            let saved = env.clone();
            walk(then_body, env);
            *env = saved;
            walk(else_body, env);
            env.clear();
        }
        Stmt::Unknown(_) => env.clear(),
    }
}

fn walk_expr(e: &mut Expr, env: &HashMap<u32, Expr>) {
    substitute_and_fold(e, env);
}

fn substitute_and_fold(e: &mut Expr, env: &HashMap<u32, Expr>) {
    match e {
        Expr::LocalGet(i) => {
            if let Some(c) = env.get(i) {
                *e = c.clone();
            }
        }
        Expr::LocalTee(_, inner) => {
            substitute_and_fold(inner, env);
        }
        Expr::Unary(op, a) => {
            substitute_and_fold(a, env);
            if let Some(v) = try_fold_unary(*op, a) {
                *e = v;
            }
        }
        Expr::Binary(op, l, r) => {
            substitute_and_fold(l, env);
            substitute_and_fold(r, env);
            if let Some(v) = try_fold_binary(*op, l, r) {
                *e = v;
            }
        }
        Expr::Select(c, t, f) => {
            substitute_and_fold(c, env);
            substitute_and_fold(t, env);
            substitute_and_fold(f, env);
            // If the cond is a const, pick the branch outright.
            if let Expr::ConstI32(v) = c.as_ref() {
                *e = if *v != 0 {
                    (**t).clone()
                } else {
                    (**f).clone()
                };
            }
        }
        Expr::Load { addr, .. } => substitute_and_fold(addr, env),
        Expr::Call { args, .. } => {
            for a in args {
                substitute_and_fold(a, env);
            }
        }
        Expr::CallIndirect { index, args, .. } => {
            substitute_and_fold(index, env);
            for a in args {
                substitute_and_fold(a, env);
            }
        }
        Expr::MemoryGrow(n) => substitute_and_fold(n, env),
        Expr::ConstI32(_)
        | Expr::ConstI64(_)
        | Expr::ConstF32(_)
        | Expr::ConstF64(_)
        | Expr::GlobalGet(_)
        | Expr::MemorySize
        | Expr::CallResult(_, _)
        | Expr::Undef
        | Expr::Unknown(_, _) => {}
    }
}

/// Only treat pure, small constants as propagable. This avoids substituting
/// large expressions or calls that might have side effects.
fn is_propagable_const(e: &Expr) -> bool {
    matches!(
        e,
        Expr::ConstI32(_) | Expr::ConstI64(_) | Expr::ConstF32(_) | Expr::ConstF64(_)
    )
}

fn as_i32(e: &Expr) -> Option<i32> {
    if let Expr::ConstI32(v) = e {
        Some(*v)
    } else {
        None
    }
}

fn as_i64(e: &Expr) -> Option<i64> {
    if let Expr::ConstI64(v) = e {
        Some(*v)
    } else {
        None
    }
}

fn try_fold_unary(op: UnOp, a: &Expr) -> Option<Expr> {
    use UnOp::*;
    match op {
        I32Eqz => as_i32(a).map(|v| Expr::ConstI32(if v == 0 { 1 } else { 0 })),
        I64Eqz => as_i64(a).map(|v| Expr::ConstI32(if v == 0 { 1 } else { 0 })),
        I32WrapI64 => as_i64(a).map(|v| Expr::ConstI32(v as i32)),
        I64ExtendI32S => as_i32(a).map(|v| Expr::ConstI64(v as i64)),
        I64ExtendI32U => as_i32(a).map(|v| Expr::ConstI64(v as u32 as i64)),
        I32Extend8S => as_i32(a).map(|v| Expr::ConstI32((v as i8) as i32)),
        I32Extend16S => as_i32(a).map(|v| Expr::ConstI32((v as i16) as i32)),
        I64Extend8S => as_i64(a).map(|v| Expr::ConstI64((v as i8) as i64)),
        I64Extend16S => as_i64(a).map(|v| Expr::ConstI64((v as i16) as i64)),
        I64Extend32S => as_i64(a).map(|v| Expr::ConstI64((v as i32) as i64)),
        I32Clz => as_i32(a).map(|v| Expr::ConstI32((v as u32).leading_zeros() as i32)),
        I32Ctz => as_i32(a).map(|v| Expr::ConstI32((v as u32).trailing_zeros() as i32)),
        I32Popcnt => as_i32(a).map(|v| Expr::ConstI32((v as u32).count_ones() as i32)),
        I64Clz => as_i64(a).map(|v| Expr::ConstI64((v as u64).leading_zeros() as i64)),
        I64Ctz => as_i64(a).map(|v| Expr::ConstI64((v as u64).trailing_zeros() as i64)),
        I64Popcnt => as_i64(a).map(|v| Expr::ConstI64((v as u64).count_ones() as i64)),
        _ => None,
    }
}

fn try_fold_binary(op: BinOp, l: &Expr, r: &Expr) -> Option<Expr> {
    use BinOp::*;
    // i32 integer + compares
    if let (Some(a), Some(b)) = (as_i32(l), as_i32(r)) {
        let ua = a as u32;
        let ub = b as u32;
        let v = match op {
            I32Add => Some(Expr::ConstI32(a.wrapping_add(b))),
            I32Sub => Some(Expr::ConstI32(a.wrapping_sub(b))),
            I32Mul => Some(Expr::ConstI32(a.wrapping_mul(b))),
            I32DivS if b != 0 && !(a == i32::MIN && b == -1) => {
                Some(Expr::ConstI32(a.wrapping_div(b)))
            }
            I32DivU if b != 0 => Some(Expr::ConstI32((ua / ub) as i32)),
            I32RemS if b != 0 && !(a == i32::MIN && b == -1) => Some(Expr::ConstI32(a % b)),
            I32RemU if b != 0 => Some(Expr::ConstI32((ua % ub) as i32)),
            I32And => Some(Expr::ConstI32(a & b)),
            I32Or => Some(Expr::ConstI32(a | b)),
            I32Xor => Some(Expr::ConstI32(a ^ b)),
            I32Shl => Some(Expr::ConstI32(a.wrapping_shl(ub & 31))),
            I32ShrS => Some(Expr::ConstI32(a.wrapping_shr(ub & 31))),
            I32ShrU => Some(Expr::ConstI32((ua.wrapping_shr(ub & 31)) as i32)),
            I32Rotl => Some(Expr::ConstI32(ua.rotate_left(ub & 31) as i32)),
            I32Rotr => Some(Expr::ConstI32(ua.rotate_right(ub & 31) as i32)),
            I32Eq => Some(Expr::ConstI32(if a == b { 1 } else { 0 })),
            I32Ne => Some(Expr::ConstI32(if a != b { 1 } else { 0 })),
            I32LtS => Some(Expr::ConstI32(if a < b { 1 } else { 0 })),
            I32LtU => Some(Expr::ConstI32(if ua < ub { 1 } else { 0 })),
            I32GtS => Some(Expr::ConstI32(if a > b { 1 } else { 0 })),
            I32GtU => Some(Expr::ConstI32(if ua > ub { 1 } else { 0 })),
            I32LeS => Some(Expr::ConstI32(if a <= b { 1 } else { 0 })),
            I32LeU => Some(Expr::ConstI32(if ua <= ub { 1 } else { 0 })),
            I32GeS => Some(Expr::ConstI32(if a >= b { 1 } else { 0 })),
            I32GeU => Some(Expr::ConstI32(if ua >= ub { 1 } else { 0 })),
            _ => None,
        };
        if v.is_some() {
            return v;
        }
    }

    if let (Some(a), Some(b)) = (as_i64(l), as_i64(r)) {
        let ua = a as u64;
        let ub = b as u64;
        let v = match op {
            I64Add => Some(Expr::ConstI64(a.wrapping_add(b))),
            I64Sub => Some(Expr::ConstI64(a.wrapping_sub(b))),
            I64Mul => Some(Expr::ConstI64(a.wrapping_mul(b))),
            I64DivS if b != 0 && !(a == i64::MIN && b == -1) => {
                Some(Expr::ConstI64(a.wrapping_div(b)))
            }
            I64DivU if b != 0 => Some(Expr::ConstI64((ua / ub) as i64)),
            I64And => Some(Expr::ConstI64(a & b)),
            I64Or => Some(Expr::ConstI64(a | b)),
            I64Xor => Some(Expr::ConstI64(a ^ b)),
            I64Shl => Some(Expr::ConstI64(a.wrapping_shl((ub & 63) as u32))),
            I64ShrS => Some(Expr::ConstI64(a.wrapping_shr((ub & 63) as u32))),
            I64ShrU => Some(Expr::ConstI64((ua.wrapping_shr((ub & 63) as u32)) as i64)),
            I64Eq => Some(Expr::ConstI32(if a == b { 1 } else { 0 })),
            I64Ne => Some(Expr::ConstI32(if a != b { 1 } else { 0 })),
            I64LtS => Some(Expr::ConstI32(if a < b { 1 } else { 0 })),
            I64LtU => Some(Expr::ConstI32(if ua < ub { 1 } else { 0 })),
            I64GtS => Some(Expr::ConstI32(if a > b { 1 } else { 0 })),
            I64GtU => Some(Expr::ConstI32(if ua > ub { 1 } else { 0 })),
            I64LeS => Some(Expr::ConstI32(if a <= b { 1 } else { 0 })),
            I64LeU => Some(Expr::ConstI32(if ua <= ub { 1 } else { 0 })),
            I64GeS => Some(Expr::ConstI32(if a >= b { 1 } else { 0 })),
            I64GeU => Some(Expr::ConstI32(if ua >= ub { 1 } else { 0 })),
            _ => None,
        };
        if v.is_some() {
            return v;
        }
    }

    // Algebraic simplifications that don't require both sides constant.
    match op {
        I32Add | I64Add => {
            if matches!(l, Expr::ConstI32(0) | Expr::ConstI64(0)) {
                return Some(r.clone());
            }
            if matches!(r, Expr::ConstI32(0) | Expr::ConstI64(0)) {
                return Some(l.clone());
            }
        }
        I32Sub | I64Sub => {
            if matches!(r, Expr::ConstI32(0) | Expr::ConstI64(0)) {
                return Some(l.clone());
            }
        }
        I32Mul | I64Mul => {
            if matches!(l, Expr::ConstI32(1) | Expr::ConstI64(1)) {
                return Some(r.clone());
            }
            if matches!(r, Expr::ConstI32(1) | Expr::ConstI64(1)) {
                return Some(l.clone());
            }
            if matches!(l, Expr::ConstI32(0) | Expr::ConstI64(0))
                || matches!(r, Expr::ConstI32(0) | Expr::ConstI64(0))
            {
                return Some(if matches!(op, I32Mul) {
                    Expr::ConstI32(0)
                } else {
                    Expr::ConstI64(0)
                });
            }
        }
        I32Or | I64Or => {
            if matches!(l, Expr::ConstI32(0) | Expr::ConstI64(0)) {
                return Some(r.clone());
            }
            if matches!(r, Expr::ConstI32(0) | Expr::ConstI64(0)) {
                return Some(l.clone());
            }
        }
        I32And | I64And
            if matches!(l, Expr::ConstI32(0) | Expr::ConstI64(0))
                || matches!(r, Expr::ConstI32(0) | Expr::ConstI64(0)) =>
        {
            return Some(if matches!(op, I32And) {
                Expr::ConstI32(0)
            } else {
                Expr::ConstI64(0)
            });
        }
        _ => {}
    }

    None
}
