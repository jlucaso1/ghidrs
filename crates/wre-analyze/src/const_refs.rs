//! Find every reference to a specific constant across all defined functions.
//!
//! Useful for tracing:
//! - Who uses a specific `call_indirect` table index (find callers behind dispatch).
//! - Who references a specific global memory address.
//! - Who uses a particular magic number / opcode / enum value.
//!
//! The scanner walks the raw operator stream (no IR lift needed) for speed,
//! but it also records the *next* opcode after each hit so the caller can
//! classify the use ("followed by `call_indirect`", "followed by `i32.load`",
//! etc.) without reading the raw bytes.

use wasmparser::{BinaryReader, Operator, OperatorsReader};

use wre_core::{FuncIdx, Module};

#[derive(Debug, Clone)]
pub struct ConstHit {
    pub func: FuncIdx,
    /// Byte offset of the `const` opcode in the original module.
    pub const_offset: usize,
    /// The value, normalised to i64 for display.
    pub value: i64,
    /// Kind of const op (`i32.const` vs `i64.const`).
    pub kind: ConstKind,
    /// Short classification of the opcode that immediately follows this
    /// const in the operator stream. Emptied if end-of-function.
    pub following_op: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstKind {
    I32,
    I64,
}

/// Search every defined function for references to `needle`. When `is_i64`
/// is true, only `i64.const` matches are reported; otherwise only `i32.const`.
pub fn find_refs(module: &Module, needle: i64, is_i64: bool) -> Vec<ConstHit> {
    let mut hits = Vec::new();
    for f in &module.functions {
        if f.is_import {
            continue;
        }
        let Some(body) = &f.body else { continue };
        let bytes = &module.bytes[body.body_offset..body.body_offset + body.body_len];
        let reader = BinaryReader::new(bytes, body.body_offset);
        let ops = OperatorsReader::new(reader);

        let mut previous_const: Option<(usize, i64, ConstKind)> = None;

        for (pos_before, op) in (body.body_offset..).zip(ops) {
            let Ok(op) = op else { break };

            // If the previous op was a matching const, this op is the
            // "following" one — record the hit now.
            if let Some((const_off, value, kind)) = previous_const.take() {
                hits.push(ConstHit {
                    func: f.idx,
                    const_offset: const_off,
                    value,
                    kind,
                    following_op: classify_op(&op),
                });
            }

            match &op {
                Operator::I32Const { value } if !is_i64 && (*value as i64) == needle => {
                    previous_const = Some((pos_before, *value as i64, ConstKind::I32));
                }
                Operator::I64Const { value } if is_i64 && *value == needle => {
                    previous_const = Some((pos_before, *value, ConstKind::I64));
                }
                _ => {}
            }
        }
        // Trailing const at end of body — record without follower.
        if let Some((const_off, value, kind)) = previous_const {
            hits.push(ConstHit {
                func: f.idx,
                const_offset: const_off,
                value,
                kind,
                following_op: String::from("<end-of-function>"),
            });
        }
    }
    hits
}

/// Compact one-word classification of an opcode. Deliberately coarse —
/// the CLI sees at most "call_indirect", "call", "load", "store",
/// "i32.add" etc.; downstream code can filter by prefix.
fn classify_op(op: &Operator<'_>) -> String {
    use Operator::*;
    match op {
        CallIndirect {
            type_index,
            table_index,
        } => {
            format!("call_indirect type={type_index} table={table_index}")
        }
        ReturnCallIndirect {
            type_index,
            table_index,
        } => {
            format!("return_call_indirect type={type_index} table={table_index}")
        }
        Call { function_index } => format!("call {function_index}"),
        ReturnCall { function_index } => format!("return_call {function_index}"),
        I32Load { memarg } => format!("i32.load offset={}", memarg.offset),
        I64Load { memarg } => format!("i64.load offset={}", memarg.offset),
        F32Load { memarg } => format!("f32.load offset={}", memarg.offset),
        F64Load { memarg } => format!("f64.load offset={}", memarg.offset),
        I32Store { memarg } => format!("i32.store offset={}", memarg.offset),
        I64Store { memarg } => format!("i64.store offset={}", memarg.offset),
        F32Store { memarg } => format!("f32.store offset={}", memarg.offset),
        F64Store { memarg } => format!("f64.store offset={}", memarg.offset),
        I32Load8U { memarg } => format!("i32.load8_u offset={}", memarg.offset),
        I32Load16U { memarg } => format!("i32.load16_u offset={}", memarg.offset),
        I32Store8 { memarg } => format!("i32.store8 offset={}", memarg.offset),
        I32Store16 { memarg } => format!("i32.store16 offset={}", memarg.offset),
        I32Add => "i32.add".into(),
        I32Sub => "i32.sub".into(),
        I32Mul => "i32.mul".into(),
        I32And => "i32.and".into(),
        I32Or => "i32.or".into(),
        I32Xor => "i32.xor".into(),
        I32Shl => "i32.shl".into(),
        I32ShrS => "i32.shr_s".into(),
        I32ShrU => "i32.shr_u".into(),
        I32Eq => "i32.eq".into(),
        I32Ne => "i32.ne".into(),
        I32LtS => "i32.lt_s".into(),
        I32LtU => "i32.lt_u".into(),
        I32GtS => "i32.gt_s".into(),
        I32GtU => "i32.gt_u".into(),
        I32LeS => "i32.le_s".into(),
        I32LeU => "i32.le_u".into(),
        I32GeS => "i32.ge_s".into(),
        I32GeU => "i32.ge_u".into(),
        LocalSet { local_index } => format!("local.set {local_index}"),
        LocalTee { local_index } => format!("local.tee {local_index}"),
        LocalGet { local_index } => format!("local.get {local_index}"),
        GlobalSet { global_index } => format!("global.set {global_index}"),
        GlobalGet { global_index } => format!("global.get {global_index}"),
        If { .. } => "if".into(),
        BrIf { relative_depth } => format!("br_if {relative_depth}"),
        BrTable { .. } => "br_table".into(),
        Return => "return".into(),
        Drop => "drop".into(),
        Select | TypedSelect { .. } => "select".into(),
        MemoryInit { data_index, .. } => format!("memory.init data={data_index}"),
        other => format!("{other:?}").chars().take(40).collect::<String>(),
    }
}
