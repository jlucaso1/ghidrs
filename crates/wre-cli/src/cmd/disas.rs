use anyhow::{Context, Result, anyhow};
use wasmparser::{BinaryReader, Operator, OperatorsReader};
use wre_core::Module;

pub fn run(m: &Module, selector: &str) -> Result<()> {
    let idx = m
        .find_func(selector)
        .ok_or_else(|| anyhow!("no function matches selector {selector:?}"))?;
    let f = &m.functions[idx.0 as usize];
    let name = m.func_display_name(idx);
    let sig = m
        .func_type(idx)
        .map(|t| t.to_string())
        .unwrap_or_else(|| "?".into());

    if f.is_import {
        println!("; {} [import] : {}", name, sig);
        return Ok(());
    }

    let body = f
        .body
        .as_ref()
        .ok_or_else(|| anyhow!("function {idx} has no body"))?;

    println!("; {} [defined] : {}", name, sig);
    if !body.locals.is_empty() {
        print!(";   locals:");
        for (n, vt) in &body.locals {
            print!(" {n}×{vt}");
        }
        println!();
    }
    println!(
        ";   body: {} bytes @ offset 0x{:x}",
        body.body_len, body.body_offset
    );
    println!();

    let bytes = m.body_slice(body);
    let reader = BinaryReader::new(bytes, body.body_offset);
    let mut ops = OperatorsReader::new(reader);

    let mut depth: usize = 0;
    loop {
        let pos = ops.original_position();
        let op = match ops.read() {
            Ok(op) => op,
            Err(e) => {
                return Err(anyhow::Error::new(e))
                    .context(format!("reading operator at offset 0x{pos:x}"));
            }
        };

        // Indentation bookkeeping: `end` and `else` dedent; `block`/`loop`/`if`/`try`/`try_table` indent.
        match &op {
            Operator::End | Operator::Else => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }

        let indent = "  ".repeat(depth);
        println!("  0x{:08x}  {}{}", pos, indent, format_op(&op));

        match &op {
            Operator::Block { .. }
            | Operator::Loop { .. }
            | Operator::If { .. }
            | Operator::Try { .. }
            | Operator::TryTable { .. } => depth += 1,
            Operator::Else => depth += 1,
            _ => {}
        }

        if matches!(op, Operator::End)
            && ops.original_position() >= body.body_offset + body.body_len
        {
            break;
        }
        if ops.eof() {
            break;
        }
    }

    Ok(())
}

/// Pretty-print an operator. For v0.1 we rely on the `Debug` impl for the
/// long tail, but special-case the very common instructions to produce a
/// compact, readable form.
fn format_op(op: &Operator) -> String {
    use Operator::*;
    match op {
        Unreachable => "unreachable".into(),
        Nop => "nop".into(),
        Return => "return".into(),
        Drop => "drop".into(),
        Select => "select".into(),

        Block { blockty } => format!("block {blockty:?}"),
        Loop { blockty } => format!("loop {blockty:?}"),
        If { blockty } => format!("if {blockty:?}"),
        Else => "else".into(),
        End => "end".into(),

        Br { relative_depth } => format!("br {relative_depth}"),
        BrIf { relative_depth } => format!("br_if {relative_depth}"),
        BrTable { targets } => {
            let mut s = String::from("br_table [");
            for (i, t) in targets.targets().enumerate() {
                if let Ok(t) = t {
                    if i > 0 {
                        s.push(' ');
                    }
                    s.push_str(&t.to_string());
                }
            }
            s.push_str(&format!("] default={}", targets.default()));
            s
        }

        Call { function_index } => format!("call {function_index}"),
        CallIndirect {
            type_index,
            table_index,
        } => format!("call_indirect type={type_index} table={table_index}"),
        ReturnCall { function_index } => format!("return_call {function_index}"),
        ReturnCallIndirect {
            type_index,
            table_index,
        } => format!("return_call_indirect type={type_index} table={table_index}"),

        LocalGet { local_index } => format!("local.get {local_index}"),
        LocalSet { local_index } => format!("local.set {local_index}"),
        LocalTee { local_index } => format!("local.tee {local_index}"),
        GlobalGet { global_index } => format!("global.get {global_index}"),
        GlobalSet { global_index } => format!("global.set {global_index}"),

        I32Const { value } => format!("i32.const {value}  ; =0x{:x}", *value as u32),
        I64Const { value } => format!("i64.const {value}  ; =0x{:x}", *value as u64),
        F32Const { value } => format!("f32.const {}", f32::from_bits(value.bits())),
        F64Const { value } => format!("f64.const {}", f64::from_bits(value.bits())),

        I32Load { memarg } => format!("i32.load offset={} align={}", memarg.offset, memarg.align),
        I64Load { memarg } => format!("i64.load offset={} align={}", memarg.offset, memarg.align),
        F32Load { memarg } => format!("f32.load offset={} align={}", memarg.offset, memarg.align),
        F64Load { memarg } => format!("f64.load offset={} align={}", memarg.offset, memarg.align),
        I32Store { memarg } => format!("i32.store offset={} align={}", memarg.offset, memarg.align),
        I64Store { memarg } => format!("i64.store offset={} align={}", memarg.offset, memarg.align),
        F32Store { memarg } => format!("f32.store offset={} align={}", memarg.offset, memarg.align),
        F64Store { memarg } => format!("f64.store offset={} align={}", memarg.offset, memarg.align),
        I32Load8S { memarg } => format!("i32.load8_s offset={}", memarg.offset),
        I32Load8U { memarg } => format!("i32.load8_u offset={}", memarg.offset),
        I32Load16S { memarg } => format!("i32.load16_s offset={}", memarg.offset),
        I32Load16U { memarg } => format!("i32.load16_u offset={}", memarg.offset),
        I32Store8 { memarg } => format!("i32.store8 offset={}", memarg.offset),
        I32Store16 { memarg } => format!("i32.store16 offset={}", memarg.offset),

        I32Add => "i32.add".into(),
        I32Sub => "i32.sub".into(),
        I32Mul => "i32.mul".into(),
        I32DivS => "i32.div_s".into(),
        I32DivU => "i32.div_u".into(),
        I32And => "i32.and".into(),
        I32Or => "i32.or".into(),
        I32Xor => "i32.xor".into(),
        I32Shl => "i32.shl".into(),
        I32ShrS => "i32.shr_s".into(),
        I32ShrU => "i32.shr_u".into(),
        I32Eqz => "i32.eqz".into(),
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

        I64Add => "i64.add".into(),
        I64Sub => "i64.sub".into(),
        I64Mul => "i64.mul".into(),

        MemoryGrow { .. } => "memory.grow".into(),
        MemorySize { .. } => "memory.size".into(),

        // Fallback: use Debug — covers the SIMD/atomic/reference tail.
        other => format!("{other:?}"),
    }
}
