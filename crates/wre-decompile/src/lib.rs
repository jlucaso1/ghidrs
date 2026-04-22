//! Pseudo-C emitter. Consumes a [`FunctionIr`] produced by `wre-ir` and
//! renders a block of text that looks like C (though it is not compilable
//! or standards-conformant — it is a reading aid for reverse engineering).
//!
//! Design choices:
//! - WASM's structured control flow is preserved verbatim (no goto soup).
//! - `local.tee` becomes a C assignment-expression `(l = x)`.
//! - `br n` targets are resolved against the current scope stack. Each scope
//!   knows whether a `br` into it means "loop back to top" (for `loop`) or
//!   "jump past the end" (for `block`/`if`). Emitted labels always match the
//!   goto targets.
//! - Precedence is modelled via a tier; parentheses are emitted only when
//!   needed for associativity/precedence.

use std::fmt::Write;

use wre_analyze::FunctionTypeHints;
use wre_core::{FuncIdx, Module, ValType};
use wre_ir::{BinOp, BinOpForm, Expr, FunctionIr, Stmt, UnOp, UnOpForm};

/// Decompile a function whose IR was already lifted. `module` is used to
/// resolve function names for `call`, global references, etc. If `hints`
/// is provided, pointer-vs-scalar inferences for locals are emitted as
/// inline comments on declarations.
pub fn decompile(module: &Module, ir: &FunctionIr) -> String {
    decompile_opts(module, ir, None)
}

pub fn decompile_with_hints(module: &Module, ir: &FunctionIr, hints: &FunctionTypeHints) -> String {
    decompile_opts(module, ir, Some(hints))
}

fn decompile_opts(module: &Module, ir: &FunctionIr, hints: Option<&FunctionTypeHints>) -> String {
    let mut out = String::new();
    let ftype = module.func_type(ir.func_idx);
    let name = module.func_display_name(ir.func_idx);

    // Signature.
    let ret = ftype
        .and_then(|t| t.results.first())
        .map(c_type_of)
        .unwrap_or("void");
    write!(&mut out, "{ret} {}(", sanitize_ident(&name)).unwrap();
    if let Some(t) = ftype {
        for (i, p) in t.params.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            write!(&mut out, "{} l{i}", c_type_of(p)).unwrap();
            if let Some(h) = hints
                && let Some(hint_comment) = pointer_comment(h, i as u32)
            {
                write!(&mut out, " /* {hint_comment} */").unwrap();
            }
        }
        if t.params.is_empty() {
            out.push_str("void");
        }
    }
    out.push_str(") {\n");

    // Local declarations (non-param).
    for (i, ty) in ir.locals.iter().enumerate().skip(ir.num_params as usize) {
        write!(&mut out, "    {} l{} = 0;", c_type_of(ty), i).unwrap();
        if let Some(h) = hints
            && let Some(hint_comment) = pointer_comment(h, i as u32)
        {
            write!(&mut out, " /* {hint_comment} */").unwrap();
        }
        out.push('\n');
    }
    if ir.locals.len() > ir.num_params as usize {
        out.push('\n');
    }

    // Pre-compute which labels are actually targeted by some `br`, so we can
    // avoid emitting dead labels and keep the output tidy.
    let targeted = collect_targets(&ir.body);

    // Body.
    let mut emitter = Emitter {
        out: &mut out,
        module,
        indent: 1,
        scopes: Vec::new(),
        targeted: &targeted,
    };
    for s in &ir.body {
        emitter.emit_stmt(s);
    }

    // Warnings, if any, as trailing comments.
    if !ir.warnings.is_empty() {
        out.push_str("\n    /* lifter notes:\n");
        for w in &ir.warnings {
            writeln!(&mut out, "     *   {w}").unwrap();
        }
        out.push_str("     */\n");
    }

    out.push_str("}\n");
    out
}

/// If the given local has pointer evidence, return a short comment like
/// "int32_t*" suitable for inline annotation on its declaration.
fn pointer_comment(hints: &FunctionTypeHints, idx: u32) -> Option<String> {
    if !hints.is_pointer(idx) {
        return None;
    }
    let pointee = hints.pointee(idx).map(|h| h.c_type()).unwrap_or("void");
    Some(format!("{pointee}*"))
}

fn c_type_of(ty: &ValType) -> &'static str {
    match ty {
        ValType::I32 => "int",
        ValType::I64 => "int64_t",
        ValType::F32 => "float",
        ValType::F64 => "double",
        ValType::V128 => "v128_t",
        ValType::FuncRef => "funcref_t",
        ValType::ExternRef => "externref_t",
        ValType::Other => "any_t",
    }
}

fn sanitize_ident(n: &str) -> String {
    let mut out = String::with_capacity(n.len());
    for c in n.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    if out.is_empty() {
        out.push_str("anon");
    }
    out
}

/// A scope on the label stack: each enclosing block/loop/if.
#[derive(Clone, Copy, Debug)]
struct Scope {
    kind: ScopeKind,
    label: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ScopeKind {
    Block,
    Loop,
    If,
}

impl Scope {
    /// Label name that `br $this` jumps to.
    ///
    /// - `block`/`if` → the label just *after* the closing brace
    /// - `loop` → the label at the *top* of the loop body
    fn target_label(&self) -> String {
        match self.kind {
            ScopeKind::Block | ScopeKind::If => format!("L{}_end", self.label),
            ScopeKind::Loop => format!("L{}_top", self.label),
        }
    }
}

/// Walk the IR and collect the set of scope label-IDs that are actually
/// targeted by some `br`/`br_if`/`br_table`. We use this to emit only the
/// labels that will be referenced, making output cleaner.
fn collect_targets(body: &[Stmt]) -> std::collections::HashSet<(u32, ScopeKind)> {
    fn walk(
        stmts: &[Stmt],
        stack: &mut Vec<Scope>,
        targets: &mut std::collections::HashSet<(u32, ScopeKind)>,
    ) {
        for s in stmts {
            match s {
                Stmt::Br(n) => record(stack, *n, targets),
                Stmt::BrIf(_, n) => record(stack, *n, targets),
                Stmt::BrTable(_, vs, d) => {
                    for n in vs {
                        record(stack, *n, targets);
                    }
                    record(stack, *d, targets);
                }
                Stmt::Block { label, body } => {
                    stack.push(Scope {
                        kind: ScopeKind::Block,
                        label: *label,
                    });
                    walk(body, stack, targets);
                    stack.pop();
                }
                Stmt::Loop { label, body } => {
                    stack.push(Scope {
                        kind: ScopeKind::Loop,
                        label: *label,
                    });
                    walk(body, stack, targets);
                    stack.pop();
                }
                Stmt::If {
                    label,
                    then_body,
                    else_body,
                    ..
                } => {
                    stack.push(Scope {
                        kind: ScopeKind::If,
                        label: *label,
                    });
                    walk(then_body, stack, targets);
                    walk(else_body, stack, targets);
                    stack.pop();
                }
                _ => {}
            }
        }
    }
    fn record(
        stack: &[Scope],
        depth: u32,
        targets: &mut std::collections::HashSet<(u32, ScopeKind)>,
    ) {
        let len = stack.len();
        let Some(idx) = len.checked_sub(1 + depth as usize) else {
            return;
        };
        let sc = stack[idx];
        targets.insert((sc.label, sc.kind));
    }

    let mut stack = Vec::new();
    let mut targets = std::collections::HashSet::new();
    walk(body, &mut stack, &mut targets);
    targets
}

struct Emitter<'a> {
    out: &'a mut String,
    module: &'a Module,
    indent: usize,
    /// Stack of enclosing scopes. The outermost is at index 0; `br N` resolves to
    /// `scopes[scopes.len() - 1 - N]`.
    scopes: Vec<Scope>,
    targeted: &'a std::collections::HashSet<(u32, ScopeKind)>,
}

const TOP_PREC: u8 = 255;

impl Emitter<'_> {
    fn pad(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
    }

    fn label_is_used(&self, label: u32, kind: ScopeKind) -> bool {
        self.targeted.contains(&(label, kind))
    }

    fn resolve_br(&self, depth: u32) -> String {
        let len = self.scopes.len();
        let Some(idx) = len.checked_sub(1 + depth as usize) else {
            return format!("__br_OOB_{depth}");
        };
        self.scopes[idx].target_label()
    }

    fn emit_stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Nop => {}
            Stmt::Unreachable => {
                self.pad();
                self.out.push_str("__builtin_trap(); /* unreachable */\n");
            }
            Stmt::LocalSet(i, v) => {
                self.pad();
                let e = self.render_expr(v, 0);
                writeln!(self.out, "l{i} = {e};").unwrap();
            }
            Stmt::GlobalSet(i, v) => {
                self.pad();
                let e = self.render_expr(v, 0);
                writeln!(self.out, "g{i} = {e};").unwrap();
            }
            Stmt::Store {
                op,
                addr,
                value,
                offset,
            } => {
                self.pad();
                let a = self.render_expr(addr, 15);
                let v = self.render_expr(value, 0);
                let cast = op.c_cast();
                if *offset == 0 {
                    writeln!(self.out, "*({cast})({a}) = {v};").unwrap();
                } else {
                    writeln!(self.out, "*({cast})(({a}) + {offset}) = {v};").unwrap();
                }
            }
            Stmt::Call { func, args } => {
                self.pad();
                let name = self.call_target_name(*func);
                self.out.push_str(&name);
                self.out.push('(');
                self.render_args(args);
                self.out.push_str(");\n");
            }
            Stmt::CallIndirect {
                type_idx,
                table,
                index,
                args,
            } => {
                self.pad();
                let idx = self.render_expr(index, 15);
                write!(self.out, "(*(type{type_idx}_fn)table{table}[{idx}])(").unwrap();
                self.render_args(args);
                self.out.push_str(");\n");
            }
            Stmt::CallMulti { id, func, args } => {
                self.pad();
                let name = self.call_target_name(*func);
                writeln!(
                    self.out,
                    "multi_ret_{id} = {name}({});",
                    self.render_args_inline(args)
                )
                .unwrap();
            }
            Stmt::Drop(e) => {
                self.pad();
                let v = self.render_expr(e, 0);
                // Calls rendered through Drop look better without the `(void)`.
                if matches!(e, Expr::Call { .. } | Expr::CallIndirect { .. }) {
                    writeln!(self.out, "{v};").unwrap();
                } else {
                    writeln!(self.out, "(void){v};").unwrap();
                }
            }
            Stmt::Return(vs) => {
                self.pad();
                if vs.is_empty() {
                    self.out.push_str("return;\n");
                } else if vs.len() == 1 {
                    let v = self.render_expr(&vs[0], 0);
                    writeln!(self.out, "return {v};").unwrap();
                } else {
                    self.out.push_str("return (");
                    for (i, v) in vs.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(", ");
                        }
                        let r = self.render_expr(v, 0);
                        self.out.push_str(&r);
                    }
                    self.out.push_str(");\n");
                }
            }
            Stmt::Block { label, body } => {
                // A `block ... end` in WASM is a do-once construct whose only
                // special behavior is that `br` jumps to its end. We emit an
                // unnamed C block and follow with a label if anyone branches to us.
                self.pad();
                self.out.push_str("{\n");
                self.indent += 1;
                self.scopes.push(Scope {
                    kind: ScopeKind::Block,
                    label: *label,
                });
                for st in body {
                    self.emit_stmt(st);
                }
                self.scopes.pop();
                self.indent -= 1;
                self.pad();
                self.out.push_str("}\n");
                if self.label_is_used(*label, ScopeKind::Block) {
                    self.pad();
                    writeln!(self.out, "L{label}_end:;").unwrap();
                }
            }
            Stmt::Loop { label, body } => {
                self.pad();
                // Place L{label}_top: just before the loop so `br $loop` works
                // as a continue target.
                if self.label_is_used(*label, ScopeKind::Loop) {
                    writeln!(self.out, "L{label}_top:").unwrap();
                    self.pad();
                }
                writeln!(self.out, "while (1) {{").unwrap();
                self.indent += 1;
                self.scopes.push(Scope {
                    kind: ScopeKind::Loop,
                    label: *label,
                });
                for st in body {
                    self.emit_stmt(st);
                }
                self.scopes.pop();
                self.pad();
                self.out.push_str("break;\n");
                self.indent -= 1;
                self.pad();
                self.out.push_str("}\n");
            }
            Stmt::If {
                cond,
                label,
                then_body,
                else_body,
            } => {
                self.pad();
                let c = self.render_expr(cond, 0);
                writeln!(self.out, "if ({c}) {{").unwrap();
                self.indent += 1;
                self.scopes.push(Scope {
                    kind: ScopeKind::If,
                    label: *label,
                });
                for st in then_body {
                    self.emit_stmt(st);
                }
                self.scopes.pop();
                self.indent -= 1;
                if !else_body.is_empty() {
                    self.pad();
                    writeln!(self.out, "}} else {{").unwrap();
                    self.indent += 1;
                    self.scopes.push(Scope {
                        kind: ScopeKind::If,
                        label: *label,
                    });
                    for st in else_body {
                        self.emit_stmt(st);
                    }
                    self.scopes.pop();
                    self.indent -= 1;
                }
                self.pad();
                self.out.push_str("}\n");
                if self.label_is_used(*label, ScopeKind::If) {
                    self.pad();
                    writeln!(self.out, "L{label}_end:;").unwrap();
                }
            }
            Stmt::Br(n) => {
                self.pad();
                writeln!(self.out, "goto {};", self.resolve_br(*n)).unwrap();
            }
            Stmt::BrIf(cond, n) => {
                self.pad();
                let c = self.render_expr(cond, 0);
                writeln!(self.out, "if ({c}) goto {};", self.resolve_br(*n)).unwrap();
            }
            Stmt::BrTable(key, targets, default) => {
                self.pad();
                let k = self.render_expr(key, 0);
                writeln!(self.out, "switch ({k}) {{").unwrap();
                for (i, t) in targets.iter().enumerate() {
                    self.pad();
                    writeln!(self.out, "    case {i}: goto {};", self.resolve_br(*t)).unwrap();
                }
                self.pad();
                writeln!(self.out, "    default: goto {};", self.resolve_br(*default)).unwrap();
                self.pad();
                self.out.push_str("}\n");
            }
            Stmt::MemoryCopy { dst, src, len } => {
                self.pad();
                let d = self.render_expr(dst, 0);
                let s = self.render_expr(src, 0);
                let l = self.render_expr(len, 0);
                writeln!(self.out, "memcpy((void*){d}, (void*){s}, {l});").unwrap();
            }
            Stmt::MemoryFill { dst, value, len } => {
                self.pad();
                let d = self.render_expr(dst, 0);
                let v = self.render_expr(value, 0);
                let l = self.render_expr(len, 0);
                writeln!(self.out, "memset((void*){d}, {v}, {l});").unwrap();
            }
            Stmt::Unknown(s) => {
                self.pad();
                writeln!(self.out, "/* UNLIFTED: {s} */").unwrap();
            }
        }
    }

    fn render_expr(&self, e: &Expr, parent_prec: u8) -> String {
        match e {
            Expr::Undef => "undef".into(),
            Expr::ConstI32(v) => render_const_i32(*v),
            Expr::ConstI64(v) => format!("{v}LL"),
            Expr::ConstF32(bits) => format!("f32_bits(0x{bits:08x})"),
            Expr::ConstF64(bits) => format!("f64_bits(0x{bits:016x})"),
            Expr::LocalGet(i) => format!("l{i}"),
            Expr::GlobalGet(i) => format!("g{i}"),
            Expr::LocalTee(i, v) => {
                let inner = self.render_expr(v, 1);
                let s = format!("(l{i} = {inner})");
                paren_if(s, 1, parent_prec)
            }
            Expr::Unary(op, arg) => self.render_unary(*op, arg, parent_prec),
            Expr::Binary(op, lhs, rhs) => self.render_binary(*op, lhs, rhs, parent_prec),
            Expr::Select(c, t, f) => {
                let c = self.render_expr(c, 2);
                let t = self.render_expr(t, 2);
                let f = self.render_expr(f, 2);
                let s = format!("{c} ? {t} : {f}");
                paren_if(s, 2, parent_prec)
            }
            Expr::Load { op, addr, offset } => {
                let a = self.render_expr(addr, 15);
                let cast = op.c_cast();
                if *offset == 0 {
                    format!("*({cast})({a})")
                } else {
                    format!("*({cast})(({a}) + {offset})")
                }
            }
            Expr::Call { func, args } => {
                let name = self.call_target_name(*func);
                format!("{name}({})", self.render_args_inline(args))
            }
            Expr::CallIndirect {
                type_idx,
                table,
                index,
                args,
            } => {
                let idx = self.render_expr(index, 15);
                format!(
                    "(*(type{type_idx}_fn)table{table}[{idx}])({})",
                    self.render_args_inline(args)
                )
            }
            Expr::MemorySize => "memory_size()".into(),
            Expr::MemoryGrow(n) => {
                let n = self.render_expr(n, 15);
                format!("memory_grow({n})")
            }
            Expr::CallResult(id, i) => format!("multi_ret_{id}.v{i}"),
            Expr::Unknown(s, args) => {
                if args.is_empty() {
                    format!("/* {s} */")
                } else {
                    let a = args
                        .iter()
                        .map(|e| self.render_expr(e, 0))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("/* {s} */({a})")
                }
            }
        }
    }

    fn render_unary(&self, op: UnOp, arg: &Expr, parent_prec: u8) -> String {
        let inner = self.render_expr(arg, 14);
        match op.c_form() {
            UnOpForm::Prefix(p) => paren_if(format!("{p}{inner}"), 14, parent_prec),
            UnOpForm::Call(name) => format!("{name}({inner})"),
            UnOpForm::Cast(ty) => paren_if(format!("({ty}){inner}"), 14, parent_prec),
        }
    }

    fn render_binary(&self, op: BinOp, lhs: &Expr, rhs: &Expr, parent_prec: u8) -> String {
        match op.c_form() {
            BinOpForm::Infix(tok, prec) => {
                let l = self.render_expr(lhs, prec);
                let r = self.render_expr(rhs, prec + 1);
                paren_if(format!("{l} {tok} {r}"), prec, parent_prec)
            }
            BinOpForm::InfixUnsigned(tok, prec) => {
                let l = self.render_expr(lhs, 14);
                let r = self.render_expr(rhs, 14);
                let ucast = match op.result_ty() {
                    ValType::I64 => "(uint64_t)",
                    _ => "(uint32_t)",
                };
                paren_if(
                    format!("{ucast}({l}) {tok} {ucast}({r})"),
                    prec,
                    parent_prec,
                )
            }
            BinOpForm::Call(name) => {
                let l = self.render_expr(lhs, 0);
                let r = self.render_expr(rhs, 0);
                format!("{name}({l}, {r})")
            }
        }
    }

    fn render_args(&mut self, args: &[Expr]) {
        for (i, a) in args.iter().enumerate() {
            if i > 0 {
                self.out.push_str(", ");
            }
            let s = self.render_expr(a, 0);
            self.out.push_str(&s);
        }
    }

    fn render_args_inline(&self, args: &[Expr]) -> String {
        args.iter()
            .map(|a| self.render_expr(a, 0))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn call_target_name(&self, func: u32) -> String {
        let name = self
            .module
            .functions
            .get(func as usize)
            .map(|_| self.module.func_display_name(FuncIdx(func)))
            .unwrap_or_else(|| format!("func_{func}"));
        sanitize_ident(&name)
    }
}

fn paren_if(s: String, my_prec: u8, parent_prec: u8) -> String {
    if my_prec < parent_prec && parent_prec != TOP_PREC {
        format!("({s})")
    } else {
        s
    }
}

fn render_const_i32(v: i32) -> String {
    let uv = v as u32;
    if uv < 4096 || v < 0 && v > -4096 {
        format!("{v}")
    } else {
        format!("0x{uv:x}")
    }
}
