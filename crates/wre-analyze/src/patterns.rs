//! Structural pattern recognition for compiler-emitted runtime functions.
//!
//! Looks at a function's lifted IR and classifies it as one of a few common
//! shapes that Emscripten / clang / LLD emit. This catches hundreds of tiny
//! helpers that would otherwise be anonymous `func_N`: thunks, getters,
//! setters, constant returns, abort stubs, no-ops.
//!
//! The signal is structural (shape of the IR) rather than textual, so it
//! works without a `name` section and complements the string-xref pass.

use wre_core::{FuncIdx, Module};
use wre_ir::{Expr, FunctionIr, Stmt};

/// A recognised "shape" for a function.
#[derive(Debug, Clone)]
pub enum Pattern {
    /// Empty body (or only nops). No parameters used, no side effects.
    Nop,
    /// Body is just `unreachable` — an abort-style stub.
    Abort,
    /// Returns a single constant i32.
    ConstantReturnI32(i32),
    /// Returns one of its parameters unchanged (usually `return l0`).
    Identity { param: u32 },
    /// Calls exactly one function with the params forwarded, void return.
    /// `target` is the callee's func index.
    ThunkVoid { target: u32 },
    /// Calls exactly one function with the params forwarded, returns its result.
    ThunkReturn { target: u32 },
    /// Returns a global variable unchanged.
    GlobalGetter { global: u32 },
    /// Sets a global variable from a parameter and returns void.
    GlobalSetter { global: u32, param: u32 },
    /// Returns a field load of the form `*(T*)(l0 + K)`.
    FieldGetter { base_param: u32, offset: u64 },
    /// Stores a parameter into a field: `*(T*)(l0 + K) = lN`.
    FieldSetter {
        base_param: u32,
        offset: u64,
        value_param: u32,
    },
    /// No recognised pattern — caller should fall back to other heuristics.
    Unknown,
}

impl Pattern {
    /// A short display tag useful for CLI dumps.
    pub fn tag(&self) -> &'static str {
        match self {
            Pattern::Nop => "nop",
            Pattern::Abort => "abort",
            Pattern::ConstantReturnI32(_) => "const_ret",
            Pattern::Identity { .. } => "identity",
            Pattern::ThunkVoid { .. } => "thunk_void",
            Pattern::ThunkReturn { .. } => "thunk_ret",
            Pattern::GlobalGetter { .. } => "getter_g",
            Pattern::GlobalSetter { .. } => "setter_g",
            Pattern::FieldGetter { .. } => "getter_f",
            Pattern::FieldSetter { .. } => "setter_f",
            Pattern::Unknown => "unknown",
        }
    }

    /// Confidence score. Pattern-matched names are very reliable —
    /// structurally they can't be wrong (modulo lifter bugs).
    pub fn confidence(&self) -> f32 {
        match self {
            Pattern::Unknown => 0.0,
            Pattern::ThunkVoid { .. } | Pattern::ThunkReturn { .. } => 0.85,
            _ => 0.9,
        }
    }

    /// Suggest a name given access to the module (for resolving target
    /// function names in thunks).
    pub fn suggest_name(&self, module: &Module, self_idx: FuncIdx) -> Option<String> {
        let suffix = format!("_{}", self_idx.0);
        Some(match self {
            Pattern::Nop => format!("nop{suffix}"),
            Pattern::Abort => format!("abort{suffix}"),
            Pattern::ConstantReturnI32(v) => {
                if *v == 0 {
                    format!("return_zero{suffix}")
                } else {
                    format!("return_const_0x{:x}{suffix}", *v as u32)
                }
            }
            Pattern::Identity { .. } => format!("identity{suffix}"),
            Pattern::ThunkVoid { target } | Pattern::ThunkReturn { target } => {
                let n = module.func_display_name(FuncIdx(*target));
                // Only use the target name if it's more than the generic "func[N]"
                // (otherwise we'd produce `func_8531__thunk_8571` noise).
                if n.starts_with("func[") {
                    return None;
                }
                let sanitized = sanitize(&n);
                match self {
                    Pattern::ThunkVoid { .. } => format!("{sanitized}_thunk_void{suffix}"),
                    Pattern::ThunkReturn { .. } => format!("{sanitized}_thunk{suffix}"),
                    _ => unreachable!(),
                }
            }
            Pattern::GlobalGetter { global } => format!("get_g{global}{suffix}"),
            Pattern::GlobalSetter { global, .. } => format!("set_g{global}{suffix}"),
            Pattern::FieldGetter { offset, .. } => format!("get_field_0x{offset:x}{suffix}"),
            Pattern::FieldSetter { offset, .. } => format!("set_field_0x{offset:x}{suffix}"),
            Pattern::Unknown => return None,
        })
    }
}

fn sanitize(n: &str) -> String {
    let mut out = String::with_capacity(n.len());
    for c in n.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    out
}

/// Classify a single function. Returns [`Pattern::Unknown`] when nothing
/// matches — the caller should then fall back to string-xref / leave anonymous.
pub fn classify(module: &Module, ir: &FunctionIr) -> Pattern {
    let b = ir.body.as_slice();
    let num_params = ir.num_params;

    // --- 0-stmt or trailing-return-only shapes ------------------------
    if b.is_empty() {
        return Pattern::Nop;
    }
    if b.iter().all(|s| match s {
        Stmt::Nop => true,
        Stmt::Return(v) => v.is_empty(),
        _ => false,
    }) {
        return Pattern::Nop;
    }

    // --- 1-stmt body ---------------------------------------------------
    if b.len() == 1 {
        match &b[0] {
            Stmt::Unreachable => return Pattern::Abort,
            Stmt::Return(vals) if vals.len() == 1 => match &vals[0] {
                Expr::ConstI32(v) => return Pattern::ConstantReturnI32(*v),
                Expr::LocalGet(i) if *i < num_params => {
                    return Pattern::Identity { param: *i };
                }
                Expr::GlobalGet(g) => return Pattern::GlobalGetter { global: *g },
                Expr::Load { addr, offset, .. } => {
                    if let Some(param) = param_plus_const(addr) {
                        return Pattern::FieldGetter {
                            base_param: param,
                            offset: *offset,
                        };
                    }
                    if let Expr::LocalGet(p) = addr.as_ref()
                        && *p < num_params
                    {
                        return Pattern::FieldGetter {
                            base_param: *p,
                            offset: *offset,
                        };
                    }
                }
                Expr::Call { func, args } if call_forwards_params(args, num_params) => {
                    return Pattern::ThunkReturn { target: *func };
                }
                _ => {}
            },
            // Void thunks expressed as `call X; fall-through return`
            Stmt::Call { func, args } if call_forwards_params(args, num_params) => {
                return Pattern::ThunkVoid { target: *func };
            }
            _ => {}
        }
    }

    // --- 2-stmt bodies (setter / thunk-with-explicit-return) ---------
    if b.len() == 2 {
        match (&b[0], &b[1]) {
            // pattern: `call target(params...); return;`
            (Stmt::Call { func, args }, Stmt::Return(v))
                if v.is_empty() && call_forwards_params(args, num_params) =>
            {
                return Pattern::ThunkVoid { target: *func };
            }
            // pattern: `g_N = lP; return;`
            (Stmt::GlobalSet(g, Expr::LocalGet(p)), Stmt::Return(v))
                if v.is_empty() && *p < num_params =>
            {
                return Pattern::GlobalSetter {
                    global: *g,
                    param: *p,
                };
            }
            // pattern: `*(T*)(lP + K) = lV; return;`
            (
                Stmt::Store {
                    addr,
                    value,
                    offset,
                    ..
                },
                Stmt::Return(v),
            ) if v.is_empty() => {
                if let Some(p) = param_plus_const(addr)
                    && let Expr::LocalGet(vp) = value
                    && *vp < num_params
                {
                    return Pattern::FieldSetter {
                        base_param: p,
                        offset: *offset,
                        value_param: *vp,
                    };
                }
                if let Expr::LocalGet(p) = addr
                    && *p < num_params
                    && let Expr::LocalGet(vp) = value
                    && *vp < num_params
                {
                    return Pattern::FieldSetter {
                        base_param: *p,
                        offset: *offset,
                        value_param: *vp,
                    };
                }
            }
            _ => {}
        }
    }

    let _ = module;
    Pattern::Unknown
}

/// Extracts `p` from `LocalGet(p) + const` — the common "pointer offset"
/// pattern. Returns `None` if the shape doesn't match.
fn param_plus_const(e: &Expr) -> Option<u32> {
    if let Expr::Binary(op, lhs, _rhs) = e
        && matches!(op, wre_ir::BinOp::I32Add)
        && let Expr::LocalGet(p) = lhs.as_ref()
    {
        return Some(*p);
    }
    None
}

/// True if `args` are exactly `[LocalGet(0), LocalGet(1), ..., LocalGet(num_params-1)]`.
/// Used to recognise a thunk that just forwards its parameters.
fn call_forwards_params(args: &[Expr], num_params: u32) -> bool {
    if args.len() != num_params as usize {
        return false;
    }
    for (i, a) in args.iter().enumerate() {
        match a {
            Expr::LocalGet(p) if *p as usize == i => {}
            _ => return false,
        }
    }
    true
}
