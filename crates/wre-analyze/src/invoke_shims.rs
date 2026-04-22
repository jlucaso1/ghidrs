//! Recognise Emscripten's `invoke_*` exception-handling trampolines.
//!
//! When Emscripten compiles C++ with exceptions enabled, every indirect
//! call goes through a generated JS shim named `invoke_<signature>`
//! (e.g. `invoke_ii`, `invoke_viiii`). Signature letters: `v` = void,
//! `i` = i32, `j` = i64, `f` = f32, `d` = f64; the first letter is the
//! return, the rest are the params.
//!
//! The shim's WASM signature is `(fnIdx, arg0, arg1, …)` — `fnIdx` is a
//! table index into `table 0`, and the remaining params are forwarded to
//! `table[fnIdx]`. If `fnIdx` is a constant, we can resolve the call
//! statically by looking it up in the element table.
//!
//! Downstream analyses (call-graph, slice, taint) consult [`InvokeShims`]
//! to treat `invoke_*(const_idx, a, b, …)` the same as a direct call to
//! `table[const_idx]` with args `(a, b, …)`.

use std::collections::HashMap;

use wre_core::{ImportKind, Module};

#[derive(Debug, Clone, Default)]
pub struct InvokeShims {
    /// Set of function indices that are Emscripten `invoke_*` imports.
    shim_funcs: HashMap<u32, ShimInfo>,
    /// `(table_idx, table_offset) -> func_idx` of the active element segments.
    element_lookup: HashMap<(u32, u64), u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct ShimInfo {
    /// Total parameter count including the leading fn-index slot.
    pub param_count: u32,
}

impl InvokeShims {
    /// Scan the module's imports for Emscripten `invoke_*` names and build
    /// the shim catalog.
    pub fn build(module: &Module) -> Self {
        let mut shim_funcs = HashMap::new();
        let mut func_idx: u32 = 0;
        for imp in &module.imports {
            if let ImportKind::Func(ti) = imp.kind {
                if imp.module == "env" && imp.name.starts_with("invoke_") {
                    let param_count = module
                        .types
                        .get(ti.0 as usize)
                        .map(|t| t.params.len() as u32)
                        .unwrap_or(0);
                    shim_funcs.insert(func_idx, ShimInfo { param_count });
                }
                func_idx += 1;
            }
        }
        let mut element_lookup = HashMap::new();
        for el in &module.elements {
            let Some(base) = el.offset else { continue };
            for (i, &fi) in el.func_indices.iter().enumerate() {
                element_lookup.insert((el.table_idx.0, base + i as u64), fi);
            }
        }
        Self {
            shim_funcs,
            element_lookup,
        }
    }

    /// True if `func_idx` is an Emscripten `invoke_*` shim.
    pub fn is_shim(&self, func_idx: u32) -> bool {
        self.shim_funcs.contains_key(&func_idx)
    }

    /// Resolve a call to the shim into a direct call, if possible.
    ///
    /// Returns `Some((resolved_target, args_without_fn_idx))` when the
    /// shim's first arg is a constant that hits the element table.
    /// Returns `None` when either the callee isn't a shim, or the index
    /// isn't a constant, or it doesn't resolve against any element segment.
    pub fn resolve<'a>(
        &self,
        callee_func_idx: u32,
        args: &'a [wre_ir::Expr],
    ) -> Option<(u32, &'a [wre_ir::Expr])> {
        if !self.is_shim(callee_func_idx) {
            return None;
        }
        let first = args.first()?;
        let index = match first {
            wre_ir::Expr::ConstI32(v) => *v as u32 as u64,
            wre_ir::Expr::ConstI64(v) => *v as u64,
            _ => return None,
        };
        // Default to table 0 — every invoke_* emission by Emscripten uses
        // the primary function table.
        let target = self.element_lookup.get(&(0, index)).copied()?;
        Some((target, &args[1..]))
    }
}
