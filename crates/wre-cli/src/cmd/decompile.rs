use anyhow::{Result, anyhow};

use wre_analyze::NameRecovery;
use wre_core::{FuncIdx, Module};

/// Applies name recovery (optional) to the module in place by mutating the
/// `names.func_names` map. This is a cheap way to thread recovered names
/// through `func_display_name()` without changing the decompiler's API.
fn maybe_rename(module: &mut Module, enabled: bool) -> Option<NameRecovery> {
    if !enabled {
        return None;
    }
    let rec = wre_analyze::names::recover(module);
    for (idx, r) in &rec.by_func {
        // Only insert names from heuristic source if the module doesn't already
        // have one for this function; export-sourced names go through `func_display_name`
        // already, so inserting them again is harmless but noisy.
        module
            .names
            .func_names
            .entry(*idx)
            .or_insert_with(|| r.name.clone());
    }
    Some(rec)
}

pub fn run(
    module: &Module,
    selector: &str,
    rename: bool,
    hints: bool,
    const_prop: bool,
    max_warnings: Option<usize>,
) -> Result<()> {
    // Clone module to mutate for renaming without affecting caller's view.
    let mut module_owned;
    let module_ref: &Module = if rename {
        module_owned = clone_module(module);
        maybe_rename(&mut module_owned, true);
        &module_owned
    } else {
        module
    };

    if selector == "all" {
        for f in &module_ref.functions {
            if f.is_import {
                continue;
            }
            decompile_one(module_ref, f.idx, hints, const_prop, max_warnings)?;
            println!();
        }
        return Ok(());
    }

    let idx = module_ref
        .find_func(selector)
        .ok_or_else(|| anyhow!("no function matches selector {selector:?}"))?;
    decompile_one(module_ref, idx, hints, const_prop, max_warnings)
}

fn decompile_one(
    module: &Module,
    idx: FuncIdx,
    hints: bool,
    const_prop: bool,
    _max_warnings: Option<usize>,
) -> Result<()> {
    let mut ir =
        wre_ir::lift_function(module, idx).map_err(|e| anyhow!("lifting func[{}]: {e}", idx.0))?;
    if const_prop {
        ir = wre_ir::propagate_constants(ir);
    }
    let text = if hints {
        let h = wre_analyze::types::infer(&ir);
        wre_decompile::decompile_with_hints(module, &ir, &h)
    } else {
        wre_decompile::decompile(module, &ir)
    };
    print!("{text}");
    Ok(())
}

/// Shallow clone of a Module without re-parsing bytes. The byte buffer is
/// shared via an `Arc`-like approach — but since `Module.bytes` is `Vec<u8>`,
/// we copy. For 8 MB that's fine; we only do it when `--rename` is set.
fn clone_module(m: &Module) -> Module {
    Module {
        bytes: m.bytes.clone(),
        wasm_version: m.wasm_version,
        types: m.types.clone(),
        imports: m.imports.clone(),
        functions: m.functions.clone(),
        tables: m.tables.clone(),
        memories: m.memories.clone(),
        globals: m.globals.clone(),
        exports: m.exports.clone(),
        start: m.start,
        data: m.data.clone(),
        elements: m.elements.clone(),
        custom_sections: m.custom_sections.clone(),
        names: m.names.clone(),
        producers: m.producers.clone(),
        stats: m.stats.clone(),
    }
}
