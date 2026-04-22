use anyhow::{Context, Result};
use std::path::Path;

use wre_analyze::names::recover;
use wre_core::Module;

pub fn run(
    module: &Module,
    original_bytes: &[u8],
    output: &Path,
    include_synthesized: bool,
    include_locals: bool,
) -> Result<()> {
    let rec = recover(module);

    // Function names: drop any that came from the `name` section already
    // (we'd just be re-injecting the same thing). Always keep exports,
    // patterns. Optionally keep string-xref synthesized names.
    use wre_analyze::names::RecoverySource;
    let mut func_names: Vec<(u32, String)> = rec
        .by_func
        .values()
        .filter(|r| match r.source {
            RecoverySource::NameSection => false,
            RecoverySource::Export | RecoverySource::Pattern => true,
            RecoverySource::StringXref => include_synthesized,
            RecoverySource::None => false,
        })
        .map(|r| (r.func.0, r.name.clone()))
        .collect();
    // Also add names that WERE in the name section so they survive the rewrite.
    for (&idx, n) in &module.names.func_names {
        func_names.push((idx, n.clone()));
    }
    func_names.sort_by_key(|(i, _)| *i);
    func_names.dedup_by_key(|(i, _)| *i);

    // Preserve existing local names, plus optionally emit synthetic ones
    // for pointer-typed params inferred by the type heuristic.
    let mut local_names_by_func: std::collections::BTreeMap<u32, Vec<(u32, String)>> =
        std::collections::BTreeMap::new();
    for (&(func, local), name) in &module.names.local_names {
        local_names_by_func
            .entry(func)
            .or_default()
            .push((local, name.clone()));
    }
    if include_locals {
        for f in &module.functions {
            if f.is_import {
                continue;
            }
            let Some(body) = &f.body else { continue };
            let Some(ftype) = module.func_type(f.idx) else {
                continue;
            };

            // Actual WASM-visible local count for this function — we must
            // not emit name-section entries for indices beyond this, or
            // validators (wabt's wasm-validate) reject the module.
            let wasm_local_count: u32 =
                ftype.params.len() as u32 + body.locals.iter().map(|(n, _)| *n).sum::<u32>();

            let Ok(ir) = wre_ir::lift_function(module, f.idx) else {
                continue;
            };
            let hints = wre_analyze::types::infer(&ir);
            let existing = local_names_by_func.entry(f.idx.0).or_default();
            // Drop any pre-existing entry whose index is out of range.
            existing.retain(|(i, _)| *i < wasm_local_count);
            let existing_set: std::collections::HashSet<u32> =
                existing.iter().map(|(i, _)| *i).collect();
            for &local_idx in hints.locals.keys() {
                if local_idx >= wasm_local_count || existing_set.contains(&local_idx) {
                    continue;
                }
                if hints.is_pointer(local_idx) {
                    let pointee = hints
                        .pointee(local_idx)
                        .map(|h| h.c_type())
                        .unwrap_or("void");
                    let is_param = local_idx < ir.num_params;
                    let prefix = if is_param { "p" } else { "v" };
                    let name = format!("{prefix}{local_idx}_{pointee}ptr");
                    existing.push((local_idx, name));
                }
            }
        }
    }
    let local_names: Vec<(u32, Vec<(u32, String)>)> = local_names_by_func.into_iter().collect();

    let module_name = module.names.module_name.as_deref();

    let out_bytes =
        wre_parse::rewrite::inject_names(original_bytes, module_name, &func_names, &local_names);
    std::fs::write(output, &out_bytes).with_context(|| format!("writing {}", output.display()))?;

    eprintln!(
        "wrote {} bytes to {} ({} function names, {} funcs with local names)",
        out_bytes.len(),
        output.display(),
        func_names.len(),
        local_names.len()
    );
    Ok(())
}
