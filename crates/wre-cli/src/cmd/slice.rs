use anyhow::{Result, anyhow};

use wre_analyze::xrefs;
use wre_core::{FuncIdx, Module};

pub fn run(
    module: &Module,
    from: &str,
    to: Option<&str>,
    backward: bool,
    max_depth: Option<u32>,
    rename: bool,
) -> Result<()> {
    let from_idx = module
        .find_func(from)
        .ok_or_else(|| anyhow!("no function matches from={from:?}"))?;

    let display_name: Box<dyn Fn(FuncIdx) -> String + '_> = if rename {
        let rec = wre_analyze::names::recover(module);
        let names = rec.by_func.clone();
        Box::new(move |i| {
            names
                .get(&i.0)
                .map(|r| r.name.clone())
                .unwrap_or_else(|| module.func_display_name(i))
        })
    } else {
        Box::new(move |i| module.func_display_name(i))
    };

    let graph = xrefs::build(module);

    let result = match (to, backward) {
        (Some(to), _) => {
            let to_idx = module
                .find_func(to)
                .ok_or_else(|| anyhow!("no function matches to={to:?}"))?;
            println!(
                "; reachable set between {} and {}",
                display_name(from_idx),
                display_name(to_idx)
            );
            graph.between(from_idx, to_idx)
        }
        (None, true) => {
            println!(
                "; backward reachable: functions that can transitively call {}",
                display_name(from_idx)
            );
            graph.backward_reachable(from_idx, max_depth)
        }
        (None, false) => {
            println!(
                "; forward reachable: functions transitively called by {}",
                display_name(from_idx)
            );
            graph.forward_reachable(from_idx, max_depth)
        }
    };

    println!("; {} function(s) in slice", result.len());

    // Sort by depth ascending, then by index.
    let mut entries: Vec<(u32, u32)> = result.into_iter().map(|(k, v)| (v, k)).collect();
    entries.sort();
    let mut current_depth: Option<u32> = None;
    for (depth, func) in entries {
        if current_depth != Some(depth) {
            println!();
            println!("-- depth {depth} --");
            current_depth = Some(depth);
        }
        let is_import = module
            .functions
            .get(func as usize)
            .is_some_and(|f| f.is_import);
        let tag = if is_import { "import" } else { "local " };
        println!("  [{:>5}] {tag}  {}", func, display_name(FuncIdx(func)));
    }

    Ok(())
}
