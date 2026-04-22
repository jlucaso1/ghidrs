use anyhow::{Result, anyhow};

use wre_core::{FuncIdx, Module};

pub fn run(module: &Module, selector: &str, show_callees: bool, rename: bool) -> Result<()> {
    // Optionally overlay recovered names for nicer display.
    let display_name = make_name_fn(module, rename);

    let graph = wre_analyze::xrefs::build(module);

    let idx = module
        .find_func(selector)
        .ok_or_else(|| anyhow!("no function matches selector {selector:?}"))?;
    let target_name = display_name(idx);

    if show_callees {
        let callees = graph.callees(idx);
        println!(
            "; {target_name} calls {} function(s) directly",
            callees.len()
        );
        for t in callees {
            let n = display_name(FuncIdx(*t));
            let kind = if module
                .functions
                .get(*t as usize)
                .is_some_and(|f| f.is_import)
            {
                "import"
            } else {
                "local "
            };
            println!("  [{t:>5}] {kind}  {n}");
        }
        let resolved = graph.resolved_indirect_callees(idx);
        let unresolved = graph.unresolved_indirect_count(idx);
        let total_indirect = graph.indirect_call_count(idx);
        if !resolved.is_empty() {
            println!(
                "; + {} indirect call target(s) resolved via element table:",
                resolved.len()
            );
            for t in resolved {
                let n = display_name(FuncIdx(*t));
                let kind = if module
                    .functions
                    .get(*t as usize)
                    .is_some_and(|f| f.is_import)
                {
                    "import"
                } else {
                    "local "
                };
                println!("  [{t:>5}] {kind}  {n}   (indirect)");
            }
        }
        if unresolved > 0 {
            println!("; + {unresolved} indirect call(s) unresolved (dynamic index)");
        }
        if total_indirect > 0 && resolved.is_empty() && unresolved == 0 {
            println!("; + {total_indirect} indirect call(s) (not analyzed)");
        }
    } else {
        let callers = graph.callers(idx);
        println!("; {} direct caller(s) of {target_name}", callers.len());
        for site in callers {
            let n = display_name(site.caller);
            println!("  [{:>5}] at 0x{:08x}   {n}", site.caller.0, site.offset);
        }
        let indirect = graph.resolved_indirect_callers(idx);
        if !indirect.is_empty() {
            println!("; + {} caller(s) via resolved indirect:", indirect.len());
            for c in indirect {
                let n = display_name(FuncIdx(*c));
                println!("  [{:>5}] (indirect)   {n}", c);
            }
        }
    }

    Ok(())
}

/// Build a closure that resolves function indices to display names, optionally
/// applying name-recovery heuristics.
fn make_name_fn<'a>(module: &'a Module, rename: bool) -> Box<dyn Fn(FuncIdx) -> String + 'a> {
    if !rename {
        return Box::new(move |idx| module.func_display_name(idx));
    }
    let rec = wre_analyze::names::recover(module);
    let names = rec.by_func.clone();
    Box::new(move |idx| {
        if let Some(r) = names.get(&idx.0) {
            return r.name.clone();
        }
        module.func_display_name(idx)
    })
}
