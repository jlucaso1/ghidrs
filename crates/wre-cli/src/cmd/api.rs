use anyhow::Result;

use wre_analyze::{
    ApiCategory, ClassifiedImport,
    api_catalog::{classify_module, tally},
    xrefs,
};
use wre_core::{FuncIdx, Module};

pub fn run(
    module: &Module,
    category_filter: Option<&str>,
    show_callers: bool,
    rename: bool,
) -> Result<()> {
    let classified = classify_module(module);

    // Header: category tally.
    let summary = tally(&classified);
    println!("=== category tally ===");
    for (cat, n) in &summary {
        println!("  {:>10}  {:>4}", cat.short_label(), n);
    }

    let cat_match = category_filter.and_then(parse_category);

    let display_name: Box<dyn Fn(FuncIdx) -> String + '_> = if rename {
        let rec = wre_analyze::names::recover(module);
        let names = rec.by_func.clone();
        Box::new(move |idx| {
            if let Some(r) = names.get(&idx.0) {
                r.name.clone()
            } else {
                module.func_display_name(idx)
            }
        })
    } else {
        Box::new(move |idx| module.func_display_name(idx))
    };

    let graph = if show_callers {
        Some(xrefs::build(module))
    } else {
        None
    };

    println!();
    println!("=== imports ===");
    let mut shown = 0usize;
    for c in &classified {
        if let Some(want) = cat_match
            && c.category != want
        {
            continue;
        }

        let callers_note = graph
            .as_ref()
            .and_then(|g| c.func_idx.map(|fi| g.all_callers(fi).len()));

        print!(
            "  [{:>3}]  {:>10}  {}.{:32}",
            c.import_idx,
            c.category.short_label(),
            c.module,
            truncate(&c.name, 32),
        );
        if !c.label.is_empty() {
            print!("  — {}", c.label);
        }
        if let Some(n) = callers_note {
            print!("  ({n} caller{})", if n == 1 { "" } else { "s" });
        }
        println!();

        if show_callers && let (Some(g), Some(fi)) = (graph.as_ref(), c.func_idx) {
            let direct: Vec<u32> = g.callers(fi).iter().map(|s| s.caller.0).collect();
            let direct_set: std::collections::HashSet<u32> = direct.iter().copied().collect();
            let all_callers = g.all_callers(fi);

            let mut seen = std::collections::HashSet::new();
            for cid in &direct {
                if seen.insert(*cid) {
                    let name = display_name(FuncIdx(*cid));
                    println!("              ← [{:>5}] (direct)   {name}", cid);
                }
            }
            for cid in &all_callers {
                if !direct_set.contains(cid) && seen.insert(*cid) {
                    let name = display_name(FuncIdx(*cid));
                    println!("              ← [{:>5}] (indirect) {name}", cid);
                }
            }
        }
        shown += 1;
    }

    eprintln!("\n{shown} import(s) listed");
    Ok(())
}

fn parse_category(s: &str) -> Option<ApiCategory> {
    use ApiCategory::*;
    let l = s.to_ascii_lowercase();
    Some(match l.as_str() {
        "net-out" | "netout" | "network-out" | "send" => NetworkOut,
        "net-in" | "netin" | "network-in" | "recv" => NetworkIn,
        "socket" | "sock" => Socket,
        "callback" | "cb" => Callback,
        "crypto" => Crypto,
        "random" | "rand" => Random,
        "thread" | "threading" => Threading,
        "sync" => Sync,
        "sched" | "scheduler" => Scheduler,
        "time" => Time,
        "fs" | "filesystem" => Filesystem,
        "syscall" => Syscall,
        "mem" | "memory" => Memory,
        "env" => Env,
        "debug" => Debug,
        "c++-eh" | "cxx-eh" | "cxxeh" | "eh" => CxxException,
        "embind" => Embind,
        "em-asm" | "emasm" | "asm-const" => AsmConst,
        "math" => Math,
        "unknown" | "?" => Unknown,
        _ => return None,
    })
}

fn truncate(s: &str, n: usize) -> std::borrow::Cow<'_, str> {
    if s.len() <= n {
        std::borrow::Cow::Borrowed(s)
    } else {
        std::borrow::Cow::Owned(format!("{}…", &s[..n.saturating_sub(1)]))
    }
}

// (keep types re-exported through analyze's root)
#[allow(dead_code)]
fn _unused(_: ClassifiedImport) {}
