use anyhow::{Result, anyhow};

use wre_analyze::{struct_merge, struct_recover};
use wre_core::{FuncIdx, Module};

pub fn run_merge(
    module: &Module,
    rename: bool,
    min_members: usize,
    max_structs: usize,
) -> Result<()> {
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

    let merged = struct_merge::merge_module(module);
    eprintln!(
        "; consolidated {} struct(s) across {} (func, local) nodes",
        merged.len(),
        merged.iter().map(|m| m.members.len()).sum::<usize>()
    );

    let mut shown = 0usize;
    for m in &merged {
        if m.members.len() < min_members {
            continue;
        }
        if shown >= max_structs {
            break;
        }
        shown += 1;
        print!("{}", struct_merge::render_struct_comment(m));
        // Members list, truncated.
        let show_n = 6.min(m.members.len());
        print!("// members: ");
        for (i, (fi, li)) in m.members.iter().take(show_n).enumerate() {
            if i > 0 {
                print!(", ");
            }
            print!("{}.l{}", display_name(FuncIdx(*fi)), li);
        }
        if m.members.len() > show_n {
            print!(", … ({} more)", m.members.len() - show_n);
        }
        println!();
        println!();
    }
    eprintln!("{shown} struct(s) shown");
    Ok(())
}

pub fn run(module: &Module, selector: &str, rename: bool) -> Result<()> {
    let idx = if selector == "all" {
        None
    } else {
        Some(
            module
                .find_func(selector)
                .ok_or_else(|| anyhow!("no function matches selector {selector:?}"))?,
        )
    };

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

    let funcs: Vec<FuncIdx> = match idx {
        Some(i) => vec![i],
        None => module
            .functions
            .iter()
            .filter(|f| !f.is_import)
            .map(|f| f.idx)
            .collect(),
    };

    for fi in funcs {
        let Ok(ir) = wre_ir::lift_function(module, fi) else {
            continue;
        };
        let layouts = struct_recover::recover_function(&ir);

        // Only show functions that actually observed field accesses.
        if layouts.per_local.values().all(|l| l.is_empty()) {
            continue;
        }

        println!("; === {} (func[{}]) ===", display_name(fi), fi.0);
        for (local, layout) in &layouts.per_local {
            if layout.is_empty() {
                continue;
            }
            let role = if *local < ir.num_params {
                format!("param {local}")
            } else {
                format!("local {local}")
            };
            let total_size = layout.size_bytes();
            let flags = if layout.has_dynamic_index {
                " [+dynamic index]"
            } else {
                ""
            };
            let passed = if layout.passed_to_calls > 0 {
                format!(" [passed to {} call(s)]", layout.passed_to_calls)
            } else {
                String::new()
            };
            println!(
                "struct l{local}__{name}  /* {role}, {total_size} bytes{flags}{passed} */ {{",
                name = sanitize(&display_name(fi)),
            );

            // Render fields, inserting gap placeholders where offsets aren't contiguous.
            let mut cursor: i64 = layout.fields.keys().next().copied().unwrap_or(0);
            let first_off = cursor;
            if first_off != 0 {
                println!("    /* implicit {first_off}-byte header */");
            }
            for (&off, f) in &layout.fields {
                if off > cursor {
                    let gap = off - cursor;
                    println!("    uint8_t  _pad_{:x}[{}];      /* gap */", cursor, gap);
                }
                let kind = f.dominant_kind();
                print!("    {:<8} f_0x{:x};", kind.c_type(), off);
                // Accesses summary.
                print!("  /* reads={} writes={}", f.reads, f.writes);
                if f.kinds.len() > 1 {
                    print!(
                        ", alt_widths={}",
                        f.kinds
                            .iter()
                            .filter(|(k, _)| **k != kind)
                            .map(|(k, c)| format!("{}×{}", c, k.c_type()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                println!(" */");
                cursor = off + f.dominant_size() as i64;
            }
            println!("}};  /* total observed: {total_size} bytes */");
            println!();
        }
    }
    Ok(())
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect()
}
