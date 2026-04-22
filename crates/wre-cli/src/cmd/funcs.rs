use std::collections::BTreeMap;

use wre_analyze::RecoverySource;
use wre_core::{FuncIdx, Module};

pub fn run(m: &Module, filter: Option<&str>, include_imports: bool, limit: usize, rename: bool) {
    // If rename requested, overlay the recovered names into a display map.
    let renamed: BTreeMap<u32, String> = if rename {
        let rec = wre_analyze::names::recover(m);
        rec.by_func
            .iter()
            .filter(|(_, r)| {
                matches!(
                    r.source,
                    RecoverySource::StringXref
                        | RecoverySource::Export
                        | RecoverySource::NameSection
                )
            })
            .map(|(k, v)| (*k, v.name.clone()))
            .collect()
    } else {
        BTreeMap::new()
    };
    let mut printed = 0usize;
    println!(
        "{:>7}  {:>6}  {:>8}  name : signature",
        "idx", "kind", "size"
    );
    for f in &m.functions {
        if f.is_import && !include_imports {
            continue;
        }
        let name = renamed
            .get(&f.idx.0)
            .cloned()
            .unwrap_or_else(|| m.func_display_name(FuncIdx(f.idx.0)));
        if let Some(pat) = filter
            && !name.contains(pat)
        {
            continue;
        }
        let sig = m
            .func_type(f.idx)
            .map(|t| t.to_string())
            .unwrap_or_else(|| "?".into());
        let size = f.body.as_ref().map(|b| b.body_len).unwrap_or(0);
        let kind = if f.is_import { "import" } else { "local" };
        println!(
            "{:>7}  {:>6}  {:>8}  {} : {}",
            f.idx.0, kind, size, name, sig
        );
        printed += 1;
        if printed >= limit {
            break;
        }
    }
    eprintln!("\n{printed} function(s) listed");
}
