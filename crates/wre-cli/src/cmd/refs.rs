use anyhow::Result;
use serde::Serialize;

use wre_analyze::const_refs::{ConstKind, find_refs};
use wre_core::{FuncIdx, Module};

pub fn run(
    module: &Module,
    value: i64,
    is_i64: bool,
    following_filter: Option<&str>,
    rename: bool,
    json: bool,
) -> Result<()> {
    let hits = find_refs(module, value, is_i64);
    let filtered: Vec<_> = match following_filter {
        None => hits,
        Some(pat) => hits
            .into_iter()
            .filter(|h| h.following_op.contains(pat))
            .collect(),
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

    if json {
        #[derive(Serialize)]
        struct JsonHit {
            func: u32,
            func_name: String,
            const_offset: usize,
            value: i64,
            kind: String,
            following_op: String,
        }
        let out: Vec<JsonHit> = filtered
            .iter()
            .map(|h| JsonHit {
                func: h.func.0,
                func_name: display_name(h.func),
                const_offset: h.const_offset,
                value: h.value,
                kind: match h.kind {
                    ConstKind::I32 => "i32".into(),
                    ConstKind::I64 => "i64".into(),
                },
                following_op: h.following_op.clone(),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    eprintln!("; {} hit(s)", filtered.len());
    for h in filtered {
        let kind = match h.kind {
            ConstKind::I32 => "i32",
            ConstKind::I64 => "i64",
        };
        println!(
            "  [{:>5}] @ 0x{:08x}  {kind}.const {}  →  {}      ({})",
            h.func.0,
            h.const_offset,
            h.value,
            h.following_op,
            display_name(h.func)
        );
    }
    Ok(())
}
