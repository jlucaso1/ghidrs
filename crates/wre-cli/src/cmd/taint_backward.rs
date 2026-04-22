//! `wre taint-back` — backward taint tracking from a sink.
//!
//! Useful for asking "who writes to the buffer sent over the wire?" —
//! returns, per function along the reverse call chain, every write
//! (store, local.set, memory.copy) whose destination is the sink buffer.

use anyhow::{Result, anyhow};
use serde::Serialize;
use std::collections::BTreeMap;

use wre_analyze::taint_backward::{self, SinkSpec, WriteKind};
use wre_core::{FuncIdx, Module};

pub fn run(
    module: &Module,
    spec: SinkSpec,
    max_depth: u32,
    rename: bool,
    text: bool,
) -> Result<()> {
    let report = taint_backward::analyse(module, spec, max_depth);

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

    if text {
        println!("; backward taint from: {}", report.sink);
        println!(
            "; {} function(s) along the reverse call chain, {} write site(s)",
            report.funcs.len(),
            report.sites.len()
        );
        for (fi, depth) in &report.funcs {
            println!("-- depth {depth}  [{fi:>5}] {}", display_name(FuncIdx(*fi)));
            let mut here: Vec<&_> = report.sites.iter().filter(|s| s.func.0 == *fi).collect();
            here.sort_by_key(|s| match &s.kind {
                WriteKind::Store { offset, .. } => *offset,
                _ => 0,
            });
            for s in here {
                let tag = match &s.kind {
                    WriteKind::Store {
                        offset,
                        width,
                        is_store_of_const,
                    } => format!(
                        "store u{}  @ sink[{offset:+}..+{width}]{}",
                        width * 8,
                        if *is_store_of_const { "  (const)" } else { "" }
                    ),
                    WriteKind::LocalAssign { local } => format!("local {} = ...", local),
                    WriteKind::BulkWrite { len_hint } => format!(
                        "bulk {} bytes",
                        len_hint
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "?".into())
                    ),
                    WriteKind::PassedFurther { callee, arg_idx } => format!(
                        "→ passes to {} arg {}",
                        display_name(FuncIdx(*callee)),
                        arg_idx
                    ),
                };
                println!("    {tag}   {}", s.note);
            }
        }
        return Ok(());
    }

    #[derive(Serialize)]
    struct JsonReport<'a> {
        sink: &'a str,
        funcs: BTreeMap<String, u32>,
        sites: Vec<JsonSite>,
        summary: Summary,
    }
    #[derive(Serialize)]
    struct JsonSite {
        func: u32,
        func_name: String,
        depth: u32,
        kind: String,
        offset: Option<i64>,
        width: Option<u32>,
        len_hint: Option<u32>,
        callee: Option<u32>,
        callee_name: Option<String>,
        arg_idx: Option<u32>,
        is_const: Option<bool>,
        note: String,
    }
    #[derive(Serialize)]
    struct Summary {
        byte_offsets_written: Vec<i64>,
        total_writes: usize,
        bulk_writes: usize,
        const_stores: usize,
        functions_with_writes: usize,
    }

    let mut sites_json: Vec<JsonSite> = Vec::with_capacity(report.sites.len());
    let mut offsets: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
    let mut total = 0usize;
    let mut bulk = 0usize;
    let mut const_count = 0usize;
    let mut funcs_with_writes: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for s in &report.sites {
        total += 1;
        let (kind, offset, width, len_hint, callee, callee_name, arg_idx, is_const) = match &s.kind
        {
            WriteKind::Store {
                offset,
                width,
                is_store_of_const,
            } => {
                offsets.insert(*offset);
                funcs_with_writes.insert(s.func.0);
                if *is_store_of_const {
                    const_count += 1;
                }
                (
                    "store".to_string(),
                    Some(*offset),
                    Some(*width),
                    None,
                    None,
                    None,
                    None,
                    Some(*is_store_of_const),
                )
            }
            WriteKind::LocalAssign { local } => {
                funcs_with_writes.insert(s.func.0);
                (
                    "local_assign".into(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(*local),
                    None,
                )
            }
            WriteKind::BulkWrite { len_hint } => {
                bulk += 1;
                funcs_with_writes.insert(s.func.0);
                (
                    "bulk_write".into(),
                    None,
                    None,
                    *len_hint,
                    None,
                    None,
                    None,
                    None,
                )
            }
            WriteKind::PassedFurther { callee, arg_idx } => (
                "passed_further".into(),
                None,
                None,
                None,
                Some(*callee),
                Some(display_name(FuncIdx(*callee))),
                Some(*arg_idx),
                None,
            ),
        };
        sites_json.push(JsonSite {
            func: s.func.0,
            func_name: display_name(s.func),
            depth: s.depth,
            kind,
            offset,
            width,
            len_hint,
            callee,
            callee_name,
            arg_idx,
            is_const,
            note: s.note.clone(),
        });
    }
    let funcs: BTreeMap<String, u32> = report
        .funcs
        .iter()
        .map(|(&k, &v)| (format!("{}", k), v))
        .collect();

    let payload = JsonReport {
        sink: &report.sink,
        funcs,
        sites: sites_json,
        summary: Summary {
            byte_offsets_written: offsets.into_iter().collect(),
            total_writes: total,
            bulk_writes: bulk,
            const_stores: const_count,
            functions_with_writes: funcs_with_writes.len(),
        },
    };
    println!("{}", serde_json::to_string_pretty(&payload)?);
    Ok(())
}

pub fn parse_spec(
    module: &Module,
    from_import: Option<&str>,
    from_func: Option<&str>,
) -> Result<SinkSpec> {
    match (from_import, from_func) {
        (Some(_), Some(_)) => Err(anyhow!(
            "pass only one of --from-import IMPORT:ARG or --from-func FUNC:PARAM"
        )),
        (None, None) => Err(anyhow!("either --from-import or --from-func is required")),
        (Some(s), None) => {
            let (sel, a) = s
                .rsplit_once(':')
                .ok_or_else(|| anyhow!("expected IMPORT:ARG, got {s:?}"))?;
            let arg_idx: u32 = a
                .parse()
                .map_err(|_| anyhow!("arg index not a number: {a:?}"))?;
            let import = resolve_import(module, sel)?;
            Ok(SinkSpec::Import { import, arg_idx })
        }
        (None, Some(s)) => {
            let (sel, p) = s
                .rsplit_once(':')
                .ok_or_else(|| anyhow!("expected FUNC:PARAM, got {s:?}"))?;
            let param: u32 = p
                .parse()
                .map_err(|_| anyhow!("param not a number: {p:?}"))?;
            let func = module
                .find_func(sel)
                .ok_or_else(|| anyhow!("no function matches {sel:?}"))?;
            Ok(SinkSpec::FuncParam { func, param })
        }
    }
}

fn resolve_import(module: &Module, selector: &str) -> Result<u32> {
    if let Ok(i) = selector.parse::<u32>() {
        return Ok(i);
    }
    let mut fi = 0u32;
    for imp in &module.imports {
        if let wre_core::ImportKind::Func(_) = imp.kind {
            let display = module.func_display_name(FuncIdx(fi));
            if display == selector {
                return Ok(fi);
            }
            fi += 1;
        }
    }
    Err(anyhow!("import {selector:?} not found"))
}
