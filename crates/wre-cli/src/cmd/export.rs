//! Consolidated JSON export: everything an external script needs to work
//! with the module without re-parsing it.
//!
//! The schema is intentionally flat and stable. Fields that are expensive
//! (per-function IR, decompile text, struct layouts) are optional and
//! controlled by flags so small runs stay fast.

use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

use wre_analyze::{api_catalog::classify_module, names::recover, xrefs};
use wre_core::{FuncIdx, Module};

#[derive(Serialize)]
struct Export<'a> {
    module: ModuleSummary<'a>,
    imports: Vec<ImportRecord<'a>>,
    functions: Vec<FunctionRecord>,
    names: Vec<NameRecord>,
    call_graph: Option<CallGraphExport>,
    structs: Option<Vec<FunctionStructsRecord>>,
    element_tables: Vec<ElementTableRecord>,
}

#[derive(Serialize)]
struct ModuleSummary<'a> {
    wasm_version: u32,
    total_bytes: usize,
    n_types: usize,
    n_imports: usize,
    n_functions_total: usize,
    n_functions_defined: usize,
    n_globals: usize,
    n_memories: usize,
    n_tables: usize,
    n_exports: usize,
    n_data: usize,
    n_elements: usize,
    n_customs: usize,
    start: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    module_name: Option<&'a str>,
}

#[derive(Serialize)]
struct ImportRecord<'a> {
    index: usize,
    func_index: Option<u32>,
    module: &'a str,
    name: &'a str,
    kind: &'a str,
    category: String,
    label: String,
    buf_arg: Option<u32>,
    len_arg: Option<u32>,
}

#[derive(Serialize)]
struct FunctionRecord {
    index: u32,
    name: String,
    is_import: bool,
    params: Vec<String>,
    results: Vec<String>,
    body_bytes: Option<usize>,
}

#[derive(Serialize)]
struct NameRecord {
    index: u32,
    name: String,
    source: String,
    confidence: f32,
    string_refs: Vec<String>,
}

#[derive(Serialize)]
struct CallGraphExport {
    /// caller_idx → [callee_idx]
    callees: BTreeMap<u32, Vec<u32>>,
    /// target_idx → [caller_idx]
    callers: BTreeMap<u32, Vec<u32>>,
    indirect_calls: BTreeMap<u32, u32>,
}

#[derive(Serialize)]
struct ElementTableRecord {
    table: u32,
    base: Option<u64>,
    entries: Vec<ElementEntry>,
}

#[derive(Serialize)]
struct ElementEntry {
    table_offset: u64,
    func_idx: u32,
    func_name: String,
}

#[derive(Serialize)]
struct FunctionStructsRecord {
    func_idx: u32,
    per_local: BTreeMap<u32, StructExport>,
}

#[derive(Serialize)]
struct StructExport {
    role: String,
    total_bytes: u64,
    has_dynamic_index: bool,
    passed_to_calls: u32,
    fields: Vec<FieldExport>,
}

#[derive(Serialize)]
struct FieldExport {
    offset: i64,
    c_type: String,
    size: u32,
    reads: u32,
    writes: u32,
}

pub fn run(
    module: &Module,
    output: Option<&Path>,
    include_call_graph: bool,
    include_structs: bool,
    rename: bool,
    pretty: bool,
) -> Result<()> {
    let name_rec = if rename { Some(recover(module)) } else { None };
    let display_name = |idx: FuncIdx| -> String {
        name_rec
            .as_ref()
            .and_then(|r| r.by_func.get(&idx.0))
            .map(|r| r.name.clone())
            .unwrap_or_else(|| module.func_display_name(idx))
    };

    // ----- Module summary -----
    let summary = ModuleSummary {
        wasm_version: module.wasm_version,
        total_bytes: module.bytes.len(),
        n_types: module.types.len(),
        n_imports: module.imports.len(),
        n_functions_total: module.functions.len(),
        n_functions_defined: module.functions.iter().filter(|f| !f.is_import).count(),
        n_globals: module.globals.len(),
        n_memories: module.memories.len(),
        n_tables: module.tables.len(),
        n_exports: module.exports.len(),
        n_data: module.data.len(),
        n_elements: module.elements.len(),
        n_customs: module.custom_sections.len(),
        start: module.start.map(|s| s.0),
        module_name: module.names.module_name.as_deref(),
    };

    // ----- Imports -----
    let classified = classify_module(module);
    let imports: Vec<ImportRecord> = module
        .imports
        .iter()
        .enumerate()
        .map(|(i, imp)| {
            let c = &classified[i];
            ImportRecord {
                index: i,
                func_index: c.func_idx.map(|f| f.0),
                module: &imp.module,
                name: &imp.name,
                kind: import_kind_tag(&imp.kind),
                category: c.category.short_label().to_string(),
                label: c.label.clone(),
                buf_arg: c.buf_arg,
                len_arg: c.len_arg,
            }
        })
        .collect();

    // ----- Functions -----
    let functions: Vec<FunctionRecord> = module
        .functions
        .iter()
        .map(|f| {
            let ft = module.types.get(f.type_idx.0 as usize);
            FunctionRecord {
                index: f.idx.0,
                name: display_name(f.idx),
                is_import: f.is_import,
                params: ft
                    .map(|t| t.params.iter().map(|p| p.to_string()).collect())
                    .unwrap_or_default(),
                results: ft
                    .map(|t| t.results.iter().map(|p| p.to_string()).collect())
                    .unwrap_or_default(),
                body_bytes: f.body.as_ref().map(|b| b.body_len),
            }
        })
        .collect();

    // ----- Names -----
    let names: Vec<NameRecord> = name_rec
        .as_ref()
        .map(|r| {
            r.by_func
                .values()
                .map(|n| NameRecord {
                    index: n.func.0,
                    name: n.name.clone(),
                    source: format!("{:?}", n.source),
                    confidence: n.confidence,
                    string_refs: n.string_refs.clone(),
                })
                .collect()
        })
        .unwrap_or_default();

    // ----- Call graph -----
    let call_graph = if include_call_graph {
        let g = xrefs::build(module);
        let mut callees: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut callers: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut indirect: BTreeMap<u32, u32> = BTreeMap::new();
        for f in &module.functions {
            if f.is_import {
                continue;
            }
            let cs = g.callees(f.idx);
            if !cs.is_empty() {
                callees.insert(f.idx.0, cs.to_vec());
            }
            let ic = g.indirect_call_count(f.idx);
            if ic > 0 {
                indirect.insert(f.idx.0, ic);
            }
        }
        for f in &module.functions {
            let cs = g.callers(f.idx);
            if !cs.is_empty() {
                let mut ids: Vec<u32> = cs.iter().map(|s| s.caller.0).collect();
                ids.sort_unstable();
                ids.dedup();
                callers.insert(f.idx.0, ids);
            }
        }
        Some(CallGraphExport {
            callees,
            callers,
            indirect_calls: indirect,
        })
    } else {
        None
    };

    // ----- Structs -----
    let structs = if include_structs {
        let mut out = Vec::new();
        for f in &module.functions {
            if f.is_import {
                continue;
            }
            let Ok(ir) = wre_ir::lift_function(module, f.idx) else {
                continue;
            };
            let layouts = wre_analyze::struct_recover::recover_function(&ir);
            if layouts.per_local.values().all(|l| l.is_empty()) {
                continue;
            }
            let mut per_local = BTreeMap::new();
            for (local, layout) in &layouts.per_local {
                if layout.is_empty() {
                    continue;
                }
                let role = if *local < ir.num_params {
                    format!("param {local}")
                } else {
                    format!("local {local}")
                };
                let fields: Vec<FieldExport> = layout
                    .fields
                    .iter()
                    .map(|(&off, fa)| {
                        let kind = fa.dominant_kind();
                        FieldExport {
                            offset: off,
                            c_type: kind.c_type().to_string(),
                            size: kind.size(),
                            reads: fa.reads,
                            writes: fa.writes,
                        }
                    })
                    .collect();
                per_local.insert(
                    *local,
                    StructExport {
                        role,
                        total_bytes: layout.size_bytes(),
                        has_dynamic_index: layout.has_dynamic_index,
                        passed_to_calls: layout.passed_to_calls,
                        fields,
                    },
                );
            }
            out.push(FunctionStructsRecord {
                func_idx: f.idx.0,
                per_local,
            });
        }
        Some(out)
    } else {
        None
    };

    // ----- Element tables -----
    let element_tables: Vec<ElementTableRecord> = module
        .elements
        .iter()
        .map(|el| {
            let base = el.offset.unwrap_or(0);
            ElementTableRecord {
                table: el.table_idx.0,
                base: el.offset,
                entries: el
                    .func_indices
                    .iter()
                    .enumerate()
                    .map(|(i, &fi)| ElementEntry {
                        table_offset: base + i as u64,
                        func_idx: fi,
                        func_name: display_name(FuncIdx(fi)),
                    })
                    .collect(),
            }
        })
        .collect();

    let payload = Export {
        module: summary,
        imports,
        functions,
        names,
        call_graph,
        structs,
        element_tables,
    };

    let rendered = if pretty {
        serde_json::to_string_pretty(&payload)?
    } else {
        serde_json::to_string(&payload)?
    };

    match output {
        Some(path) => std::fs::write(path, rendered)?,
        None => {
            println!("{rendered}");
        }
    }

    Ok(())
}

fn import_kind_tag(k: &wre_core::ImportKind) -> &'static str {
    use wre_core::ImportKind::*;
    match k {
        Func(_) => "func",
        Table => "table",
        Memory => "memory",
        Global => "global",
        Tag => "tag",
        Other => "other",
    }
}
