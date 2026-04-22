//! `wre inspect` — one-shot JSON dossier for a single function.
//!
//! This command bundles everything an LLM needs to reason about a function
//! into a single JSON payload: metadata, decompile text, recovered struct
//! layouts per pointer-typed local, type hints, direct and indirect xrefs,
//! and taint summaries per parameter.
//!
//! The default output is optimised for LLM context budget — long decompile
//! output is suppressed when the body exceeds a threshold; callers can
//! opt in via `--full`. Taint sources are computed per-param with a
//! capped depth.

use anyhow::{Context, Result, anyhow};
use serde::Serialize;
use std::collections::BTreeMap;

use wre_analyze::{AnalysisContext, api_catalog, patterns, struct_recover, taint, types};
use wre_core::{FuncIdx, Module};

#[derive(Serialize)]
pub struct InspectReport {
    pub meta: FuncMeta,
    pub signature: FuncSig,
    pub classification: Classification,
    pub xrefs: XrefsView,
    pub locals: LocalsView,
    pub structs: Vec<StructView>,
    pub taint_per_param: Vec<ParamTaint>,
    pub decompile: DecompileView,
    /// High-level hints an LLM can act on without reading further fields.
    pub hints: Vec<String>,
}

#[derive(Serialize)]
pub struct FuncMeta {
    pub idx: u32,
    pub name: String,
    pub is_import: bool,
    body_bytes: Option<usize>,
    name_source: String,
    name_confidence: f32,
    string_refs: Vec<String>,
}

#[derive(Serialize)]
pub struct FuncSig {
    params: Vec<String>,
    results: Vec<String>,
}

#[derive(Serialize)]
pub struct Classification {
    pattern: Option<String>,
    pattern_confidence: f32,
    /// If this function is a defined-side caller of an import, the import's
    /// category (e.g. "sig-out", "crypto"). Multi-role funcs may appear
    /// here with several labels.
    api_boundaries: Vec<String>,
}

#[derive(Serialize)]
pub struct XrefsView {
    direct_callers: Vec<CallerView>,
    indirect_callers: Vec<CallerView>,
    direct_callees: Vec<CallerView>,
    indirect_callees: Vec<CallerView>,
    unresolved_indirect_calls: u32,
}

#[derive(Serialize)]
pub struct CallerView {
    pub idx: u32,
    pub name: String,
    pub is_import: bool,
}

#[derive(Serialize)]
pub struct LocalsView {
    num_params: u32,
    total_locals: usize,
    /// Subset: locals whose usage pattern looks like a pointer.
    pointer_typed: Vec<PointerLocal>,
}

#[derive(Serialize)]
pub struct PointerLocal {
    idx: u32,
    role: String,
    pointee: String,
}

#[derive(Serialize)]
pub struct StructView {
    local: u32,
    role: String,
    total_bytes: u64,
    has_dynamic_index: bool,
    passed_to_calls: u32,
    fields: Vec<StructFieldView>,
}

#[derive(Serialize)]
pub struct StructFieldView {
    offset: i64,
    c_type: String,
    width: u32,
    reads: u32,
    writes: u32,
}

#[derive(Serialize)]
pub struct ParamTaint {
    param: u32,
    funcs_analysed: usize,
    inferred_struct_size: Option<u64>,
    inferred_struct_fields: Vec<StructFieldView>,
    sinks: Vec<TaintSinkView>,
}

#[derive(Serialize)]
pub struct TaintSinkView {
    callee: u32,
    callee_name: String,
    arg_idx: u32,
    offset: Option<i64>,
    is_import: bool,
}

#[derive(Serialize)]
pub struct DecompileView {
    /// Always present for small bodies; omitted when body exceeds
    /// `truncate_threshold` unless `full: true`.
    text: Option<String>,
    truncated: bool,
    body_bytes: usize,
}

pub fn run(
    module: &Module,
    selector: &str,
    taint_depth: u32,
    full: bool,
    body_threshold: usize,
) -> Result<()> {
    let ctx = AnalysisContext::build(module);
    let report = inspect_one(&ctx, selector, taint_depth, full, body_threshold)?;
    let out = serde_json::to_string_pretty(&report).context("serialize inspect report")?;
    println!("{out}");
    Ok(())
}

/// Run `inspect` over multiple selectors in one invocation, reusing the
/// analysis context across calls for speed. Emits a JSON array.
pub fn run_bundle(
    module: &Module,
    selectors: &[String],
    taint_depth: u32,
    full: bool,
    body_threshold: usize,
) -> Result<()> {
    let ctx = AnalysisContext::build(module);
    let mut reports: Vec<serde_json::Value> = Vec::with_capacity(selectors.len());
    let mut errors: Vec<serde_json::Value> = Vec::new();
    for sel in selectors {
        match inspect_one(&ctx, sel, taint_depth, full, body_threshold) {
            Ok(r) => reports.push(serde_json::to_value(&r)?),
            Err(e) => errors.push(serde_json::json!({
                "selector": sel,
                "error": e.to_string(),
            })),
        }
    }
    let payload = serde_json::json!({
        "reports": reports,
        "errors": errors,
        "count": reports.len(),
    });
    println!("{}", serde_json::to_string_pretty(&payload)?);
    Ok(())
}

/// Produce a report for a single function, reusing the given context.
/// Use this from the bundle command too.
pub fn inspect_one(
    ctx: &AnalysisContext<'_>,
    selector: &str,
    taint_depth: u32,
    full: bool,
    body_threshold: usize,
) -> Result<InspectReport> {
    let module = ctx.module();
    let idx = module
        .find_func(selector)
        .ok_or_else(|| anyhow!("no function matches {selector:?}"))?;

    let rec = ctx.names();
    let display_name = |i: FuncIdx| -> String {
        rec.by_func
            .get(&i.0)
            .map(|r| r.name.clone())
            .unwrap_or_else(|| module.func_display_name(i))
    };
    let name_record = rec.by_func.get(&idx.0);

    // Metadata.
    let f = &module.functions[idx.0 as usize];
    let ftype = module.func_type(idx);
    let meta = FuncMeta {
        idx: idx.0,
        name: display_name(idx),
        is_import: f.is_import,
        body_bytes: f.body.as_ref().map(|b| b.body_len),
        name_source: name_record
            .map(|r| format!("{:?}", r.source))
            .unwrap_or_else(|| "None".into()),
        name_confidence: name_record.map(|r| r.confidence).unwrap_or(0.0),
        string_refs: name_record
            .map(|r| r.string_refs.iter().take(8).cloned().collect())
            .unwrap_or_default(),
    };

    let signature = FuncSig {
        params: ftype
            .map(|t| t.params.iter().map(|p| p.to_string()).collect())
            .unwrap_or_default(),
        results: ftype
            .map(|t| t.results.iter().map(|p| p.to_string()).collect())
            .unwrap_or_default(),
    };

    // Classification (reuses call graph from context).
    let classification = build_classification(ctx, &idx);

    // Xrefs (reuses call graph from context).
    let graph = ctx.call_graph();
    let xrefs_v = XrefsView {
        direct_callers: graph
            .callers(idx)
            .iter()
            .map(|s| s.caller.0)
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .map(|c| CallerView {
                idx: c,
                name: display_name(FuncIdx(c)),
                is_import: module
                    .functions
                    .get(c as usize)
                    .is_some_and(|f| f.is_import),
            })
            .collect(),
        indirect_callers: graph
            .resolved_indirect_callers(idx)
            .iter()
            .map(|&c| CallerView {
                idx: c,
                name: display_name(FuncIdx(c)),
                is_import: module
                    .functions
                    .get(c as usize)
                    .is_some_and(|f| f.is_import),
            })
            .collect(),
        direct_callees: graph
            .callees(idx)
            .iter()
            .map(|&c| CallerView {
                idx: c,
                name: display_name(FuncIdx(c)),
                is_import: module
                    .functions
                    .get(c as usize)
                    .is_some_and(|f| f.is_import),
            })
            .collect(),
        indirect_callees: graph
            .resolved_indirect_callees(idx)
            .iter()
            .map(|&c| CallerView {
                idx: c,
                name: display_name(FuncIdx(c)),
                is_import: module
                    .functions
                    .get(c as usize)
                    .is_some_and(|f| f.is_import),
            })
            .collect(),
        unresolved_indirect_calls: graph.unresolved_indirect_count(idx),
    };

    // IR-dependent views.
    let (locals_v, structs_v, taint_v, decompile_v) = if f.is_import {
        (
            LocalsView {
                num_params: signature.params.len() as u32,
                total_locals: signature.params.len(),
                pointer_typed: Vec::new(),
            },
            Vec::new(),
            Vec::new(),
            DecompileView {
                text: Some(format!("// imported: {}\n", display_name(idx))),
                truncated: false,
                body_bytes: 0,
            },
        )
    } else {
        let Ok(ir) = wre_ir::lift_function(module, idx) else {
            return Err(anyhow!("failed to lift func[{}]", idx.0));
        };
        let ir = wre_ir::propagate_constants(ir);

        let hints = types::infer(&ir);
        let layouts = struct_recover::recover_function(&ir);
        let decompile_text = wre_decompile::decompile_with_hints(module, &ir, &hints);
        let body_bytes = f.body.as_ref().map(|b| b.body_len).unwrap_or(0);
        let truncate = !full && body_bytes > body_threshold;

        // Pointer-typed locals.
        let mut ptr_locals: Vec<PointerLocal> = Vec::new();
        for i in 0..ir.locals.len() as u32 {
            if hints.is_pointer(i) {
                let is_param = i < ir.num_params;
                ptr_locals.push(PointerLocal {
                    idx: i,
                    role: if is_param { "param" } else { "local" }.into(),
                    pointee: hints
                        .pointee(i)
                        .map(|h| h.c_type())
                        .unwrap_or("void")
                        .into(),
                });
            }
        }

        let locals = LocalsView {
            num_params: ir.num_params,
            total_locals: ir.locals.len(),
            pointer_typed: ptr_locals,
        };

        let structs = layouts
            .per_local
            .iter()
            .filter(|(_, l)| !l.is_empty())
            .map(|(&local, l)| StructView {
                local,
                role: if local < ir.num_params {
                    "param".into()
                } else {
                    "local".into()
                },
                total_bytes: l.size_bytes(),
                has_dynamic_index: l.has_dynamic_index,
                passed_to_calls: l.passed_to_calls,
                fields: l
                    .fields
                    .iter()
                    .map(|(&off, fa)| {
                        let kind = fa.dominant_kind();
                        StructFieldView {
                            offset: off,
                            c_type: kind.c_type().into(),
                            width: kind.size(),
                            reads: fa.reads,
                            writes: fa.writes,
                        }
                    })
                    .collect(),
            })
            .collect();

        let taint_v = build_taint_per_param(module, idx, &ir, taint_depth);

        let decompile = DecompileView {
            text: if truncate { None } else { Some(decompile_text) },
            truncated: truncate,
            body_bytes,
        };
        (locals, structs, taint_v, decompile)
    };

    let hints = build_hints(&meta, &classification, &xrefs_v, &taint_v, &locals_v);

    Ok(InspectReport {
        meta,
        signature,
        classification,
        xrefs: xrefs_v,
        locals: locals_v,
        structs: structs_v,
        taint_per_param: taint_v,
        decompile: decompile_v,
        hints,
    })
}

fn build_classification(ctx: &AnalysisContext<'_>, idx: &FuncIdx) -> Classification {
    let module = ctx.module();
    // Pattern classification on the function itself.
    let (pattern, pattern_confidence) = if let Ok(ir) = wre_ir::lift_function(module, *idx) {
        let p = patterns::classify(module, &ir);
        (
            match &p {
                patterns::Pattern::Unknown => None,
                _ => Some(p.tag().to_string()),
            },
            p.confidence(),
        )
    } else {
        (None, 0.0)
    };

    // API boundaries: check if this function directly calls any categorised
    // import — cheap scan via the parsed module's imports.
    let api_boundaries: Vec<String> = {
        let g = ctx.call_graph();
        let mut cats: std::collections::BTreeSet<String> = Default::default();
        for &callee in g.callees(*idx) {
            if let Some(imp_name) = module.functions.get(callee as usize).and_then(|f| {
                if !f.is_import {
                    return None;
                }
                // Map func_idx → (module, name) by finding the matching import.
                let mut fi = 0u32;
                for imp in &module.imports {
                    if matches!(imp.kind, wre_core::ImportKind::Func(_)) {
                        if fi == callee {
                            return Some((imp.module.clone(), imp.name.clone()));
                        }
                        fi += 1;
                    }
                }
                None
            }) {
                if let Some(entry) = api_catalog::classify(&imp_name.0, &imp_name.1) {
                    cats.insert(entry.category.short_label().into());
                }
            }
        }
        cats.into_iter().collect()
    };

    Classification {
        pattern,
        pattern_confidence,
        api_boundaries,
    }
}

fn build_taint_per_param(
    module: &Module,
    idx: FuncIdx,
    ir: &wre_ir::FunctionIr,
    depth: u32,
) -> Vec<ParamTaint> {
    let mut out = Vec::with_capacity(ir.num_params as usize);
    for p in 0..ir.num_params {
        let source = taint::TaintSource::FunctionParam {
            func: idx,
            param: p,
        };
        let report = taint::analyse(module, &[source], depth);

        // Aggregate sinks across all analysed funcs for this source.
        let mut sinks: Vec<TaintSinkView> = Vec::new();
        for s in &report.sites {
            if let taint::SiteKind::PassedToCall {
                callee,
                arg_idx,
                is_import,
                ..
            } = &s.kind
            {
                sinks.push(TaintSinkView {
                    callee: *callee,
                    callee_name: module.func_display_name(FuncIdx(*callee)),
                    arg_idx: *arg_idx,
                    offset: s.offset,
                    is_import: *is_import,
                });
            }
        }
        // Dedup sinks for tidiness.
        sinks.sort_by_key(|s| (s.callee, s.arg_idx, s.offset, s.is_import));
        sinks.dedup_by(|a, b| {
            a.callee == b.callee && a.arg_idx == b.arg_idx && a.offset == b.offset
        });

        // Derive the struct at the entry function from its summary.
        let summary = taint::summarise(&report);
        let (inferred_size, inferred_fields) = summary
            .per_func
            .get(&idx.0)
            .map(|fs| {
                let mut by_off: BTreeMap<i64, (u32, u32, u32)> = BTreeMap::new();
                for (off, w, _) in fs.reads.iter().chain(fs.writes.iter()) {
                    let e = by_off.entry(*off).or_insert((0, 0, 0));
                    e.0 = e.0.max(*w); // width
                }
                for (off, _, _) in &fs.reads {
                    let e = by_off.entry(*off).or_insert((0, 0, 0));
                    e.1 += 1;
                }
                for (off, _, _) in &fs.writes {
                    let e = by_off.entry(*off).or_insert((0, 0, 0));
                    e.2 += 1;
                }
                let fields: Vec<StructFieldView> = by_off
                    .into_iter()
                    .map(|(off, (w, reads, writes))| StructFieldView {
                        offset: off,
                        c_type: width_to_ctype(w),
                        width: w,
                        reads,
                        writes,
                    })
                    .collect();
                let size = fields
                    .iter()
                    .filter(|f| f.offset >= 0)
                    .map(|f| f.offset as u64 + f.width as u64)
                    .max()
                    .unwrap_or(0);
                (Some(size), fields)
            })
            .unwrap_or((None, Vec::new()));

        out.push(ParamTaint {
            param: p,
            funcs_analysed: report.funcs_analysed.len(),
            inferred_struct_size: inferred_size,
            inferred_struct_fields: inferred_fields,
            sinks: sinks.into_iter().take(32).collect(),
        });
    }
    out
}

fn width_to_ctype(w: u32) -> String {
    match w {
        1 => "u8".into(),
        2 => "u16".into(),
        4 => "u32".into(),
        8 => "u64".into(),
        n => format!("u{}", n * 8),
    }
}

fn build_hints(
    meta: &FuncMeta,
    class: &Classification,
    xrefs_v: &XrefsView,
    taint_v: &[ParamTaint],
    locals_v: &LocalsView,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = &class.pattern {
        out.push(format!("structural pattern: {p}"));
    }
    if !class.api_boundaries.is_empty() {
        out.push(format!(
            "reaches imports in categories: {}",
            class.api_boundaries.join(", ")
        ));
    }
    if xrefs_v.direct_callers.is_empty() && xrefs_v.indirect_callers.is_empty() {
        out.push(
            "no known callers — likely dispatched via call_indirect with dynamic index, \
             or an export. Check the element table."
                .into(),
        );
    }
    for pt in taint_v {
        if let Some(size) = pt.inferred_struct_size
            && size > 0
            && !pt.inferred_struct_fields.is_empty()
        {
            out.push(format!(
                "param {} is a struct of ~{} bytes ({} fields observed)",
                pt.param,
                size,
                pt.inferred_struct_fields.len()
            ));
        }
        let imports_hit: std::collections::BTreeSet<&str> = pt
            .sinks
            .iter()
            .filter(|s| s.is_import)
            .map(|s| s.callee_name.as_str())
            .collect();
        if !imports_hit.is_empty() {
            out.push(format!(
                "param {} reaches imports: {}",
                pt.param,
                imports_hit.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    if !locals_v.pointer_typed.is_empty() {
        let count = locals_v.pointer_typed.len();
        out.push(format!("{count} pointer-typed local(s) inferred"));
    }
    if let Some(src) = &meta.string_refs.first() {
        out.push(format!("string references include: {src:?}"));
    }
    out
}
