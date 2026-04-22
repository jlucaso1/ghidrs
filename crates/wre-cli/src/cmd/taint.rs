//! `wre taint` — follow bytes through the call graph.
//!
//! The command is designed to be consumed primarily by an LLM: structured
//! JSON is the default output; a human-readable summary is available via
//! `--text` for quick interactive use.
//!
//! The report shape is stable: `{ sources, per_func: { idx: summary }, ... }`.
//! Each `summary` tells you, for one function:
//! - `reads[]`: byte offsets into the source that this function reads
//! - `writes[]`: byte offsets this function writes into the source
//! - `bulk_reads[]` / `bulk_writes[]`: memory.copy/fill ranges
//! - `passes[]`: tainted values passed to other functions (the BFS follows
//!   these up to `--max-depth`)
//! - `exfiltration_sites`: count of "tainted value stored / returned", a
//!   hint that bytes leave this function without going through a call.

use anyhow::{Result, anyhow};
use serde::Serialize;
use std::collections::BTreeMap;

use wre_analyze::taint::{self, SiteKind, SourceId, TaintReport, TaintSource, TaintSummary};
use wre_core::{FuncIdx, Module};

pub fn run(
    module: &Module,
    source_spec: SourceSpec,
    max_depth: u32,
    rename: bool,
    format: OutputFormat,
) -> Result<()> {
    let source = resolve_source(module, source_spec)?;
    let report = taint::analyse(module, &[source], max_depth);
    let summary = taint::summarise(&report);

    let display_name: Box<dyn Fn(FuncIdx) -> String + '_> = if rename {
        let rec = wre_analyze::names::recover(module);
        let names = rec.by_func.clone();
        Box::new(move |idx| {
            names
                .get(&idx.0)
                .map(|r| r.name.clone())
                .unwrap_or_else(|| module.func_display_name(idx))
        })
    } else {
        Box::new(move |idx| module.func_display_name(idx))
    };

    match format {
        OutputFormat::Json => emit_json(&report, &summary, &*display_name, module),
        OutputFormat::Text => emit_text(&report, &summary, &*display_name, module),
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub enum SourceSpec {
    /// Function selector + param index.
    FuncParam { selector: String, param: u32 },
    /// Import selector + argument index.
    ThroughImport { import: String, arg: u32 },
}

#[derive(Debug, Clone, Copy)]
pub enum OutputFormat {
    Json,
    Text,
}

fn resolve_source(module: &Module, spec: SourceSpec) -> Result<TaintSource> {
    match spec {
        SourceSpec::FuncParam { selector, param } => {
            let func = module
                .find_func(&selector)
                .ok_or_else(|| anyhow!("no function matches {selector:?}"))?;
            Ok(TaintSource::FunctionParam { func, param })
        }
        SourceSpec::ThroughImport { import, arg } => {
            // Accept either a function index or the (module.name) of the import.
            if let Ok(idx) = import.parse::<u32>() {
                return Ok(TaintSource::ThroughImport { import: idx, arg });
            }
            let idx = module
                .functions
                .iter()
                .enumerate()
                .find_map(|(i, f)| {
                    if !f.is_import {
                        return None;
                    }
                    let name = module.func_display_name(FuncIdx(i as u32));
                    if name == import { Some(i as u32) } else { None }
                })
                .ok_or_else(|| anyhow!("no import matches {import:?}"))?;
            Ok(TaintSource::ThroughImport { import: idx, arg })
        }
    }
}

// ------------------------------------------------------------------------
// JSON emission
// ------------------------------------------------------------------------

#[derive(Serialize)]
struct JsonReport {
    sources: Vec<JsonSource>,
    per_func: BTreeMap<u32, JsonFunc>,
    /// Total number of functions visited by the BFS.
    funcs_analysed: usize,
    /// Functions we tried to analyse but skipped (e.g. no body). Each entry
    /// has a reason for transparency.
    funcs_skipped: Vec<JsonSkipped>,
    /// Quick-consume hints for a caller.
    suggestions: Vec<String>,
}

#[derive(Serialize)]
struct JsonSource {
    id: u32,
    description: String,
}

#[derive(Serialize)]
struct JsonFunc {
    name: String,
    reads: Vec<JsonField>,
    writes: Vec<JsonField>,
    bulk_reads: Vec<JsonBulk>,
    bulk_writes: Vec<JsonBulk>,
    passes: Vec<JsonPass>,
    exfiltration_sites: u32,
    /// If reads/writes give enough coverage, an inferred struct layout
    /// derived from them.
    inferred_struct: Option<JsonStruct>,
}

#[derive(Serialize)]
struct JsonField {
    offset: i64,
    width: u32,
    source_id: u32,
}

#[derive(Serialize)]
struct JsonBulk {
    offset: i64,
    len_hint: Option<u32>,
    source_id: u32,
}

#[derive(Serialize)]
struct JsonPass {
    callee: u32,
    callee_name: String,
    arg_idx: u32,
    offset: Option<i64>,
    is_import: bool,
    followed: bool,
    source_id: u32,
}

#[derive(Serialize)]
struct JsonStruct {
    min_offset: i64,
    max_offset: i64,
    bytes_observed: u32,
    fields: Vec<JsonField>,
}

#[derive(Serialize)]
struct JsonSkipped {
    func: u32,
    reason: String,
}

fn emit_json(
    report: &TaintReport,
    summary: &TaintSummary,
    display_name: &dyn Fn(FuncIdx) -> String,
    _module: &Module,
) {
    let sources: Vec<JsonSource> = report
        .sources
        .iter()
        .map(|s| JsonSource {
            id: s.id.0,
            description: s.description.clone(),
        })
        .collect();

    let mut per_func: BTreeMap<u32, JsonFunc> = BTreeMap::new();
    for (&fi, fs) in &summary.per_func {
        let reads: Vec<JsonField> = fs
            .reads
            .iter()
            .map(|(o, w, sid)| JsonField {
                offset: *o,
                width: *w,
                source_id: sid.0,
            })
            .collect();
        let writes: Vec<JsonField> = fs
            .writes
            .iter()
            .map(|(o, w, sid)| JsonField {
                offset: *o,
                width: *w,
                source_id: sid.0,
            })
            .collect();
        let passes: Vec<JsonPass> = fs
            .passes
            .iter()
            .map(|p| JsonPass {
                callee: p.callee,
                callee_name: display_name(FuncIdx(p.callee)),
                arg_idx: p.arg_idx,
                offset: p.offset,
                is_import: p.is_import,
                followed: p.followed,
                source_id: p.source.0,
            })
            .collect();
        let inferred_struct = infer_struct(&reads, &writes);
        per_func.insert(
            fi,
            JsonFunc {
                name: display_name(FuncIdx(fi)),
                reads,
                writes,
                bulk_reads: fs
                    .bulk_reads
                    .iter()
                    .map(|(o, l, sid)| JsonBulk {
                        offset: *o,
                        len_hint: *l,
                        source_id: sid.0,
                    })
                    .collect(),
                bulk_writes: fs
                    .bulk_writes
                    .iter()
                    .map(|(o, l, sid)| JsonBulk {
                        offset: *o,
                        len_hint: *l,
                        source_id: sid.0,
                    })
                    .collect(),
                passes,
                exfiltration_sites: fs.exfiltration_sites,
                inferred_struct,
            },
        );
    }

    let suggestions = build_suggestions(report, summary);
    let payload = JsonReport {
        sources,
        per_func,
        funcs_analysed: report.funcs_analysed.len(),
        funcs_skipped: report
            .funcs_skipped
            .iter()
            .map(|(f, r)| JsonSkipped {
                func: f.0,
                reason: r.clone(),
            })
            .collect(),
        suggestions,
    };

    let out = serde_json::to_string_pretty(&payload).expect("serialize");
    println!("{out}");
}

/// Very simple struct inference from the read/write offset list: if we
/// observe at least one field, compute min/max and flatten overlapping
/// widths into a compact list.
fn infer_struct(reads: &[JsonField], writes: &[JsonField]) -> Option<JsonStruct> {
    use std::collections::BTreeMap as Map;
    let mut combined: Map<i64, u32> = Map::new();
    for f in reads.iter().chain(writes.iter()) {
        let w = combined.entry(f.offset).or_insert(f.width);
        *w = (*w).max(f.width);
    }
    if combined.is_empty() {
        return None;
    }
    let &min = combined.keys().next().unwrap();
    let &max = combined.keys().next_back().unwrap();
    let max_width = *combined.get(&max).unwrap();
    let max_end = max + max_width as i64;
    let bytes_observed: u32 = combined.values().sum();
    let fields: Vec<JsonField> = combined
        .into_iter()
        .map(|(o, w)| JsonField {
            offset: o,
            width: w,
            source_id: 0,
        })
        .collect();
    Some(JsonStruct {
        min_offset: min,
        max_offset: max_end,
        bytes_observed,
        fields,
    })
}

fn build_suggestions(report: &TaintReport, summary: &TaintSummary) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // High-level: where do tainted bytes exit the module?
    let mut import_sinks: BTreeMap<(u32, u32), u32> = BTreeMap::new();
    for s in &report.sites {
        if let SiteKind::PassedToCall {
            callee,
            arg_idx,
            is_import: true,
            ..
        } = &s.kind
        {
            *import_sinks.entry((*callee, *arg_idx)).or_insert(0) += 1;
        }
    }
    for ((callee, arg), count) in import_sinks {
        out.push(format!(
            "tainted bytes reach import func[{callee}] arg {arg} ({count} sites) — candidate I/O boundary"
        ));
    }

    // Struct size suggestion at the entry point(s).
    for src in &report.sources {
        if let Some(fs) = summary.per_func.get(&src.entry.func.0) {
            if !fs.reads.is_empty() || !fs.writes.is_empty() {
                let reads_only: Vec<JsonField> = fs
                    .reads
                    .iter()
                    .map(|(o, w, sid)| JsonField {
                        offset: *o,
                        width: *w,
                        source_id: sid.0,
                    })
                    .collect();
                let writes_only: Vec<JsonField> = fs
                    .writes
                    .iter()
                    .map(|(o, w, sid)| JsonField {
                        offset: *o,
                        width: *w,
                        source_id: sid.0,
                    })
                    .collect();
                if let Some(st) = infer_struct(&reads_only, &writes_only) {
                    out.push(format!(
                        "source {}: struct observed from {} to {} ({} bytes across {} fields)",
                        src.description,
                        st.min_offset,
                        st.max_offset,
                        st.bytes_observed,
                        st.fields.len()
                    ));
                }
            }
        }
    }

    out
}

// ------------------------------------------------------------------------
// Text emission (optional, for humans)
// ------------------------------------------------------------------------

fn emit_text(
    report: &TaintReport,
    summary: &TaintSummary,
    display_name: &dyn Fn(FuncIdx) -> String,
    _module: &Module,
) {
    println!("=== taint sources ===");
    for src in &report.sources {
        println!("  [S{}] {}", src.id.0, src.description);
    }
    println!();
    for (&fi, fs) in &summary.per_func {
        let name = display_name(FuncIdx(fi));
        println!("─── func[{fi}] {name} ───");
        if !fs.reads.is_empty() {
            println!("  reads  {}:", fs.reads.len());
            for (off, w, sid) in &fs.reads {
                println!("    source[{off:+}..+{w}] (S{})", sid.0);
            }
        }
        if !fs.writes.is_empty() {
            println!("  writes {}:", fs.writes.len());
            for (off, w, sid) in &fs.writes {
                println!("    source[{off:+}..+{w}] (S{})", sid.0);
            }
        }
        if !fs.bulk_reads.is_empty() {
            println!("  bulk reads {}:", fs.bulk_reads.len());
            for (off, l, sid) in &fs.bulk_reads {
                println!(
                    "    source[{off:+}..+{}] (S{})",
                    l.map(|x| x.to_string()).unwrap_or_else(|| "?".into()),
                    sid.0
                );
            }
        }
        if !fs.bulk_writes.is_empty() {
            println!("  bulk writes {}:", fs.bulk_writes.len());
            for (off, l, sid) in &fs.bulk_writes {
                println!(
                    "    source[{off:+}..+{}] (S{})",
                    l.map(|x| x.to_string()).unwrap_or_else(|| "?".into()),
                    sid.0
                );
            }
        }
        if !fs.passes.is_empty() {
            println!("  passes to calls:");
            for p in &fs.passes {
                let tag = if p.is_import {
                    "→ IMPORT (sink)"
                } else if p.followed {
                    "→ followed"
                } else {
                    "→ not followed"
                };
                let off = p.offset.map(|o| format!("@{o}")).unwrap_or_default();
                println!(
                    "    arg{} {off}  func[{}] {}  {tag}",
                    p.arg_idx,
                    p.callee,
                    display_name(FuncIdx(p.callee))
                );
            }
        }
        if fs.exfiltration_sites > 0 {
            println!("  exfil sites: {}", fs.exfiltration_sites);
        }
        println!();
    }

    let suggestions = build_suggestions(report, summary);
    if !suggestions.is_empty() {
        println!("=== suggestions ===");
        for s in suggestions {
            println!("  • {s}");
        }
    }
    let _ = SourceId;
}
