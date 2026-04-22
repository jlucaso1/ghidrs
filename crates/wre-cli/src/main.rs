//! `wre` — WASM reverse engineering CLI.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

mod cmd;

#[derive(Parser)]
#[command(name = "wre", version, about = "WASM reverse engineering toolkit", long_about = None)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print module summary: sections, counts, toolchain, custom sections.
    Info { file: PathBuf },
    /// List functions (index, name, signature, body size).
    Funcs {
        file: PathBuf,
        /// Filter by substring match against the display name.
        #[arg(long)]
        filter: Option<String>,
        /// Include imports in the listing (default: only defined functions).
        #[arg(long)]
        imports: bool,
        /// Maximum number of functions to print.
        #[arg(long, default_value_t = usize::MAX)]
        limit: usize,
        /// Apply name recovery heuristics.
        #[arg(long)]
        rename: bool,
    },
    /// Disassemble a single function.
    Disas {
        file: PathBuf,
        /// Function selector: decimal index or exact name (from name section / exports).
        #[arg(long)]
        func: String,
    },
    /// Decompile one or more functions to pseudo-C.
    Decompile {
        file: PathBuf,
        /// Function selector: decimal index or exact name. Use `all` to emit every defined function.
        #[arg(long)]
        func: String,
        /// Apply name recovery to rename unnamed functions before emission.
        #[arg(long)]
        rename: bool,
        /// Annotate locals with inferred type hints (pointer vs scalar).
        #[arg(long)]
        hints: bool,
        /// Run constant propagation + folding before emission.
        #[arg(long)]
        const_prop: bool,
        /// Stop after N warnings per function (default: unlimited).
        #[arg(long)]
        max_warnings: Option<usize>,
    },
    /// Extract printable strings from data segments.
    Strings {
        file: PathBuf,
        /// Minimum string length.
        #[arg(long, default_value_t = 4)]
        min_len: usize,
    },
    /// Run name-recovery heuristics and print the recovered mapping.
    Rename {
        file: PathBuf,
        /// Only print entries whose source is the string-xref heuristic (default: print all).
        #[arg(long)]
        synth_only: bool,
    },
    /// Show callers or callees of a function.
    Xrefs {
        file: PathBuf,
        /// Function selector: decimal index or exact name.
        #[arg(long)]
        func: String,
        /// Show callees (outgoing) instead of callers (incoming).
        #[arg(long)]
        callees: bool,
        /// Apply name recovery when printing names.
        #[arg(long)]
        rename: bool,
    },
    /// Write a new `.wasm` file with recovered names injected into its
    /// `name` custom section so downstream tooling picks them up.
    Rewrite {
        file: PathBuf,
        /// Output path for the rewritten `.wasm`.
        #[arg(long)]
        out: PathBuf,
        /// Include string-xref synthesized names (noisier but more coverage).
        #[arg(long)]
        synth: bool,
        /// Also emit per-function local names based on pointer type inference.
        #[arg(long)]
        locals: bool,
    },
    /// Export a consolidated JSON view of the module (summary, imports,
    /// functions, names, call graph, struct layouts, element tables).
    Export {
        file: PathBuf,
        /// Write JSON to this path instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Include the call graph (callers/callees per func).
        #[arg(long)]
        call_graph: bool,
        /// Include recovered struct layouts (significantly larger output).
        #[arg(long)]
        structs: bool,
        /// Apply name recovery.
        #[arg(long)]
        rename: bool,
        /// Pretty-print JSON.
        #[arg(long)]
        pretty: bool,
    },
    /// Backward taint: given a sink, find every write whose destination
    /// eventually lands there. Complements forward `taint`.
    TaintBack {
        file: PathBuf,
        /// Seed from an import arg: `IMPORT_NAME:ARG_IDX` or `IMPORT_IDX:ARG_IDX`.
        #[arg(long, value_name = "IMPORT:ARG")]
        from_import: Option<String>,
        /// Or from a specific function's parameter: `FUNC:PARAM`.
        #[arg(long, value_name = "FUNC:PARAM")]
        from_func: Option<String>,
        /// Reverse BFS depth in caller-hops.
        #[arg(long, default_value_t = 5)]
        max_depth: u32,
        /// Apply name recovery.
        #[arg(long)]
        rename: bool,
        /// Emit text instead of JSON.
        #[arg(long)]
        text: bool,
    },
    /// Follow tainted bytes through the call graph. Designed primarily for
    /// LLM consumption — JSON is the default output.
    Taint {
        file: PathBuf,
        /// Start with a specific function's parameter as the taint source.
        /// Mutually exclusive with `--through-import`.
        #[arg(long, value_name = "FUNC:PARAM")]
        from: Option<String>,
        /// Seed the taint at every caller that passes a parameter through
        /// to the given import's argument. Example:
        /// `--through-import env.call_sendto:1`.
        #[arg(long, value_name = "IMPORT:ARG")]
        through_import: Option<String>,
        /// Maximum inter-procedural BFS depth (callee-hops from each source).
        #[arg(long, default_value_t = 6)]
        max_depth: u32,
        /// Apply name recovery when printing function names.
        #[arg(long)]
        rename: bool,
        /// Emit human-readable text instead of JSON (JSON is the default).
        #[arg(long)]
        text: bool,
    },
    /// Compute a call-graph slice (forward/backward reachability).
    Slice {
        file: PathBuf,
        /// Start function (index or name).
        #[arg(long)]
        from: String,
        /// If set, return functions on some path from `--from` to this target.
        #[arg(long)]
        to: Option<String>,
        /// Backward slice (callers) instead of forward (callees).
        #[arg(long)]
        backward: bool,
        /// Maximum recursion depth; unlimited if omitted.
        #[arg(long)]
        max_depth: Option<u32>,
        /// Apply name recovery when printing names.
        #[arg(long)]
        rename: bool,
    },
    /// One-shot JSON dossier for a function: metadata, signature,
    /// classification, xrefs, struct layout, pointer hints, taint per
    /// parameter, and decompile text. Optimised for LLM consumption.
    ///
    /// With `--bundle`, accepts a comma-separated list of selectors and
    /// emits a JSON array — useful for exploring a cluster in one shot
    /// with amortised per-module analysis cost.
    Inspect {
        file: PathBuf,
        /// Single selector (index or name). Mutually exclusive with `--bundle`.
        #[arg(long)]
        func: Option<String>,
        /// Comma-separated list of selectors. Mutually exclusive with `--func`.
        #[arg(long, value_delimiter = ',')]
        bundle: Vec<String>,
        /// Max taint BFS depth when deriving per-param summaries.
        #[arg(long, default_value_t = 2)]
        taint_depth: u32,
        /// Include full decompile text even for large bodies.
        #[arg(long)]
        full: bool,
        /// Byte size above which decompile text is omitted unless `--full`.
        #[arg(long, default_value_t = 4096)]
        body_threshold: usize,
    },
    /// Find every function that references a specific constant value. Most
    /// useful for tracing uses of `call_indirect` table indices (e.g. which
    /// function contains `i32.const 137` followed by `call_indirect`), or
    /// users of a specific global memory address.
    Refs {
        file: PathBuf,
        /// Constant value to search for (decimal or `0x...` hex).
        #[arg(long)]
        value: String,
        /// Search for `i64.const` instead of `i32.const`.
        #[arg(long)]
        i64: bool,
        /// Only report hits whose following opcode contains this substring
        /// (e.g. `call_indirect`, `load`, `store`, `add`).
        #[arg(long)]
        following: Option<String>,
        /// Apply name recovery to function names.
        #[arg(long)]
        rename: bool,
        /// Emit JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Classify data segments and dump element tables.
    Rodata {
        file: PathBuf,
        /// Only show this data segment index.
        #[arg(long)]
        segment: Option<usize>,
        /// Show element (dispatch) tables instead of data segments.
        #[arg(long)]
        elements: bool,
        /// Apply name recovery when printing element-table entries.
        #[arg(long)]
        rename: bool,
    },
    /// Recover struct layouts from pointer-typed locals.
    Struct {
        file: PathBuf,
        /// Function selector, or `all` for every defined function. Ignored with `--merge`.
        #[arg(long, default_value = "all")]
        func: String,
        /// Apply name recovery when printing function names.
        #[arg(long)]
        rename: bool,
        /// Merge layouts across the call graph and emit consolidated structs.
        #[arg(long)]
        merge: bool,
        /// With --merge: only show structs with at least N members.
        #[arg(long, default_value_t = 2)]
        min_members: usize,
        /// With --merge: cap on number of structs to print.
        #[arg(long, default_value_t = 200)]
        max_structs: usize,
    },
    /// Classify imports by semantic category (network, crypto, thread, …).
    Api {
        file: PathBuf,
        /// Only show imports in this category (net-out, crypto, thread, …).
        #[arg(long)]
        category: Option<String>,
        /// Also list callers of each import.
        #[arg(long)]
        callers: bool,
        /// Apply name recovery when printing caller names.
        #[arg(long)]
        rename: bool,
    },
}

fn parse_i64(s: &str) -> anyhow::Result<i64> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(h, 16).map_err(|e| anyhow::anyhow!("invalid hex {s:?}: {e}"))
    } else if let Some(h) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        i64::from_str_radix(h, 16)
            .map(|v| -v)
            .map_err(|e| anyhow::anyhow!("invalid hex {s:?}: {e}"))
    } else {
        s.parse::<i64>()
            .map_err(|e| anyhow::anyhow!("invalid integer {s:?}: {e}"))
    }
}

fn parse_taint_spec(
    from: Option<&str>,
    through_import: Option<&str>,
) -> anyhow::Result<cmd::taint::SourceSpec> {
    match (from, through_import) {
        (Some(_), Some(_)) => Err(anyhow::anyhow!(
            "--from and --through-import are mutually exclusive"
        )),
        (None, None) => Err(anyhow::anyhow!(
            "either --from FUNC:PARAM or --through-import IMPORT:ARG is required"
        )),
        (Some(s), None) => {
            let (sel, p) = s
                .rsplit_once(':')
                .ok_or_else(|| anyhow::anyhow!("expected FUNC:PARAM, got {s:?}"))?;
            let param: u32 = p
                .parse()
                .map_err(|_| anyhow::anyhow!("param must be an integer, got {p:?}"))?;
            Ok(cmd::taint::SourceSpec::FuncParam {
                selector: sel.to_string(),
                param,
            })
        }
        (None, Some(s)) => {
            let (sel, a) = s
                .rsplit_once(':')
                .ok_or_else(|| anyhow::anyhow!("expected IMPORT:ARG, got {s:?}"))?;
            let arg: u32 = a
                .parse()
                .map_err(|_| anyhow::anyhow!("arg must be an integer, got {a:?}"))?;
            Ok(cmd::taint::SourceSpec::ThroughImport {
                import: sel.to_string(),
                arg,
            })
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Info { file } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::info::run(&module);
        }
        Cmd::Funcs {
            file,
            filter,
            imports,
            limit,
            rename,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::funcs::run(&module, filter.as_deref(), imports, limit, rename);
        }
        Cmd::Disas { file, func } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::disas::run(&module, &func)?;
        }
        Cmd::Decompile {
            file,
            func,
            rename,
            hints,
            const_prop,
            max_warnings,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::decompile::run(&module, &func, rename, hints, const_prop, max_warnings)?;
        }
        Cmd::Strings { file, min_len } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::strings::run(&module, min_len);
        }
        Cmd::Rename { file, synth_only } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::rename::run(&module, synth_only);
        }
        Cmd::Xrefs {
            file,
            func,
            callees,
            rename,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::xrefs::run(&module, &func, callees, rename)?;
        }
        Cmd::Api {
            file,
            category,
            callers,
            rename,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::api::run(&module, category.as_deref(), callers, rename)?;
        }
        Cmd::Struct {
            file,
            func,
            rename,
            merge,
            min_members,
            max_structs,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            if merge {
                cmd::struct_cmd::run_merge(&module, rename, min_members, max_structs)?;
            } else {
                cmd::struct_cmd::run(&module, &func, rename)?;
            }
        }
        Cmd::Rodata {
            file,
            segment,
            elements,
            rename,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::rodata::run(&module, segment, elements, rename);
        }
        Cmd::Inspect {
            file,
            func,
            bundle,
            taint_depth,
            full,
            body_threshold,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            match (func, bundle.is_empty()) {
                (Some(sel), true) => {
                    cmd::inspect::run(&module, &sel, taint_depth, full, body_threshold)?;
                }
                (None, false) => {
                    cmd::inspect::run_bundle(&module, &bundle, taint_depth, full, body_threshold)?;
                }
                (Some(_), false) => {
                    return Err(anyhow::anyhow!(
                        "--func and --bundle are mutually exclusive"
                    ));
                }
                (None, true) => {
                    return Err(anyhow::anyhow!("either --func or --bundle is required"));
                }
            }
        }
        Cmd::Refs {
            file,
            value,
            i64: is_i64,
            following,
            rename,
            json,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            let v = parse_i64(&value)?;
            cmd::refs::run(&module, v, is_i64, following.as_deref(), rename, json)?;
        }
        Cmd::Slice {
            file,
            from,
            to,
            backward,
            max_depth,
            rename,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::slice::run(&module, &from, to.as_deref(), backward, max_depth, rename)?;
        }
        Cmd::TaintBack {
            file,
            from_import,
            from_func,
            max_depth,
            rename,
            text,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            let spec =
                cmd::taint_back::parse_spec(&module, from_import.as_deref(), from_func.as_deref())?;
            cmd::taint_back::run(&module, spec, max_depth, rename, text)?;
        }
        Cmd::Taint {
            file,
            from,
            through_import,
            max_depth,
            rename,
            text,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            let spec = parse_taint_spec(from.as_deref(), through_import.as_deref())?;
            let format = if text {
                cmd::taint::OutputFormat::Text
            } else {
                cmd::taint::OutputFormat::Json
            };
            cmd::taint::run(&module, spec, max_depth, rename, format)?;
        }
        Cmd::Export {
            file,
            out,
            call_graph,
            structs,
            rename,
            pretty,
        } => {
            let module = wre_parse::parse_path(&file)
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::export::run(&module, out.as_deref(), call_graph, structs, rename, pretty)?;
        }
        Cmd::Rewrite {
            file,
            out,
            synth,
            locals,
        } => {
            let original =
                std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let module = wre_parse::parse(original.clone())
                .with_context(|| format!("parsing {}", file.display()))?;
            cmd::rewrite::run(&module, &original, &out, synth, locals)?;
        }
    }
    Ok(())
}
