use wre_core::Module;

pub fn run(m: &Module) {
    println!("=== Module ===");
    println!("wasm version      : {}", m.wasm_version);
    println!("total size        : {} bytes", m.bytes.len());
    if let Some(n) = &m.names.module_name {
        println!("module name       : {n}");
    }

    println!();
    println!("=== Section counts ===");
    println!("types             : {}", m.stats.types);
    println!(
        "imports           : {}  (funcs: {})",
        m.stats.imports,
        count_func_imports(m)
    );
    println!(
        "functions (total) : {}  (defined: {})",
        m.functions.len(),
        m.functions.iter().filter(|f| !f.is_import).count()
    );
    println!("tables            : {}", m.stats.tables);
    println!("memories          : {}", m.stats.memories);
    println!("globals           : {}", m.stats.globals);
    println!("exports           : {}", m.stats.exports);
    println!("element segments  : {}", m.stats.elements);
    println!("data segments     : {}", m.stats.data);
    println!("custom sections   : {}", m.stats.customs);

    if let Some(s) = m.start {
        println!("start function    : {} ({})", s.0, m.func_display_name(s));
    }

    if !m.memories.is_empty() {
        println!();
        println!("=== Memories ===");
        for (i, mem) in m.memories.iter().enumerate() {
            let max = mem.max.map(|n| n.to_string()).unwrap_or_else(|| "∞".into());
            println!(
                "  [{i}] min={} max={} shared={} memory64={}",
                mem.min, max, mem.shared, mem.memory64
            );
        }
    }

    if !m.tables.is_empty() {
        println!();
        println!("=== Tables ===");
        for (i, t) in m.tables.iter().enumerate() {
            let max = t.max.map(|n| n.to_string()).unwrap_or_else(|| "∞".into());
            println!("  [{i}] element={} min={} max={}", t.element, t.min, max);
        }
    }

    // Toolchain detection.
    println!();
    println!("=== Toolchain ===");
    if let Some(p) = &m.producers {
        if !p.languages.is_empty() {
            println!("  languages     :");
            for (k, v) in &p.languages {
                println!("    - {k} {v}");
            }
        }
        if !p.processed_by.is_empty() {
            println!("  processed-by  :");
            for (k, v) in &p.processed_by {
                println!("    - {k} {v}");
            }
        }
        if !p.sdk.is_empty() {
            println!("  sdk           :");
            for (k, v) in &p.sdk {
                println!("    - {k} {v}");
            }
        }
    } else {
        println!("  (no producers custom section)");
    }
    let heur = detect_heuristic(m);
    if !heur.is_empty() {
        println!("  heuristic     : {}", heur.join(", "));
    }

    println!();
    println!("=== Custom sections ===");
    for cs in &m.custom_sections {
        println!("  {:32}  {:>10} bytes", cs.name, cs.data_len);
    }

    // Top-10 exports, as a quick entry-point survey.
    let funcs_exported: Vec<_> = m
        .exports
        .iter()
        .filter(|e| e.kind == wre_core::ExportKind::Func)
        .collect();
    if !funcs_exported.is_empty() {
        println!();
        println!("=== Exported functions (first 20) ===");
        for e in funcs_exported.iter().take(20) {
            let ty = m.func_type(wre_core::FuncIdx(e.index));
            let sig = ty.map(|t| t.to_string()).unwrap_or_else(|| "?".into());
            println!("  [{:5}] {} : {}", e.index, e.name, sig);
        }
        if funcs_exported.len() > 20 {
            println!("  ... ({} more)", funcs_exported.len() - 20);
        }
    }
}

fn count_func_imports(m: &Module) -> usize {
    m.imports
        .iter()
        .filter(|i| matches!(i.kind, wre_core::ImportKind::Func(_)))
        .count()
}

/// Simple toolchain-signature heuristic based on Emscripten / Rust / Go export patterns.
fn detect_heuristic(m: &Module) -> Vec<&'static str> {
    let mut out = Vec::new();
    let has = |needle: &str| m.exports.iter().any(|e| e.name == needle);
    let has_prefix = |p: &str| m.exports.iter().any(|e| e.name.starts_with(p));

    if has("_emscripten_stack_alloc")
        || has("stackSave")
        || has("stackRestore")
        || has("__wasm_call_ctors") && has("malloc")
    {
        out.push("Emscripten");
    }
    if has("__data_end") && has("__heap_base") && !has("stackSave") {
        out.push("clang/wasi-libc");
    }
    if has_prefix("__rust_") || has("__rg_alloc") {
        out.push("Rust");
    }
    if has("go") && has("run") && m.custom_sections.iter().any(|c| c.name == "go.buildinfo") {
        out.push("Go/TinyGo");
    }
    out
}
