use wre_analyze::rodata::{RegionKind, classify_module};
use wre_core::{FuncIdx, Module};

pub fn run(module: &Module, segment: Option<usize>, show_elements: bool, rename: bool) {
    if show_elements {
        show_element_tables(module, rename);
        return;
    }

    let classified = classify_module(module);
    let mut total_bytes: usize = 0;
    let mut region_counts: std::collections::HashMap<RegionKind, usize> =
        std::collections::HashMap::new();
    for c in &classified {
        for r in &c.regions {
            *region_counts.entry(r.kind).or_insert(0) += 1;
        }
        total_bytes += c.bytes_total;
    }

    println!(
        "=== data segments ({} total, {} bytes) ===",
        classified.len(),
        total_bytes
    );
    for kind in [
        RegionKind::String,
        RegionKind::ZeroFill,
        RegionKind::I32Table,
        RegionKind::Mixed,
    ] {
        let n = region_counts.get(&kind).copied().unwrap_or(0);
        println!("  {:>10}  {:>5}", region_kind_tag(kind), n);
    }

    println!();
    for c in &classified {
        if let Some(s) = segment
            && c.seg_idx != s
        {
            continue;
        }
        let vaddr = match c.vaddr {
            Some(v) => format!("vaddr=0x{v:08x}"),
            None => "vaddr=?".into(),
        };
        println!(
            "-- segment [{}]  {vaddr}  ({} bytes, {} regions) --",
            c.seg_idx,
            c.bytes_total,
            c.regions.len()
        );
        for r in &c.regions {
            let abs = c.vaddr.map(|v| v + r.start as u64);
            let abs_s = abs
                .map(|a| format!("0x{a:08x}"))
                .unwrap_or_else(|| "?".into());
            println!(
                "  +{:08x}  {:>10}  len={:>5}  {abs_s}  {}",
                r.start,
                region_kind_tag(r.kind),
                r.len,
                truncate(&r.preview, 70)
            );
        }
        println!();
    }
}

fn show_element_tables(module: &Module, rename: bool) {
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

    println!("=== element segments ({} total) ===", module.elements.len());
    for (i, el) in module.elements.iter().enumerate() {
        let kind = if el.is_passive { "passive" } else { "active" };
        let offset = match el.offset {
            Some(o) => format!("table[{}..]", o),
            None => "table[?]".into(),
        };
        println!(
            "-- element [{}]  {kind} table={}  {offset}  ({} func refs) --",
            i,
            el.table_idx.0,
            el.func_indices.len()
        );
        let base = el.offset.unwrap_or(0);
        for (pos, &fi) in el.func_indices.iter().enumerate().take(5000) {
            let abs = base + pos as u64;
            let n = display_name(FuncIdx(fi));
            println!("  table[{abs:>5}]  func[{fi:>5}]  {n}");
        }
        if el.func_indices.len() > 5000 {
            println!("  ... ({} more)", el.func_indices.len() - 5000);
        }
    }
}

fn region_kind_tag(k: RegionKind) -> &'static str {
    match k {
        RegionKind::String => "string",
        RegionKind::ZeroFill => "zero",
        RegionKind::I32Table => "i32 table",
        RegionKind::Mixed => "mixed",
    }
}

fn truncate(s: &str, n: usize) -> std::borrow::Cow<'_, str> {
    if s.len() <= n {
        std::borrow::Cow::Borrowed(s)
    } else {
        std::borrow::Cow::Owned(format!("{}…", &s[..n.saturating_sub(1)]))
    }
}
