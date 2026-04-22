//! Function-name recovery by scanning each function's code for
//! `i32.const <address>` constants that point at strings in active data
//! segments.
//!
//! Heuristics — ordered from strongest signal to weakest:
//! 1. The function already has a name in the `name` section → keep it.
//! 2. The function is exported → use the export name.
//! 3. The function body references **exactly one** printable string AND
//!    the body is short (< 256 bytes) → name it after that string.
//! 4. The function body references multiple strings → pick the longest one
//!    and prefix with `ref_`.
//! 5. None of the above → leave as `func[N]` (no suggestion).
//!
//! Output is a [`NameRecovery`] map from `FuncIdx` to [`RecoveredName`].
//! Callers decide how aggressively to apply it (e.g. only suggestions that
//! don't collide with existing names).

use std::collections::{BTreeMap, HashMap};

use wasmparser::{BinaryReader, Operator, OperatorsReader};
use wre_core::{ExportKind, FuncIdx, Module};

#[derive(Debug, Clone)]
pub struct RecoveredName {
    pub func: FuncIdx,
    pub name: String,
    /// 0..1 — how confident we are. 1.0 for `name` section / export; heuristic scores below.
    pub confidence: f32,
    /// Strings referenced by this function, in order of first appearance.
    pub string_refs: Vec<String>,
    pub source: RecoverySource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverySource {
    NameSection,
    Export,
    /// Structural pattern recognition (thunk, getter, setter, abort, …).
    Pattern,
    StringXref,
    None,
}

#[derive(Debug, Clone, Default)]
pub struct NameRecovery {
    pub by_func: BTreeMap<u32, RecoveredName>,
}

impl NameRecovery {
    pub fn get(&self, idx: FuncIdx) -> Option<&RecoveredName> {
        self.by_func.get(&idx.0)
    }
}

/// Run name recovery on the whole module.
pub fn recover(module: &Module) -> NameRecovery {
    let mut out = recover_raw(module);
    dedup_names(&mut out);
    out
}

fn recover_raw(module: &Module) -> NameRecovery {
    use std::collections::btree_map::Entry;

    let strings = collect_strings(module);
    let mut out = NameRecovery::default();

    // Pass 1: names from name section (already in module.names.func_names).
    for (&idx, name) in &module.names.func_names {
        out.by_func.insert(
            idx,
            RecoveredName {
                func: FuncIdx(idx),
                name: name.clone(),
                confidence: 1.0,
                string_refs: Vec::new(),
                source: RecoverySource::NameSection,
            },
        );
    }

    // Pass 2: export names for functions still unnamed.
    for exp in &module.exports {
        if exp.kind != ExportKind::Func {
            continue;
        }
        out.by_func.entry(exp.index).or_insert(RecoveredName {
            func: FuncIdx(exp.index),
            name: exp.name.clone(),
            confidence: 1.0,
            string_refs: Vec::new(),
            source: RecoverySource::Export,
        });
    }

    // Pass 3: structural pattern recognition on lifted IR. Higher
    // confidence than string xref — fills in thunks, getters, setters,
    // abort stubs, nop stubs that have no string references at all.
    for f in &module.functions {
        if f.is_import {
            continue;
        }
        if out.by_func.contains_key(&f.idx.0) {
            // Name already comes from name-section or export.
            continue;
        }
        let Ok(ir) = wre_ir::lift_function(module, f.idx) else {
            continue;
        };
        let pattern = crate::patterns::classify(module, &ir);
        if matches!(pattern, crate::patterns::Pattern::Unknown) {
            continue;
        }
        let Some(name) = pattern.suggest_name(module, f.idx) else {
            continue;
        };
        out.by_func.insert(
            f.idx.0,
            RecoveredName {
                func: f.idx,
                name,
                confidence: pattern.confidence(),
                string_refs: Vec::new(),
                source: RecoverySource::Pattern,
            },
        );
    }

    // Pass 4: scan each defined function for string xrefs.
    for f in &module.functions {
        if f.is_import {
            continue;
        }
        let Some(body) = &f.body else { continue };
        let bytes = module.body_slice(body);
        let reader = BinaryReader::new(bytes, body.body_offset);
        let mut refs: Vec<String> = Vec::new();
        let mut seen: HashMap<u32, ()> = HashMap::new();
        let ops = OperatorsReader::new(reader);
        for op in ops {
            let Ok(op) = op else { break };
            if let Operator::I32Const { value } = op {
                let v = value as u32;
                if let Some(s) = strings.lookup(v)
                    && seen.insert(v, ()).is_none()
                {
                    refs.push(s.to_string());
                }
            }
        }

        if refs.is_empty() {
            continue;
        }

        let entry = out.by_func.entry(f.idx.0);
        match entry {
            Entry::Occupied(mut o) => {
                let val = o.get_mut();
                val.string_refs = refs;
            }
            Entry::Vacant(v) => {
                let (name, conf) = synthesize_name(&refs, body.body_len);
                v.insert(RecoveredName {
                    func: FuncIdx(f.idx.0),
                    name,
                    confidence: conf,
                    string_refs: refs,
                    source: RecoverySource::StringXref,
                });
            }
        }
    }

    out
}

fn synthesize_name(refs: &[String], body_size: usize) -> (String, f32) {
    // Pick the "most identifying" string:
    // - prefer one that looks like a symbol (starts with a lowercase letter, lots of underscores)
    // - otherwise pick the longest
    let best = refs
        .iter()
        .max_by_key(|s| symbol_score(s))
        .expect("refs non-empty");
    let sanitized = sanitize(best);
    if refs.len() == 1 && body_size < 256 {
        (format!("str_{sanitized}"), 0.7)
    } else if refs.len() == 1 {
        (format!("uses_{sanitized}"), 0.5)
    } else {
        (format!("ref_{sanitized}"), 0.3)
    }
}

fn symbol_score(s: &str) -> i32 {
    let mut score: i32 = 0;
    if s.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        score += 10;
    }
    score += s.chars().filter(|c| *c == '_').count() as i32;
    score += s.chars().filter(|c| c.is_ascii_alphanumeric()).count() as i32 / 4;
    // Penalise free-form English with spaces and punctuation.
    score -= s
        .chars()
        .filter(|c| *c == ' ' || *c == '.' || *c == ':')
        .count() as i32
        * 2;
    // Clamp length influence so a 500-char format string doesn't dominate.
    score += (s.len().min(40)) as i32 / 4;
    score
}

fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().take(48) {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            if !out.ends_with('_') {
                out.push('_');
            }
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        out.push_str("anon");
    }
    out
}

// --------- String catalog ---------

struct StringCatalog {
    /// Map absolute virtual address → string.
    by_addr: BTreeMap<u32, String>,
    /// Allows lookup of addresses that fall *inside* a string too (rare but useful).
    ranges: Vec<(u32, u32, String)>,
}

impl StringCatalog {
    fn lookup(&self, addr: u32) -> Option<&str> {
        if let Some(s) = self.by_addr.get(&addr) {
            return Some(s);
        }
        // Inside a longer string? Only accept if we're within the first 16 bytes
        // (covers the common "suffix" / field-access patterns).
        for (start, end, s) in &self.ranges {
            if addr > *start && addr < *end && addr - start <= 16 {
                return Some(s);
            }
        }
        None
    }
}

fn collect_strings(module: &Module) -> StringCatalog {
    let mut by_addr: BTreeMap<u32, String> = BTreeMap::new();
    let mut ranges: Vec<(u32, u32, String)> = Vec::new();

    for seg in &module.data {
        let Some(base) = seg.offset else { continue };
        let Ok(base_u32) = u32::try_from(base) else {
            continue;
        };
        let bytes = module.data_slice(seg);
        // Scan for runs of printable bytes terminated by NUL, length >= 4.
        let mut i = 0usize;
        while i < bytes.len() {
            let start = i;
            while i < bytes.len() && is_printable(bytes[i]) {
                i += 1;
            }
            let len = i - start;
            if len >= 4 {
                if let Ok(s) = std::str::from_utf8(&bytes[start..i]) {
                    let addr = base_u32.wrapping_add(start as u32);
                    by_addr.insert(addr, s.to_string());
                    ranges.push((addr, addr.wrapping_add(len as u32), s.to_string()));
                }
            }
            // Skip the non-printable byte that ended the run.
            if i < bytes.len() {
                i += 1;
            }
        }
    }

    ranges.sort_by_key(|(s, _, _)| *s);
    StringCatalog { by_addr, ranges }
}

fn is_printable(b: u8) -> bool {
    matches!(b, 0x09 | 0x0A | 0x0D | 0x20..=0x7E)
}

/// Ensure every recovered name is unique. Collisions are resolved by appending
/// a `_N` suffix ordered by function index (so the lowest-index function keeps
/// the bare name).
///
/// Name-section and export entries are trusted as-is — we only suffix
/// heuristically-synthesised names. In the rare case where a synthesised name
/// collides with a trusted one, the synthesised one is suffixed.
fn dedup_names(rec: &mut NameRecovery) {
    use std::collections::HashMap;

    // Build an occupancy set of "trusted" names first, then visit synthesised
    // ones in ascending func-index order.
    let mut taken: HashMap<String, ()> = HashMap::new();
    for r in rec.by_func.values() {
        if matches!(
            r.source,
            RecoverySource::NameSection | RecoverySource::Export
        ) {
            taken.insert(r.name.clone(), ());
        }
    }
    // Ordered visit for synthesised names.
    let synth_idxs: Vec<u32> = rec
        .by_func
        .iter()
        .filter_map(|(i, r)| {
            if matches!(r.source, RecoverySource::StringXref) {
                Some(*i)
            } else {
                None
            }
        })
        .collect();
    // Track which base names have been claimed by synthesised entries.
    let mut synth_base_count: HashMap<String, u32> = HashMap::new();
    for idx in synth_idxs {
        let r = rec.by_func.get_mut(&idx).expect("present");
        let base = r.name.clone();
        let n = synth_base_count.entry(base.clone()).or_insert(0);
        *n += 1;
        let candidate = if taken.contains_key(&base) || *n > 1 {
            format!("{base}_{}", idx)
        } else {
            base.clone()
        };
        r.name = candidate.clone();
        taken.insert(candidate, ());
    }
}
