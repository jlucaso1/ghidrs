//! Classify data segments and expose element-table contents.
//!
//! For each active data segment, scan the bytes and annotate contiguous
//! regions with a best-guess classification:
//! - **Strings**: runs of printable ASCII/UTF-8 terminated by NUL.
//! - **Zero fill**: long runs of zero bytes — typically `.bss`-style globals.
//! - **I32 table**: runs of 4-byte aligned non-zero values with reasonable
//!   variance (function-pointer tables, relocation tables, etc.).
//! - **Mixed**: anything else.
//!
//! Element segments (the real function-dispatch tables) are exposed
//! unchanged — the caller can walk `module.elements` directly.

use wre_core::{DataSegment, Module};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegionKind {
    String,
    ZeroFill,
    I32Table,
    Mixed,
}

#[derive(Debug, Clone)]
pub struct Region {
    pub kind: RegionKind,
    /// Offset within the segment (not virtual address).
    pub start: usize,
    pub len: usize,
    /// Short display summary: first few entries for tables, sample string, etc.
    pub preview: String,
}

#[derive(Debug, Clone)]
pub struct SegmentClassification {
    pub seg_idx: usize,
    /// Virtual address if the segment's offset resolved; `None` for passive
    /// segments whose init target we couldn't recover.
    pub vaddr: Option<u64>,
    pub bytes_total: usize,
    pub regions: Vec<Region>,
}

pub fn classify_module(module: &Module) -> Vec<SegmentClassification> {
    module
        .data
        .iter()
        .enumerate()
        .map(|(i, seg)| classify_segment(module, i, seg))
        .collect()
}

fn classify_segment(module: &Module, idx: usize, seg: &DataSegment) -> SegmentClassification {
    let bytes = module.data_slice(seg);
    let regions = scan(bytes);
    SegmentClassification {
        seg_idx: idx,
        vaddr: seg.offset,
        bytes_total: bytes.len(),
        regions,
    }
}

fn scan(bytes: &[u8]) -> Vec<Region> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(r) = try_string(bytes, i) {
            i = r.start + r.len;
            out.push(r);
            continue;
        }
        if let Some(r) = try_zero_fill(bytes, i) {
            i = r.start + r.len;
            out.push(r);
            continue;
        }
        if let Some(r) = try_i32_table(bytes, i) {
            i = r.start + r.len;
            out.push(r);
            continue;
        }
        // Fall back to a "mixed" region of up to 64 bytes and keep scanning.
        let end = (i + 64).min(bytes.len());
        out.push(Region {
            kind: RegionKind::Mixed,
            start: i,
            len: end - i,
            preview: hex_preview(&bytes[i..end]),
        });
        i = end;
    }
    // Coalesce adjacent same-kind regions (especially Mixed).
    coalesce(out)
}

fn coalesce(regions: Vec<Region>) -> Vec<Region> {
    let mut out: Vec<Region> = Vec::with_capacity(regions.len());
    for r in regions {
        if let Some(last) = out.last_mut()
            && last.kind == r.kind
            && last.start + last.len == r.start
            && matches!(r.kind, RegionKind::Mixed | RegionKind::ZeroFill)
        {
            last.len += r.len;
            continue;
        }
        out.push(r);
    }
    out
}

fn try_string(bytes: &[u8], start: usize) -> Option<Region> {
    const MIN: usize = 4;
    let mut i = start;
    while i < bytes.len() && is_printable(bytes[i]) {
        i += 1;
    }
    let len = i - start;
    if len < MIN {
        return None;
    }
    // Must be followed by a NUL or EOF for us to accept.
    if i < bytes.len() && bytes[i] != 0 {
        return None;
    }
    let s = std::str::from_utf8(&bytes[start..i]).ok()?.to_string();
    let preview = if s.len() > 48 {
        format!("{:?}…", &s[..48])
    } else {
        format!("{s:?}")
    };
    // Consume trailing NUL if present.
    let end = if i < bytes.len() && bytes[i] == 0 {
        i + 1
    } else {
        i
    };
    Some(Region {
        kind: RegionKind::String,
        start,
        len: end - start,
        preview,
    })
}

fn try_zero_fill(bytes: &[u8], start: usize) -> Option<Region> {
    const MIN: usize = 8;
    let mut i = start;
    while i < bytes.len() && bytes[i] == 0 {
        i += 1;
    }
    let len = i - start;
    if len < MIN {
        return None;
    }
    Some(Region {
        kind: RegionKind::ZeroFill,
        start,
        len,
        preview: format!("{len} bytes of 00"),
    })
}

fn try_i32_table(bytes: &[u8], start: usize) -> Option<Region> {
    if !is_aligned4(start) {
        return None;
    }
    // Walk 4-byte aligned values; accept a table if we read >= 4 consecutive
    // values and at least half are non-zero and plausible (< 2^31).
    const MIN_WORDS: usize = 4;
    let mut i = start;
    let mut words: Vec<u32> = Vec::new();
    while i + 4 <= bytes.len() {
        let v = u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
        // Stop if we hit a long zero run that looks like padding/bss.
        if words.len() >= MIN_WORDS && v == 0 {
            // Peek ahead: are the next 3 words also zero? If so, likely bss boundary.
            let mut zeros = 1usize;
            let mut j = i + 4;
            while j + 4 <= bytes.len() && zeros < 4 {
                let v2 = u32::from_le_bytes(bytes[j..j + 4].try_into().unwrap());
                if v2 != 0 {
                    break;
                }
                zeros += 1;
                j += 4;
            }
            if zeros >= 4 {
                break;
            }
        }
        words.push(v);
        i += 4;
        // Cap at 1024 words per region to keep output manageable.
        if words.len() >= 1024 {
            break;
        }
    }
    if words.len() < MIN_WORDS {
        return None;
    }
    let nonzero = words.iter().filter(|w| **w != 0).count();
    if nonzero * 2 < words.len() {
        return None;
    }
    let preview = format!(
        "[{}]",
        words
            .iter()
            .take(6)
            .map(|w| format!("0x{w:x}"))
            .collect::<Vec<_>>()
            .join(", ")
            + if words.len() > 6 { ", …" } else { "" }
    );
    Some(Region {
        kind: RegionKind::I32Table,
        start,
        len: words.len() * 4,
        preview,
    })
}

fn is_printable(b: u8) -> bool {
    matches!(b, 0x09 | 0x0A | 0x0D | 0x20..=0x7E)
}

fn is_aligned4(x: usize) -> bool {
    x & 3 == 0
}

fn hex_preview(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate().take(16) {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{b:02x}"));
    }
    if bytes.len() > 16 {
        s.push_str(" …");
    }
    s
}
