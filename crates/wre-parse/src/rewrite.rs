//! Surgical byte-level edits to a WASM module.
//!
//! Currently supports injecting a `name` custom section so recovered
//! function names become visible to downstream tooling (wabt's
//! `wasm-objdump`, Chrome DevTools, wasm2wat, etc.) without re-running
//! any analysis in those tools.
//!
//! Strategy:
//! 1. Scan the binary for an existing `name` custom section and remove it.
//! 2. Append a newly-built `name` section at the end of the module.
//!
//! This works because WASM custom sections may appear anywhere in the
//! section stream and tooling accepts either placement. Appending keeps
//! the rest of the module's byte layout intact — so function body offsets,
//! data-segment byte ranges, and existing custom sections remain valid.

use std::ops::Range;

/// Write a WASM module with recovered names injected into the `name`
/// custom section. `module_name`, `func_names` and `local_names` are all
/// optional; any subsection with no entries is omitted.
pub fn inject_names(
    bytes: &[u8],
    module_name: Option<&str>,
    func_names: &[(u32, String)],
    local_names: &[(u32, Vec<(u32, String)>)],
) -> Vec<u8> {
    // 1. Strip any pre-existing `name` custom section.
    let mut out = match find_custom_section(bytes, "name") {
        Some(range) => {
            let mut v = Vec::with_capacity(bytes.len());
            v.extend_from_slice(&bytes[..range.start]);
            v.extend_from_slice(&bytes[range.end..]);
            v
        }
        None => bytes.to_vec(),
    };

    // 2. Build and append the new one.
    let section = build_name_section(module_name, func_names, local_names);
    out.extend_from_slice(&section);
    out
}

/// Find the byte range of a custom section with the given name, or `None`
/// if the module doesn't contain one.
fn find_custom_section(bytes: &[u8], target_name: &str) -> Option<Range<usize>> {
    if bytes.len() < 8 || &bytes[..4] != b"\0asm" {
        return None;
    }
    let mut i = 8usize;
    while i < bytes.len() {
        let section_start = i;
        let id = bytes[i];
        i += 1;
        let (size, leb_len) = read_uleb128_u32(&bytes[i..])?;
        i += leb_len;
        let body_start = i;
        let section_end = body_start.checked_add(size as usize)?;
        if section_end > bytes.len() {
            return None;
        }
        if id == 0 {
            // Custom section — first field is its name.
            let (name_len, name_leb_len) = read_uleb128_u32(&bytes[body_start..])?;
            let name_start = body_start + name_leb_len;
            let name_end = name_start + name_len as usize;
            if name_end <= section_end
                && std::str::from_utf8(&bytes[name_start..name_end]).ok() == Some(target_name)
            {
                return Some(section_start..section_end);
            }
        }
        i = section_end;
    }
    None
}

/// Build a full `name` custom section (including the leading section id
/// and size LEB) with the given contents.
fn build_name_section(
    module_name: Option<&str>,
    func_names: &[(u32, String)],
    local_names: &[(u32, Vec<(u32, String)>)],
) -> Vec<u8> {
    let mut payload = Vec::new();
    write_name_bytes(&mut payload, "name");

    // Subsection 0: module name
    if let Some(name) = module_name {
        let mut sub = Vec::new();
        write_name_bytes(&mut sub, name);
        append_subsection(&mut payload, 0, &sub);
    }

    // Subsection 1: function names
    if !func_names.is_empty() {
        let mut entries: Vec<(u32, &str)> =
            func_names.iter().map(|(i, n)| (*i, n.as_str())).collect();
        entries.sort_by_key(|(i, _)| *i);
        entries.dedup_by_key(|(i, _)| *i);
        let mut sub = Vec::new();
        write_uleb128_u32(&mut sub, entries.len() as u32);
        for (idx, name) in entries {
            write_uleb128_u32(&mut sub, idx);
            write_name_bytes(&mut sub, sanitize_name(name).as_str());
        }
        append_subsection(&mut payload, 1, &sub);
    }

    // Subsection 2: local names — array of `(func_idx, name_map)`.
    if !local_names.is_empty() {
        let mut per_func: Vec<(u32, Vec<(u32, String)>)> = local_names
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .cloned()
            .collect();
        per_func.sort_by_key(|(i, _)| *i);
        per_func.dedup_by_key(|(i, _)| *i);
        if !per_func.is_empty() {
            let mut sub = Vec::new();
            write_uleb128_u32(&mut sub, per_func.len() as u32);
            for (func_idx, mut locals) in per_func {
                locals.sort_by_key(|(i, _)| *i);
                locals.dedup_by_key(|(i, _)| *i);
                write_uleb128_u32(&mut sub, func_idx);
                write_uleb128_u32(&mut sub, locals.len() as u32);
                for (li, name) in locals {
                    write_uleb128_u32(&mut sub, li);
                    write_name_bytes(&mut sub, sanitize_name(&name).as_str());
                }
            }
            append_subsection(&mut payload, 2, &sub);
        }
    }

    // Wrap into a full custom section: [0x00][size LEB][payload].
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.push(0);
    write_uleb128_u32(&mut out, payload.len() as u32);
    out.extend_from_slice(&payload);
    out
}

fn append_subsection(payload: &mut Vec<u8>, id: u8, body: &[u8]) {
    payload.push(id);
    write_uleb128_u32(payload, body.len() as u32);
    payload.extend_from_slice(body);
}

fn write_name_bytes(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    write_uleb128_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn write_uleb128_u32(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn read_uleb128_u32(bytes: &[u8]) -> Option<(u32, usize)> {
    let mut result: u32 = 0;
    let mut shift = 0u32;
    for (i, &b) in bytes.iter().enumerate().take(5) {
        result = result.checked_add(((b & 0x7f) as u32).checked_shl(shift)?)?;
        if b & 0x80 == 0 {
            return Some((result, i + 1));
        }
        shift += 7;
    }
    None
}

/// Keep names ASCII-safe and within a reasonable length so downstream
/// tools don't choke. Non-ASCII characters are replaced with `_`.
fn sanitize_name(s: &str) -> String {
    const MAX_LEN: usize = 120;
    let mut out = String::with_capacity(s.len().min(MAX_LEN));
    for c in s.chars().take(MAX_LEN) {
        if c.is_ascii_graphic() && c != ' ' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("anon");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_empty() {
        let module: Vec<u8> = vec![
            0x00, b'a', b's', b'm', // magic
            0x01, 0x00, 0x00, 0x00, // version 1
        ];
        let out = inject_names(&module, None, &[], &[]);
        // Our section injector always appends a custom section header; the
        // section has a "name" name and an empty subsection list, which is
        // a legal (if empty) `name` section.
        assert!(out.len() > module.len());
        assert_eq!(&out[..8], &module[..8]);
    }

    #[test]
    fn reads_uleb() {
        let bytes = [0x7f];
        assert_eq!(read_uleb128_u32(&bytes), Some((127, 1)));
        let bytes = [0x80, 0x01];
        assert_eq!(read_uleb128_u32(&bytes), Some((128, 2)));
    }

    #[test]
    fn writes_uleb() {
        let mut out = Vec::new();
        write_uleb128_u32(&mut out, 127);
        assert_eq!(out, vec![0x7f]);
        out.clear();
        write_uleb128_u32(&mut out, 128);
        assert_eq!(out, vec![0x80, 0x01]);
    }
}
