use wre_core::Module;

pub fn run(m: &Module, min_len: usize) {
    let mut total = 0usize;
    for (seg_i, seg) in m.data.iter().enumerate() {
        let bytes = m.data_slice(seg);
        let base = seg.offset.unwrap_or(0);
        for (off, s) in scan(bytes, min_len) {
            let abs = base + off as u64;
            println!("seg[{seg_i}] vaddr=0x{abs:08x}  {s:?}");
            total += 1;
        }
    }
    eprintln!(
        "\n{total} string(s) found across {} data segment(s)",
        m.data.len()
    );
}

/// Scan for runs of printable ASCII/UTF-8 terminated by a NUL or non-printable byte.
/// Returns (offset-in-slice, string).
fn scan(bytes: &[u8], min_len: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut run: Vec<u8> = Vec::new();
    let flush = |start: usize, run: &mut Vec<u8>, out: &mut Vec<(usize, String)>| {
        if run.len() >= min_len {
            if let Ok(s) = std::str::from_utf8(run) {
                out.push((start, s.to_string()));
            }
        }
        run.clear();
    };
    for (i, &b) in bytes.iter().enumerate() {
        let printable = matches!(b, 0x09 | 0x0A | 0x0D | 0x20..=0x7E)
            // Allow UTF-8 continuation bytes; a lax check, good enough for v0.1.
            || b >= 0x80;
        if printable {
            if run.is_empty() {
                start = i;
            }
            run.push(b);
        } else {
            flush(start, &mut run, &mut out);
        }
    }
    flush(start, &mut run, &mut out);
    out
}
