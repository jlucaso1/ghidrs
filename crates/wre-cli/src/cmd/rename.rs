use wre_analyze::{RecoverySource, names};
use wre_core::Module;

pub fn run(module: &Module, synth_only: bool) {
    let rec = names::recover(module);
    let mut count_ns = 0usize;
    let mut count_exp = 0usize;
    let mut count_pat = 0usize;
    let mut count_str = 0usize;
    for r in rec.by_func.values() {
        match r.source {
            RecoverySource::NameSection => count_ns += 1,
            RecoverySource::Export => count_exp += 1,
            RecoverySource::Pattern => count_pat += 1,
            RecoverySource::StringXref => count_str += 1,
            RecoverySource::None => {}
        }
    }
    eprintln!(
        "recovered {} names total (name-section: {}, export: {}, pattern: {}, string-xref: {})",
        rec.by_func.len(),
        count_ns,
        count_exp,
        count_pat,
        count_str
    );

    println!(
        "{:>7}  {:>5}  {:>4}  source          name",
        "idx", "refs", "conf"
    );
    for r in rec.by_func.values() {
        if synth_only && r.source != RecoverySource::StringXref {
            continue;
        }
        let src = match r.source {
            RecoverySource::NameSection => "name-section",
            RecoverySource::Export => "export      ",
            RecoverySource::Pattern => "pattern     ",
            RecoverySource::StringXref => "string-xref ",
            RecoverySource::None => "none        ",
        };
        println!(
            "{:>7}  {:>5}  {:>.2}  {}    {}",
            r.func.0,
            r.string_refs.len(),
            r.confidence,
            src,
            r.name
        );
    }
}
