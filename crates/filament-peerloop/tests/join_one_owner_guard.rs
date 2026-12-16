//! A decision the join ceremonies make has one definition. Each needle may be
//! defined only in the file listed for it.
use std::path::{Path, PathBuf};

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let n = p.file_name().unwrap().to_string_lossy().to_string();
        if p.is_dir() {
            if n != "target" && n != "tests" {
                rs_files(&p, out);
            }
        } else if n.ends_with(".rs") {
            out.push(p);
        }
    }
}

#[test]
fn who_may_run_a_code_ceremony_is_decided_once() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rs_files(&root.join("cli/src"), &mut files);
    rs_files(&root.join("crates"), &mut files);
    let mut defs = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        for needle in ["fn pake_partner(", "fn code_partner(", "enum PakePartner", "enum Partner {"] {
            if text.contains(needle) {
                defs.push(format!("{}: {needle}", f.strip_prefix(&root).unwrap().display()));
            }
        }
    }
    defs.sort();
    // `recv/ceremony.rs` keeps the daemon's own pairing-partner twin (OPEN: fresh-mesh owns recv).
    let expect = [
        "crates/filament-peerloop/src/recv/ceremony.rs: enum Partner {",
        "crates/filament-peerloop/src/send/ceremony.rs: enum PakePartner",
        "crates/filament-peerloop/src/send/ceremony.rs: enum Partner {",
        "crates/filament-peerloop/src/send/ceremony.rs: fn pake_partner(",
    ];
    assert_eq!(defs, expect, "one definition of the code-ceremony partner rule");
}
