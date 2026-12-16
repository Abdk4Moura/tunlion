//! One question: "does lockdown refuse this verb". `access_gate::lockdown_refuses`.
//!
//! Five places asked `access_gate::lockdown()` and decided for themselves which
//! verbs it refuses (sync x2, temporary access, request filing, the CLI's own
//! request filter), each with its own exemption for files. They call the one
//! predicate. Allow-list: the engine itself, the remote-lockdown state report
//! (it reports the bit, it decides nothing) and the L3 packet gate (a packet
//! rule keyed by the lockdown generation).

use std::path::Path;

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if !matches!(name.as_str(), "target" | "tests" | "node_modules" | ".git") {
                walk(&p, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") && name != "tests.rs" {
            out.push(p);
        }
    }
}

#[test]
fn nobody_but_the_engine_decides_what_lockdown_refuses() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let allow = [
        "crates/filament-peerloop/src/access_gate.rs",
        "crates/filament-peerloop/src/lockdown_remote.rs",
        "crates/filament-peerloop/src/recv/dispatch/handlers/control_fleet.rs",
        "crates/filament-peerloop/src/l3/gate.rs",
    ];
    let mut files = Vec::new();
    for d in ["cli/src", "crates"] {
        walk(&root.join(d), &mut files);
    }
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap_or(&f).to_string_lossy().to_string();
        if allow.contains(&rel.as_str()) {
            continue;
        }
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        let code = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (i, line) in code.lines().enumerate() {
            let l = line.trim();
            if !l.starts_with("//") && l.contains("access_gate::lockdown()") {
                hits.push(format!("{rel}:{}: {l}", i + 1));
            }
        }
    }
    assert!(hits.is_empty(), "a hand-written lockdown check; call access_gate::lockdown_refuses:\n{}", hits.join("\n"));
}
