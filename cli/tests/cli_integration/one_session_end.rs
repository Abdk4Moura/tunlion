//! One composed answer to "does this live session end now": `liveness::session_end`.
//!
//! Each serving loop (exec, pty, the mux's streams, mount, sync) used to ask the
//! host's record half (`live_session_cut`) and the engine's half separately,
//! and ordered the reasons its own way. They take `session_end` now. Allowed:
//! the host definitions, the composer itself, and the two admission gates in
//! access.rs (they refuse a new request; they are not a session loop).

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
fn serving_loops_ask_the_composed_session_end() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let allow = [
        "crates/filament-peerloop/src/liveness.rs",
        "crates/filament-peerloop/src/host.rs",
        "crates/filament-peerloop/src/access.rs",
        "cli/src/host_impl.rs",
    ];
    let mut files = Vec::new();
    for d in ["cli/src", "crates"] {
        walk(&root.join(d), &mut files);
    }
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        if allow.contains(&rel.as_str()) {
            continue;
        }
        let text = std::fs::read_to_string(&f).unwrap();
        let body = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (i, l) in body.lines().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if t.contains(".live_session_cut(") || t.contains("identity_state::live_session_cut(") {
                hits.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    assert!(hits.is_empty(), "ask liveness::session_end, not the half: {hits:#?}");
}
