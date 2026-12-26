//! One place says how to restart the daemon: `update_cmd::restart_line`.
//!
//! "restart it: tunlion down && tunlion up --detach" was printed from half a
//! dozen places. Under a systemd unit that advice starts a SECOND daemon beside
//! the supervised one (the unit restarts the first when it stops, or fights it
//! for the lock). Only `update_cmd` knows who supervises the running daemon, so
//! it is the only file that may spell a restart as down-then-up; every other
//! message asks it.

use std::path::Path;

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn only_update_cmd_spells_a_restart_as_down_then_up() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().to_string();
        if rel == "update_cmd.rs" || rel.ends_with("tests.rs") {
            continue;
        }
        let text = tunlion_source_scan::read_to_string(&f).unwrap();
        let code = tunlion_source_scan::production(&text);
        for (n, line) in code.lines().enumerate() {
            let l = line.trim_start();
            if l.starts_with("//") {
                continue;
            }
            if l.contains("tunlion down") && l.contains("tunlion up") {
                hits.push(format!("cli/src/{rel}:{}: {}", n + 1, l.trim()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "a message spells a restart as down-then-up; call update_cmd::restart_line so a supervised daemon gets its manager's command:\n{}",
        hits.join("\n")
    );
}
