//! How long a grant's access lasts is worded in one place:
//! `filament_peerloop::consent::access_end_words`, which leads with the end
//! that applies (`effective_end`). A confirmation that spells its own end
//! sentence could say "no end" while the device's own access ends sooner.

/// No other file spells the end sentence, or the clamp line it replaced.
#[test]
fn no_other_file_spells_the_access_end_words() {
    let mut stray = Vec::new();
    for (rel, path) in tunlion_source_scan::workspace_files(&["crates/filament-peerloop/src", "cli/src", "desktop", "crates/tunlion-core/src"]) {
        if rel == "crates/filament-peerloop/src/consent.rs" || !rel.ends_with(".rs") {
            continue;
        }
        let src = tunlion_source_scan::read(path);
        let prod = tunlion_source_scan::production(&src);
        if prod.lines().any(|l| {
            !l.trim_start().starts_with("//")
                && (l.contains("own access here ends") || l.contains("Your grant itself") || l.contains("revoke it (NO END)") || l.contains("It ends earlier"))
        }) {
            stray.push(rel);
        }
    }
    assert!(stray.is_empty(), "these word how long a grant lasts themselves; use consent::access_end_words: {stray:?}");
}

/// Access that ended (at its own end, or by its owner) is told to the device
/// that lost it in one sentence from one place,
/// `filament_peerloop::refusal::access_ended_sentence`, on every surface:
/// exec, shell, a live PTY, a forward. 2027-01-01 agent demo: after End now,
/// exec said "shell not granted to '0af3c...' here" with four lines of
/// remedies, while an expiry said "your shell access on 'build-box' ended at
/// 14:42 UTC", and a live PTY printed the wire reason itself.
#[test]
fn ended_access_is_said_by_one_sentence() {
    let mut stray = Vec::new();
    for (rel, path) in tunlion_source_scan::workspace_files(&["crates/filament-peerloop/src", "cli/src", "desktop", "crates/tunlion-core/src"]) {
        if rel == "crates/filament-peerloop/src/refusal.rs" || !rel.ends_with(".rs") {
            continue;
        }
        let prod = tunlion_source_scan::production(&tunlion_source_scan::read(path));
        for (i, l) in prod.lines().enumerate() {
            let code = l.split("//").next().unwrap_or_default();
            if code.contains("access on '{") && (code.contains("ended at") || code.contains("was ended")) {
                stray.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    assert!(stray.is_empty(), "these word ended access themselves; use refusal::access_ended_sentence: {stray:?}");
    let pty = tunlion_source_scan::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../cli/src/l2/pty_session.rs"));
    assert!(pty.contains("filament_peerloop::refusal::access_ended_sentence("), "a live PTY says an ended grant in the one sentence");
    let cli = tunlion_source_scan::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../cli/src/refusal.rs"));
    assert!(cli.contains("filament_peerloop::refusal::access_ended_sentence("), "exec and shell say an ended grant in the one sentence");
}
