//! Refusal is not silence: a link is never severed without telling the peer.
//! `Transport::sever` latches a link dead on this end only, so every
//! production call to it goes through `Conn::sever_after_notice`, which
//! writes the typed refusal through the one notified close first. The only
//! other place `.sever()` may appear is a `fn sever` that forwards it.

const SCOPES: &[&str] = &["cli/src", "crates/filament-peerloop/src"];
const ALLOWED_FNS: &[&str] = &["fn sever(", "fn sever_after_notice("];

fn hits_in(rel: &str, text: &str) -> Vec<String> {
    let body = tunlion_source_scan::production_keeping_lines(text);
    let mut current_fn = "";
    let mut hits = Vec::new();
    for (i, line) in body.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        if code.contains("fn ") && code.contains('(') {
            current_fn = code;
        }
        if code.contains(".sever()") && !ALLOWED_FNS.iter().any(|f| current_fn.contains(f)) {
            hits.push(format!("{rel}:{}: {code}", i + 1));
        }
    }
    hits
}

#[test]
fn a_link_is_severed_only_after_the_peer_is_told() {
    let hits: Vec<String> = tunlion_source_scan::workspace_sources(SCOPES)
        .iter()
        .flat_map(|(rel, text)| hits_in(rel, text))
        .collect();
    assert!(hits.is_empty(), "sever a link through Conn::sever_after_notice: {hits:#?}");
}

#[test]
fn the_guard_sees_a_silent_sever() {
    let src = "fn loop_turn() {\n    if half_open {\n        t.sever();\n    }\n}\n";
    assert_eq!(hits_in("x.rs", src).len(), 1);
    let forward = "fn sever(&self) {\n    self.current().sever()\n}\n";
    assert!(hits_in("x.rs", forward).is_empty());
}
