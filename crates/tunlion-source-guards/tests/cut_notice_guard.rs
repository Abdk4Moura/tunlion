//! A cut notice is taken one way. The signed objects a member sends with its
//! refusal of a device (`link-revoked` `notice`, written by
//! `access_store::cert_revoked_frame`) are read only by the receive loop's
//! `on_link_revoked`, which hands them to `on_cut_notice`
//! (`access_store::cut_notice_takes`): the objects that cut this device and
//! nothing else, judged against the credentials this device already holds.
//! Handed to plain gossip instead, they are judged by the carrier's scope: a
//! carrier this device trusts could bring a credential with them, and a
//! credential removed since (its removal left out) would remove this device.

const SCOPES: &[&str] = &["cli/src", "crates/filament-peerloop/src"];
const READS: &[&str] = &["get(\"notice\")", "[\"notice\"]"];
/// (fn, why) allowed to touch the notice field.
const ALLOWED_FNS: &[(&str, &str)] = &[
    ("fn cert_revoked_frame(", "writes it"),
    ("fn on_link_revoked(", "reads it and hands it to on_cut_notice"),
];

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
        let in_reader = current_fn.contains("fn on_link_revoked(");
        if READS.iter().any(|r| code.contains(r)) && !ALLOWED_FNS.iter().any(|(f, _)| current_fn.contains(f)) {
            hits.push(format!("{rel}:{}: {code}", i + 1));
        }
        if in_reader && code.contains("on_object_gossip(") {
            hits.push(format!("{rel}:{}: the notice goes to on_cut_notice, not gossip: {code}", i + 1));
        }
    }
    hits
}

#[test]
fn a_cut_notice_is_taken_only_through_on_cut_notice() {
    let sources = tunlion_source_scan::workspace_sources(SCOPES);
    let hits: Vec<String> = sources.iter().flat_map(|(rel, text)| hits_in(rel, text)).collect();
    assert!(hits.is_empty(), "take a cut notice through on_cut_notice: {hits:#?}");
    let reader = sources
        .iter()
        .find(|(rel, _)| rel.ends_with("recv/dispatch/handlers/control_shell.rs"))
        .expect("the receive loop's control handlers");
    let body = tunlion_source_scan::production_keeping_lines(&reader.1);
    let start = body.find("fn on_link_revoked(").expect("on_link_revoked");
    let end = body[start..].find("\n    }\n").map_or(body.len(), |e| start + e);
    assert!(body[start..end].contains("on_cut_notice("), "on_link_revoked hands the notice to on_cut_notice");
}

#[test]
fn the_guard_sees_a_notice_handed_to_gossip() {
    let to_gossip = "fn on_link_revoked(&mut self) {\n    if let Some(n) = v.get(\"notice\") {\n        self.on_object_gossip(pid, n.clone());\n    }\n}\n";
    assert_eq!(hits_in("x.rs", to_gossip).len(), 1);
    let elsewhere = "fn on_other(&mut self) {\n    let n = v[\"notice\"].clone();\n}\n";
    assert_eq!(hits_in("x.rs", elsewhere).len(), 1);
    let taken = "fn on_link_revoked(&mut self) {\n    if let Some(n) = v.get(\"notice\") {\n        self.on_cut_notice(pid, n.clone());\n    }\n}\n";
    assert!(hits_in("x.rs", taken).is_empty());
}

/// A fleet hello is judged by the key its certificate names. When that key is
/// the cut one, the refusal is about that key: a cut there that leaves
/// `cut_link` to find the key on a link that proved none sends the refusal
/// without its notice.
#[test]
fn a_hello_refused_for_its_cut_key_names_that_key() {
    let sources = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]);
    let fleet = sources
        .iter()
        .find(|(rel, _)| rel.ends_with("recv/dispatch/handlers/control_fleet.rs"))
        .expect("the fleet hello handler");
    let code = tunlion_source_scan::production(&fleet.1);
    assert!(!code.contains("cut_link(&pid, None)"), "the fleet hello handler names the cut key it judged");
}
