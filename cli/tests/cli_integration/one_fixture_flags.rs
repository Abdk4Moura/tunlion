//! A flag the gate fixtures accept is a flag they act on. `enroll_delegate`
//! took `--expires` and ignored it (since 917712be it makes an owner device by
//! the ceremony, and what the device may do is the owner's grant, which
//! `ACCESS_UNTIL` ends), so a gate that asked for a device that expires got one
//! that never did, and its assertions waited for a cut that could not come.
//!
//! `enroll_delegate` takes `--allow VERBS` only, and says so in one sentence
//! for anything else; no gate passes it anything else.

#[test]
fn enroll_delegate_refuses_what_it_does_not_act_on() {
    let fixture = tunlion_source_scan::workspace_read("cli/tests/lib/fixture.sh");
    let start = fixture.find("enroll_delegate() {").expect("enroll_delegate is defined in lib/fixture.sh");
    let body = &fixture[start..];
    let body = &body[..body.find("\n}\n").expect("enroll_delegate ends")];
    assert!(
        body.contains("fixture_die \"setup: enroll_delegate takes --allow only"),
        "enroll_delegate must refuse a flag it does not act on, in one sentence"
    );
    let mut hits = Vec::new();
    for (rel, p) in tunlion_source_scan::workspace_files_with(&["cli/tests"], "sh") {
        if rel["cli/tests/".len()..].contains('/') {
            continue;
        }
        let text = tunlion_source_scan::read_to_string(&p).unwrap();
        for (i, l) in text.lines().enumerate() {
            let t = l.trim_start();
            if !t.starts_with('#') && t.contains("enroll_delegate ") && t.contains("--expires") {
                hits.push(format!("{}:{}: {}", rel, i + 1, t));
            }
        }
    }
    assert!(hits.is_empty(), "state the end as ACCESS_UNTIL=<unix secs> on the owner's grant: {hits:#?}");
}
