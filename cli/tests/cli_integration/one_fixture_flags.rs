//! A flag the gate fixtures accept is a flag they act on. `enroll_delegate`
//! took `--expires` and ignored it (since 917712be it makes an owner device by
//! the ceremony, and what the device may do is the owner's grant, which
//! `ACCESS_UNTIL` ends), so a gate that asked for a device that expires got one
//! that never did, and its assertions waited for a cut that could not come.
//!
//! `enroll_delegate` takes `--allow VERBS` only, and says so in one sentence
//! for anything else; no gate passes it anything else.

use std::path::Path;

#[test]
fn enroll_delegate_refuses_what_it_does_not_act_on() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let fixture = std::fs::read_to_string(tests.join("lib/fixture.sh")).unwrap();
    let start = fixture.find("enroll_delegate() {").expect("enroll_delegate is defined in lib/fixture.sh");
    let body = &fixture[start..];
    let body = &body[..body.find("\n}\n").expect("enroll_delegate ends")];
    assert!(
        body.contains("fixture_die \"setup: enroll_delegate takes --allow only"),
        "enroll_delegate must refuse a flag it does not act on, in one sentence"
    );
    let mut hits = Vec::new();
    for e in std::fs::read_dir(&tests).unwrap().flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "sh") {
            let text = std::fs::read_to_string(&p).unwrap();
            for (i, l) in text.lines().enumerate() {
                let t = l.trim_start();
                if !t.starts_with('#') && t.contains("enroll_delegate ") && t.contains("--expires") {
                    hits.push(format!("{}:{}: {}", p.file_name().unwrap().to_string_lossy(), i + 1, t));
                }
            }
        }
    }
    assert!(hits.is_empty(), "state the end as ACCESS_UNTIL=<unix secs> on the owner's grant: {hits:#?}");
}
