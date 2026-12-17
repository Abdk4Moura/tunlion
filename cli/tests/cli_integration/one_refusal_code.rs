//! A refusal's code is the one its frame carried (`Refused::code`, the `code`
//! field of a close, refusal or control reply), never one read back out of its
//! words. Before, `code_from_reason` matched the canonical sentences (and every
//! path that had only the string used it), and the owner-device and lockdown
//! remedies each matched a sentence of their own. A reworded sentence changed
//! which remedy a person got, and a sender that forgot the code was covered by
//! the match.
//!
//! Banned in product code: the sentence matchers by name, and splitting the
//! daemon's `refused: <words>` reply by hand (`DaemonNo::from_reply` is the one
//! reader, in the client crate).



#[test]
fn no_code_is_read_back_out_of_a_refusals_words() {
    let root = tunlion_source_scan::workspace_root();
    let reader = "crates/tunlion-client/src/lib.rs";
    let files: Vec<std::path::PathBuf> = tunlion_source_scan::workspace_files(&["cli/src", "crates"]).into_iter().filter(|(rel, _)| !rel.contains("/tests/") && !rel.ends_with("_tests.rs") && !rel.ends_with("/tests.rs")).map(|(_, p)| p).collect();
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        let text = tunlion_source_scan::read_to_string(&f).unwrap();
        let body = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (i, l) in body.lines().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") {
                continue;
            }
            let matcher = t.contains("code_from_reason") || t.contains("owner_device_shell_text");
            let hand_split = rel != reader
                && (t.contains("starts_with(\"refused:\")") || t.contains("trim_start_matches(\"refused:\")"));
            if matcher || hand_split {
                hits.push(format!("{rel}:{}: {}", i + 1, t.chars().take(90).collect::<String>()));
            }
        }
    }
    assert!(hits.is_empty(), "read the code the frame carried (Refused::code): {hits:#?}");
}
