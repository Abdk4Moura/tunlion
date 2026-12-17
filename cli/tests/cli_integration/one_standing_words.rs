//! One list of words for a device the owner cut (`Standing::Removed` or
//! `Standing::Frozen`). `access_store::Standing` owns them: `is_cut()` ("is it
//! one of the two"), `word()` ("removed" / "frozen") and `said_of(subject)` (the
//! sentence a command refusal, `status` and `devices` say). Before, six places
//! matched the pair, three spelled the words and two spelled the sentence.
//! Owner actions (`owner_actions.rs`) say their own, per-verb sentences.



#[test]
fn the_cut_standings_are_named_in_one_place() {
    let root = tunlion_source_scan::workspace_root();
    let allow = ["crates/filament-peerloop/src/access_store.rs", "crates/filament-peerloop/src/owner_actions.rs"];
    let files: Vec<std::path::PathBuf> = tunlion_source_scan::workspace_files(&["cli/src", "crates"]).into_iter().filter(|(rel, _)| !rel.contains("/tests/") && !rel.ends_with("_tests.rs") && !rel.ends_with("/tests.rs")).map(|(_, p)| p).collect();
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        if allow.contains(&rel.as_str()) {
            continue;
        }
        let text = tunlion_source_scan::read_to_string(&f).unwrap();
        let body = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        let lines: Vec<&str> = body.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") {
                continue;
            }
            let pair = (t.contains("Standing::Removed |") || t.contains("Removed | Standing::Frozen") || t.contains("Removed | Frozen"))
                || (t.contains("Standing::Frozen |") && t.contains("Removed"));
            let sentence = t.contains("removed from this mesh by its owner") || t.contains("is frozen by its owner");
            let near = (i.saturating_sub(0)..(i + 3).min(lines.len())).any(|j| lines[j].contains("Standing::"));
            let word = near && (t.contains("=> \"removed\"") || t.contains("=> \"frozen\"") || t == "\"removed\"" || t == "\"frozen\"");
            // A pair split over two lines.
            let split = t.starts_with("filament_peerloop::access_store::Standing::Frozen")
                || (t.starts_with("crate::access_store::Standing::Frozen") && i > 0 && lines[i - 1].contains("Removed |"))
                || (t.contains("Standing::Removed |") );
            if pair || sentence || word || split {
                hits.push(format!("{rel}:{}: {}", i + 1, t.chars().take(90).collect::<String>()));
            }
        }
    }
    assert!(hits.is_empty(), "ask Standing::is_cut / word / said_of: {hits:#?}");
}
