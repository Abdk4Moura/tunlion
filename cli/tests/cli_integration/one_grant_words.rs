//! One list of words for what a capability or a grant verb is called.
//! `owner_words` owns them: `capability_summary` (the line an enrolment shows
//! for the caps it carries, with `shell` named as owner-equivalent), and
//! `verb_action` ("send files", "open folders", "open a shell"), which
//! `verb_words` and the CLI's grant line both build on. Before, the summary was
//! typed in the CLI and in the receiver, and the verb phrases in two files.

use std::path::Path;

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if !matches!(name.as_str(), "target" | "tests" | ".git") {
                walk(&p, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") && name != "tests.rs" {
            out.push(p);
        }
    }
}

#[test]
fn capability_and_grant_verb_words_are_spelled_in_owner_words_only() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for d in ["cli/src", "crates"] {
        walk(&root.join(d), &mut files);
    }
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        if rel == "crates/filament-peerloop/src/owner_words.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&f).unwrap();
        let body = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (i, l) in body.lines().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") {
                continue;
            }
            let summary = t.contains("OWNER-EQUIVALENT shell (can act as you)");
            let verb = t.contains("=> \"send files\"") || t.contains("=> \"open folders\"") || t.contains("=> \"open a shell\"")
                || t.contains("\"send files\".into()") || t.contains("\"open folders\".into()") || t.contains("\"open a shell\".into()");
            if summary || verb {
                hits.push(format!("{rel}:{}: {}", i + 1, t.chars().take(90).collect::<String>()));
            }
        }
    }
    assert!(hits.is_empty(), "ask owner_words::capability_summary / verb_action: {hits:#?}");
}

/// The receive side's "outside the drop directory" sentence is `path_bounds`'
/// (the Windows branch of sync said it again), and the two route-invitation
/// sentences are `capability::check_route_scope`'s (the mint and the
/// invitation preview each typed them).
#[test]
fn receive_and_route_invitation_sentences_are_spelled_once() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for d in ["cli/src", "crates"] {
        walk(&root.join(d), &mut files);
    }
    let owners: [(&str, &str); 3] = [
        ("remote dir is outside this device's drop directory", "crates/filament-transfer/src/path_bounds.rs"),
        ("must name the prefixes it allows", "crates/filament-cap/src/capability.rs"),
        ("route prefixes were given without", "crates/filament-cap/src/capability.rs"),
    ];
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(&f).unwrap();
        let body = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (i, l) in body.lines().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") {
                continue;
            }
            for (sentence, owner) in owners {
                if t.contains(sentence) && rel != owner {
                    hits.push(format!("{rel}:{}: {}", i + 1, t.chars().take(90).collect::<String>()));
                }
            }
        }
    }
    assert!(hits.is_empty(), "say it through path_bounds::outside_drop_dir / capability::check_route_scope: {hits:#?}");
}
