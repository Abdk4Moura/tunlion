use std::path::Path;

#[test]
fn no_legacy_user_key_anywhere() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let needles = [
        concat!("U", "serKey"),
        concat!("user_k", "ey_path"),
        concat!("identity", ".ed25519"),
        concat!("load_ow", "ner_key"),
        concat!("ensure_us", "er_key"),
        concat!("PlatformKey", "Store"),
        concat!("RootKey", "Store"),
        concat!("LegacyU", "serKey"),
    ];
    let out = std::process::Command::new("git")
        .args(["ls-files", "crates", "cli", "android", "scripts"])
        .current_dir(root)
        .output()
        .expect("git ls-files must run");
    assert!(out.status.success(), "git ls-files failed");
    let listing = String::from_utf8(out.stdout).expect("utf-8 git ls-files");
    let files: Vec<&str> = listing.lines().filter(|l| !l.is_empty()).collect();
    assert!(!files.is_empty(), "guard scanned zero files");
    let mut hits = Vec::new();
    for rel in files {
        let p = root.join(rel);
        let is_source = p.extension().is_some_and(|e| {
            matches!(e.to_str(), Some("rs" | "kt" | "sh" | "py" | "toml" | "md"))
        });
        if !is_source {
            continue;
        }
        let text = std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("guard failed to read {}: {e}", p.display()));
        for (idx, line) in text.lines().enumerate() {
            for n in needles {
                if line.contains(n) {
                    hits.push(format!("{}:{}: {}", rel, idx + 1, n));
                }
            }
        }
    }
    assert!(hits.is_empty(), "legacy user-key references remain:\n{}", hits.join("\n"));
}
