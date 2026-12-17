//! One module owns the refusal heads. `cli/src/refusal.rs` (`head`, `refused_by`,
//! `bare`, `refused_before_any_verb`) is the only place that puts "refused" or
//! "denied by" in front of a reason. Before, the same refusal read
//! `'x' refused shell: ..`, `shell refused by 'x': ..` or `mount denied by ..`
//! depending on the path that reported it.

#[test]
fn only_the_refusal_module_spells_a_refusal_head() {
    let files: Vec<std::path::PathBuf> = tunlion_source_scan::workspace_files(&["cli/src"]).into_iter()
        .filter(|(rel, _)| !rel.contains("/tests/") && !rel.ends_with("_tests.rs") && !rel.ends_with("/tests.rs"))
        .map(|(_, p)| p)
        .collect();
    let root = tunlion_source_scan::workspace_root().join("cli");
    let shapes = [
        "}' refused ",
        "refused by '{",
        "denied by {",
        "' refused: {",
    ];
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        if rel == "src/refusal.rs" {
            continue;
        }
        let text = tunlion_source_scan::read_to_string(&f).unwrap();
        let body = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (i, l) in body.lines().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if t.contains("format!(") || t.contains("anyhow!(") || t.contains("bail!(") {
                if shapes.iter().any(|s| l.contains(s)) {
                    hits.push(format!("{rel}:{}: {}", i + 1, t.chars().take(100).collect::<String>()));
                }
            }
        }
    }
    assert!(hits.is_empty(), "say it through refusal::head / refused_by / bare: {hits:#?}");
}
