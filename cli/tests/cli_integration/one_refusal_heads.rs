//! One module owns the refusal heads. `cli/src/refusal.rs` (`head`, `refused_by`,
//! `bare`, `refused_before_any_verb`) is the only place that puts "refused" or
//! "denied by" in front of a reason. Before, the same refusal read
//! `'x' refused shell: ..`, `shell refused by 'x': ..` or `mount denied by ..`
//! depending on the path that reported it.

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
fn only_the_refusal_module_spells_a_refusal_head() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    walk(&root.join("src"), &mut files);
    let shapes = [
        "}' refused ",
        "refused by '{",
        "denied by {",
        "' refused: {",
    ];
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
        if rel == "src/refusal.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&f).unwrap();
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
