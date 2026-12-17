// #184 guard: `env::var("HOME")` is UNIX-only. On Windows it is unset and a
// read falls back to a literal "." (or a literal "~"), which has twice now
// produced a real bug: the inbox and the share root relocated to the working
// directory, and every Windows device was named "cli". The rule: HOME must
// only be read inside a cfg that excludes Windows. Route platform home
// through Paths::home_dir() (USERPROFILE on Windows) instead.
//
// This test scans the CLI source and fails any `env::var("HOME")` that is not
// inside a unix-only cfg. It is a source-scan heuristic (a windowed look-back
// for the cfg attribute), not a parser: good enough to catch the class, which
// a lint rule must be.

#[test]
fn no_env_home_outside_unix_cfg() {
    let mut offenders: Vec<String> = Vec::new();

    fn check_file(rel: &str, content: &str, out: &mut Vec<String>) {
        for (idx, line) in content.lines().enumerate() {
            if line.contains("env::var(\"HOME\")") {
                // The cfg attribute must be within the preceding lines.
                let window_start = idx.saturating_sub(12);
                let window: String = content
                    .lines()
                    .skip(window_start)
                    .take(idx - window_start + 1)
                    .collect::<Vec<_>>()
                    .join("\n");
                let guarded = ["#[cfg(unix)]", "cfg(target_os = \"linux\"", "cfg(target_os = \"macos\""]
                    .iter()
                    .any(|attr| window.contains(attr));
                if !guarded {
                    out.push(format!("{rel}:{}", idx + 1));
                }
            }
        }
    }

    for (rel, content) in tunlion_source_scan::workspace_sources(&["cli/src"]) {
        check_file(&rel, &content, &mut offenders);
    }

    assert!(
        offenders.is_empty(),
        "env::var(\"HOME\") outside a unix-only cfg (breaks Windows):\n  {}",
        offenders.join("\n  ")
    );
}
