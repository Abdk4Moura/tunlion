//! Under `set -o pipefail`, `cmd | grep -q PATTERN` can call a present line
//! missing: grep -q exits at the first match, a `cmd` still writing gets
//! SIGPIPE (status 141), and pipefail makes 141 the pipeline's status. The
//! overlay chaos gate failed that way: `ip -6 addr show dev tunlion0` writes
//! one line group per write, so `chaos-second-interface` reported the foreign
//! interface's intact address as removed by the daemon.
//!
//! A gate matches a command's output after the command finished
//! (`output_has` in cli/tests/lib/output.sh, or a here-string). Shell scripts
//! that set pipefail and still pipe a command into `grep -q` are held per file
//! in `pipefail_grep_q.baseline`; the count only goes down, a lower count must
//! lower the baseline in the same commit, and a new file may not appear in it.
//! The overlay gates hold none.
//!
//! `printf`/`echo` of a value are not counted: a builtin writing a short value
//! has written it before grep reads, so nothing is left to be cut off.
//!
//! Regenerate after converting a site: `TUNLION_WRITE_BASELINE=1 cargo test -p
//! tunlion-source-guards --test pipefail_grep_guard`.

use std::collections::BTreeMap;

const BASELINE: &str = "crates/tunlion-source-guards/pipefail_grep_q.baseline";

/// Where tracked shell scripts live.
const SCOPES: &[&str] = &[
    "android", "cli", "deploy", "desktop", "experiments", "fuzz", "lab", "packaging", "pake", "proofs",
    "runner", "scripts", "spike",
];

/// The overlay network helper workflow's gates: they must hold no such site.
const CLEAN: &[&str] = &[
    "cli/tests/overlay-chaos-gates.sh",
    "scripts/macos-utun-helper-acceptance.sh",
    "scripts/macos-utun-helper-linux-peer.sh",
];

/// Is `seg` a grep with -q (or --quiet) among its options?
fn is_quiet_grep(seg: &str) -> bool {
    let mut words = seg.split_whitespace();
    let first = match words.next() {
        Some("!") => words.next(),
        w => w,
    };
    if !matches!(first, Some("grep") | Some("egrep") | Some("fgrep")) {
        return false;
    }
    for w in words {
        if w == "--quiet" || w == "--silent" {
            return true;
        }
        if w == "--" || !w.starts_with('-') {
            return false;
        }
        if !w.starts_with("--") && w[1..].contains('q') {
            return true;
        }
    }
    false
}

/// The command that writes into the pipe: the last simple command of `seg`.
fn producer(seg: &str) -> &str {
    let mut tail = seg;
    for sep in ["&&", ";", "(", "{", "$("] {
        if let Some((_, after)) = tail.rsplit_once(sep) {
            tail = after;
        }
    }
    let mut words = tail.split_whitespace().peekable();
    while let Some(w) = words.peek() {
        if matches!(*w, "if" | "!" | "then" | "elif" | "while" | "until" | "do" | "else") {
            words.next();
        } else {
            break;
        }
    }
    words.next().unwrap_or("")
}

/// Sites on one line where a command pipes into `grep -q`.
fn line_sites(line: &str) -> usize {
    let code = line.trim_start();
    if code.starts_with('#') {
        return 0;
    }
    // Split on single pipes only: `||` is a list operator, not a pipe.
    let marked = code.replace("||", "\u{1}\u{1}");
    let segs: Vec<&str> = marked.split('|').collect();
    (1..segs.len())
        .filter(|&i| is_quiet_grep(segs[i].trim()) && !matches!(producer(segs[i - 1]), "printf" | "echo" | ""))
        .count()
}

fn count(text: &str) -> usize {
    if !text.contains("pipefail") {
        return 0;
    }
    text.lines().map(line_sites).sum()
}

fn current() -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for (rel, path) in tunlion_source_scan::workspace_files_with(SCOPES, "sh") {
        let Ok(text) = tunlion_source_scan::read_to_string(&path) else { continue };
        let n = count(&text);
        if n > 0 {
            out.insert(rel, n);
        }
    }
    out
}

fn parse(text: &str) -> BTreeMap<String, usize> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (n, path) = l.split_once(' ')?;
            Some((path.trim().to_string(), n.parse().ok()?))
        })
        .collect()
}

#[test]
fn the_overlay_gates_pipe_no_command_into_grep_q() {
    for rel in CLEAN {
        let text = tunlion_source_scan::workspace_read(rel);
        let sites: Vec<String> = text
            .lines()
            .enumerate()
            .filter(|(_, l)| text.contains("pipefail") && line_sites(l) > 0)
            .map(|(n, l)| format!("{rel}:{}: {}", n + 1, l.trim()))
            .collect();
        assert!(
            sites.is_empty(),
            "a command piped into grep -q under pipefail can read a present line as missing; use output_has (cli/tests/lib/output.sh):\n{}",
            sites.join("\n")
        );
    }
}

#[test]
fn pipefail_grep_q_sites_only_go_down() {
    let now = current();
    if std::env::var_os("TUNLION_WRITE_BASELINE").is_some() {
        let mut out = String::from(
            "# Shell scripts with pipefail that pipe a command into grep -q, per file. Only goes down.\n",
        );
        for (path, n) in &now {
            out.push_str(&format!("{n} {path}\n"));
        }
        std::fs::write(tunlion_source_scan::workspace_root().join(BASELINE), out).unwrap();
        return;
    }
    let base = parse(&tunlion_source_scan::workspace_read(BASELINE));
    let mut problems = Vec::new();
    for (path, n) in &now {
        match base.get(path) {
            None => problems.push(format!("{path}: {n} new site(s); match the output after the command ran (output_has)")),
            Some(b) if n > b => problems.push(format!("{path}: {n} sites, baseline {b}")),
            Some(b) if n < b => problems.push(format!("{path}: {n} sites, baseline {b}; lower the baseline in this commit")),
            _ => {}
        }
    }
    for path in base.keys().filter(|p| !now.contains_key(*p)) {
        problems.push(format!("{path}: no sites left; remove it from the baseline"));
    }
    assert!(problems.is_empty(), "pipefail grep -q sites:\n{}", problems.join("\n"));
}

#[test]
fn the_counter_sees_a_piped_command_and_skips_builtins_lists_and_comments() {
    let pf = "set -uo pipefail\n";
    assert_eq!(count(&format!("{pf}if ip -6 addr show dev x | grep -qF \"$A/128\" \\\n")), 1);
    assert_eq!(count(&format!("{pf}ss -ltn 2>/dev/null | grep -Eq \":$P \" && fail x\n")), 1);
    assert_eq!(count(&format!("{pf}a && ! H devices --json | grep -q peer; then\n")), 1);
    assert_eq!(count(&format!("{pf}x=$(ip link | grep --quiet tun)\n")), 1);
    assert_eq!(count(&format!("{pf}printf '%s' \"$out\" | grep -q from\n")), 0);
    assert_eq!(count(&format!("{pf}echo \"$out\" | grep -q from\n")), 0);
    assert_eq!(count(&format!("{pf}ip addr | grep -F tun\n")), 0);
    assert_eq!(count(&format!("{pf}a || grep -q x file\n")), 0);
    assert_eq!(count(&format!("{pf}# ip addr | grep -q x\n")), 0);
    assert_eq!(count("ip addr | grep -q x\n"), 0, "no pipefail, no false status");
}

/// The mechanism, on a real shell: a producer that writes the matching line,
/// then more, is reported as not matching by the pipe and as matching by
/// `output_has`.
#[cfg(unix)]
#[test]
fn the_pipe_calls_a_present_line_missing_and_output_has_does_not() {
    let lib = tunlion_source_scan::workspace_root().join("cli/tests/lib/output.sh");
    let script = r#"
set -uo pipefail
. "$1"
produce() { echo "inet6 fdf1::1/128 scope global"; sleep 0.3; echo "valid_lft forever"; }
if produce | grep -qF "fdf1::1/128"; then echo pipe=found; else echo pipe=missing; fi
if output_has -qF "fdf1::1/128" produce; then echo helper=found; else echo helper=missing; fi
if output_has -qF "fdf1::2/128" produce; then echo absent=found; else echo absent=missing; fi
"#;
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("guard")
        .arg(&lib)
        .output()
        .expect("run bash");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("pipe=missing"), "the pipe saw the line: {text}");
    assert!(text.contains("helper=found"), "output_has missed a present line: {text}");
    assert!(text.contains("absent=missing"), "output_has found an absent line: {text}");
}
