//! Under `set -o pipefail`, `cmd | grep -q PATTERN` can call a present line
//! missing: grep -q exits at the first match, a `cmd` still writing gets
//! SIGPIPE (status 141), and pipefail makes 141 the pipeline's status. The
//! overlay chaos gate failed that way: `ip -6 addr show dev tunlion0` writes
//! one line group per write, so `chaos-second-interface` reported the foreign
//! interface's intact address as removed by the daemon.
//!
//! A script matches a command's output after the command finished: a
//! here-string (`grep -q PAT <<<"$(cmd)"`) or `output_has` in
//! cli/tests/lib/output.sh. No tracked shell script that sets pipefail pipes
//! into a quiet grep in its own code. Exempt by rule, not by list:
//!
//! - text in a quoted string or a heredoc body: this shell does not run it,
//!   and the shell that does (`bash -c "..."`, a remote shell) starts without
//!   pipefail, because no script exports SHELLOPTS or passes `-o pipefail`
//!   with `-c` (checked below);
//! - a pipeline whose status is thrown away with `|| true`: no verdict rests
//!   on it, the early exit is the point (wait for the first event).

/// Where tracked shell scripts live.
const SCOPES: &[&str] = &[
    "android", "cli", "deploy", "desktop", "experiments", "fuzz", "lab", "packaging", "pake", "proofs",
    "runner", "scripts", "spike",
];

/// Each char of `line` that is shell code run by this shell (not inside a
/// quoted string), up to a comment. Command substitutions are code, also
/// inside double quotes.
fn live_mask(line: &str) -> Vec<(usize, char)> {
    #[derive(Clone, Copy, PartialEq)]
    enum F {
        Code,
        Single,
        Double,
        Tick,
    }
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    let mut out = Vec::new();
    let mut stack = vec![(F::Code, 0usize)];
    let mut i = 0;
    let at = |k: usize, s: &str| line[chars.get(k).map_or(line.len(), |c| c.0)..].starts_with(s);
    while i < chars.len() {
        let (pos, c) = chars[i];
        let (top, _) = *stack.last().unwrap();
        match top {
            F::Single => {
                if c == '\'' {
                    stack.pop();
                }
                i += 1;
            }
            F::Double => {
                if c == '\\' {
                    i += 2;
                } else if c == '"' {
                    stack.pop();
                    i += 1;
                } else if at(i, "$(") && !at(i, "$((") {
                    stack.push((F::Code, 0));
                    i += 2;
                } else if c == '`' {
                    stack.push((F::Tick, 0));
                    i += 1;
                } else {
                    i += 1;
                }
            }
            F::Code | F::Tick => {
                if c == '\\' {
                    i += 2;
                    continue;
                }
                let word_start = i == 0 || matches!(chars[i - 1].1, ' ' | '\t' | ';' | '&' | '|' | '(');
                if c == '#' && word_start {
                    break;
                }
                match c {
                    '\'' => stack.push((F::Single, 0)),
                    '"' => stack.push((F::Double, 0)),
                    '`' if top == F::Tick => {
                        stack.pop();
                    }
                    '`' => stack.push((F::Tick, 0)),
                    _ if at(i, "$((") => {
                        // Arithmetic: not a command.
                        let rest = &line[pos..];
                        let skip = rest.find("))").map_or(rest.len(), |e| e + 2);
                        while i < chars.len() && chars[i].0 < pos + skip {
                            i += 1;
                        }
                        continue;
                    }
                    _ if at(i, "$(") => {
                        out.push((pos, '$'));
                        out.push((chars[i + 1].0, '('));
                        stack.push((F::Code, 0));
                        i += 2;
                        continue;
                    }
                    '(' => stack.last_mut().unwrap().1 += 1,
                    ')' => {
                        let depth = &mut stack.last_mut().unwrap().1;
                        if *depth > 0 {
                            *depth -= 1;
                        } else if stack.len() > 1 {
                            stack.pop();
                        }
                    }
                    _ => {}
                }
                out.push((pos, c));
                i += 1;
            }
        }
    }
    out
}

/// Is `seg` a grep with -q (or --quiet/--silent) among its options?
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

/// Live pipes on one logical line that feed a quiet grep whose status counts.
fn line_sites(line: &str) -> usize {
    let live = live_mask(line);
    let at = |pos: usize| live.iter().find(|(p, _)| *p == pos).map(|(_, c)| *c);
    let mut n = 0;
    for (k, &(pos, c)) in live.iter().enumerate() {
        if c != '|' || at(pos + 1) == Some('|') || (pos > 0 && at(pos - 1) == Some('|')) {
            continue;
        }
        // The command after the pipe runs to the next live list or pipe operator.
        let end = live[k + 1..]
            .iter()
            .find(|(_, c)| matches!(c, ';' | '&' | '|' | ')'))
            .map_or(line.len(), |(p, _)| *p);
        if !is_quiet_grep(line[pos + 1..end].trim()) {
            continue;
        }
        // `... | grep -q x || true`: the status is thrown away.
        if line[end..].trim_start().starts_with("|| true") {
            continue;
        }
        n += 1;
    }
    n
}

/// Logical lines (backslash continuations joined) outside heredoc bodies,
/// each with the 1-based number of its first physical line.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut heredoc: Option<(String, bool)> = None;
    let mut acc = String::new();
    let mut first = 0;
    for (n, raw) in text.lines().enumerate() {
        if let Some((end, dash)) = &heredoc {
            let l = if *dash { raw.trim_start_matches('\t').trim() } else { raw };
            if l == end {
                heredoc = None;
            }
            continue;
        }
        if acc.is_empty() {
            first = n + 1;
        }
        if let Some(body) = raw.strip_suffix('\\') {
            acc.push_str(body);
            acc.push(' ');
            continue;
        }
        acc.push_str(raw);
        let line = std::mem::take(&mut acc);
        // A heredoc opened in live code: `<<WORD`, `<<-WORD`, `<<'WORD'`.
        let live: String = {
            let mask = live_mask(&line);
            let mut s = vec![' '; line.len()];
            for (p, c) in mask {
                if c.is_ascii() {
                    s[p] = c;
                }
            }
            s.into_iter().collect()
        };
        let mut from = 0;
        while let Some(i) = live[from..].find("<<").map(|i| i + from) {
            from = i + 2;
            if live[i..].starts_with("<<<") {
                from = i + 3;
                continue;
            }
            let dash = line[i + 2..].starts_with('-');
            let rest = line[i + 2 + usize::from(dash)..].trim_start();
            let word: String = rest
                .trim_start_matches(['\'', '"'])
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !word.is_empty() {
                heredoc = Some((word, dash));
            }
        }
        out.push((first, line));
    }
    out
}

/// `(line, text)` of each site in a script. A script without pipefail has
/// none: the pipeline's status is grep's own.
fn sites(text: &str) -> Vec<(usize, String)> {
    if !text.contains("pipefail") {
        return Vec::new();
    }
    logical_lines(text)
        .into_iter()
        .filter(|(_, l)| line_sites(l) > 0)
        .map(|(n, l)| (n, l.trim().to_string()))
        .collect()
}

fn scripts() -> Vec<(String, String)> {
    tunlion_source_scan::workspace_files_with(SCOPES, "sh")
        .into_iter()
        .filter_map(|(rel, path)| tunlion_source_scan::read_to_string(&path).ok().map(|t| (rel, t)))
        .collect()
}

#[test]
fn no_script_with_pipefail_pipes_into_a_quiet_grep() {
    let mut found = Vec::new();
    for (rel, text) in scripts() {
        for (n, line) in sites(&text) {
            found.push(format!("{rel}:{n}: {line}"));
        }
    }
    assert!(
        found.is_empty(),
        "a command piped into grep -q under pipefail can read a present line as missing; \
         match after it ran (grep -q PAT <<<\"$(cmd)\" or output_has):\n{}",
        found.join("\n")
    );
}

/// The quoted-string exemption holds only while no inner shell inherits pipefail.
#[test]
fn no_script_hands_pipefail_to_an_inner_shell() {
    let mut found = Vec::new();
    for (rel, text) in scripts() {
        for (n, line) in text.lines().enumerate() {
            let code = line.split(" #").next().unwrap_or("");
            if code.trim_start().starts_with('#') {
                continue;
            }
            if code.contains("SHELLOPTS") || (code.contains("-o pipefail") && code.contains(" -c ")) {
                found.push(format!("{rel}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    assert!(found.is_empty(), "an inner shell would inherit pipefail:\n{}", found.join("\n"));
}

#[test]
fn the_counter_sees_live_pipes_and_skips_strings_heredocs_and_discarded_status() {
    let pf = "set -uo pipefail\n";
    let count = |body: &str| sites(&format!("{pf}{body}")).len();
    assert_eq!(count("if ip -6 addr show dev x | grep -qF \"$A/128\"; then :; fi\n"), 1);
    assert_eq!(count("ss -ltn 2>/dev/null | grep -Eq \":$P \" && fail x\n"), 1);
    assert_eq!(count("a && ! H devices --json | grep -q peer; then\n"), 1);
    assert_eq!(count("x=$(ip link | grep --quiet tun && echo y)\n"), 1);
    assert_eq!(count("[ \"$(ip link | grep -q tun && echo y)\" ]\n"), 1, "a substitution in quotes is code");
    assert_eq!(count("printf '%s' \"$out\" | grep -q from\n"), 1, "a builtin's write can be cut too");
    assert_eq!(count("elif ! tail -n +3 f \\\n     | grep -qE x; then\n"), 1, "continuation");
    assert_eq!(count("ip addr | grep -F tun\n"), 0, "not quiet");
    assert_eq!(count("a || grep -q x file\n"), 0, "a list, not a pipe");
    assert_eq!(count("# ip addr | grep -q x\n"), 0, "comment");
    assert_eq!(count("check v bash -c \"ifconfig x | grep -q y\"\n"), 0, "string run by a shell without pipefail");
    assert_eq!(count("x $S <<<'tunlion devices | grep -q y'\n"), 0, "string");
    assert_eq!(count("cat > f <<'PY'\nip addr | grep -q x\nPY\n"), 0, "heredoc body");
    assert_eq!(count("cat > f <<'PY'\nx\nPY\nip addr | grep -q x\n"), 1, "after the heredoc");
    assert_eq!(count("timeout 3 ev | grep -m1 -q . || true\n"), 0, "status discarded");
    assert_eq!(count("grep -q x <<<\"$(ip addr)\"\n"), 0, "the fix");
    assert_eq!(count("n=$(( a | b )); grep -q x f\n"), 0, "arithmetic");
    assert_eq!(sites("ip addr | grep -q x\n").len(), 0, "no pipefail, no false status");
}

/// The mechanism, on a real shell: a producer that writes the matching line,
/// then more, is reported as not matching by the pipe and as matching by a
/// here-string and by `output_has`.
#[cfg(unix)]
#[test]
fn the_pipe_calls_a_present_line_missing_and_the_here_string_does_not() {
    let lib = tunlion_source_scan::workspace_root().join("cli/tests/lib/output.sh");
    let script = r#"
set -uo pipefail
. "$1"
produce() { echo "inet6 fdf1::1/128 scope global"; sleep 0.3; echo "valid_lft forever"; }
if produce | grep -qF "fdf1::1/128"; then echo pipe=found; else echo pipe=missing; fi
if grep -qF "fdf1::1/128" <<<"$(produce)"; then echo here=found; else echo here=missing; fi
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
    assert!(text.contains("here=found"), "the here-string missed a present line: {text}");
    assert!(text.contains("helper=found"), "output_has missed a present line: {text}");
    assert!(text.contains("absent=missing"), "output_has found an absent line: {text}");
}
