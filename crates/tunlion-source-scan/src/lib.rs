//! The ONE way a test reads Rust source.
//!
//! A scan test (a guard that searches production source for a call, a pattern
//! or a shape) reads files through this crate and nothing else, so two
//! questions have one answer each:
//!
//! * **Line endings.** A Windows checkout has CRLF; the shapes a scan looks
//!   for (`"\n}\n"`, `"\n    }\n"`) are about LF. [`source!`] and [`read`]
//!   return LF text.
//! * **Where production ends.** [`production`] cuts a file before its test
//!   module: every `#[cfg(test)]`-gated inline `mod name { .. }` is removed and
//!   the production code around it stays. A gated `mod name;` (its body is
//!   another file) is left in place.
//!
//! `tests/source_reads_guard.rs` fails when any other test reads a `.rs`
//! file's text some other way.

use std::path::{Path, PathBuf};

/// `text` with LF line endings.
pub fn lf(text: &str) -> String {
    text.replace("\r\n", "\n")
}

// ------------------------------------------------------------ the workspace --
//
// A scan that reads files OUTSIDE its own crate names the places it reads as
// LITERAL scopes (`workspace_files(&["crates", "cli/src"])`). It never finds the
// repository itself (no manifest-dir or `ancestors()` in a test): this crate is
// the one reviewed place that does, and `scripts/ci_impact.py` reads each
// call's literal scopes as inputs of the calling crate, so the CI shard planner
// knows what a test reads without treating the crate as open.

/// The repository root (the workspace this crate sits in).
pub fn workspace_root() -> PathBuf {
    // Read at run time: cargo sets it for the test process to the crate under
    // test. A compile-time `env!` is baked into a cached build of this crate
    // and names whichever checkout built it first.
    let dir = std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from).unwrap_or_else(|| std::env::current_dir().expect("a current directory"));
    dir.ancestors()
        .find(|d| d.join("Cargo.lock").is_file() && d.join("crates").is_dir())
        .expect("a workspace root with Cargo.lock above the crate under test")
        .to_path_buf()
}

fn walk(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if !(name == "target" || name == ".git" || name == "node_modules" || name.starts_with("target-")) {
                walk(&p, ext, out);
            }
        } else if p.extension().is_some_and(|x| x == ext) {
            out.push(p);
        }
    }
}

/// `path` relative to the repository root, with `/` separators on every
/// platform: the ONE place a scanned file's name is made, so a guard's
/// allow-list (written with `/`) matches on Windows too. A path outside the
/// root comes back whole, still with `/`.
pub fn workspace_rel(path: &Path) -> String {
    let root = workspace_root();
    path.strip_prefix(&root).unwrap_or(path).to_string_lossy().replace('\\', "/")
}

/// Every file with extension `ext` (no dot) under each of `scopes` (paths
/// relative to the repository root: a directory or a single file), as
/// `(path relative to the root with `/` separators, absolute path)`, sorted.
pub fn workspace_files_with(scopes: &[&str], ext: &str) -> Vec<(String, PathBuf)> {
    let root = workspace_root();
    let mut found = Vec::new();
    for scope in scopes {
        let at = root.join(scope);
        if at.is_file() {
            found.push(at);
        } else {
            walk(&at, ext, &mut found);
        }
    }
    let mut out: Vec<(String, PathBuf)> = found.into_iter().map(|p| (workspace_rel(&p), p)).collect();
    out.sort();
    out.dedup();
    out
}

/// [`workspace_files_with`] for Rust source.
pub fn workspace_files(scopes: &[&str]) -> Vec<(String, PathBuf)> {
    workspace_files_with(scopes, "rs")
}

/// Every Rust file under `scopes` as `(relative path, LF text)`; a file that
/// cannot be read is skipped.
pub fn workspace_sources(scopes: &[&str]) -> Vec<(String, String)> {
    workspace_files(scopes)
        .into_iter()
        .filter_map(|(rel, path)| read_to_string(path).ok().map(|text| (rel, text)))
        .collect()
}

/// One file by its path relative to the repository root, LF text; panics,
/// naming the file, when it cannot be read.
pub fn workspace_read(rel: &str) -> String {
    read(workspace_root().join(rel))
}

/// `std::fs::read_to_string` for a SOURCE file: the same signature and errors,
/// LF line endings. A scan that walks a tree and skips what it cannot read
/// uses this; one that must have the file uses [`read`].
pub fn read_to_string(path: impl AsRef<Path>) -> std::io::Result<String> {
    std::fs::read_to_string(path).map(|raw| lf(&raw))
}

/// The text of `path` (a source file), with LF line endings; panics, naming
/// the file, when it cannot be read.
pub fn read(path: impl AsRef<Path>) -> String {
    let path = path.as_ref();
    read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// A source file next to the calling file, embedded at compile time, with LF
/// line endings: `source!("handlers/control_fleet.rs")`.
#[macro_export]
macro_rules! source {
    ($path:literal) => {
        $crate::lf(include_str!($path))
    };
}

/// [`source!`] as a `&'static str`, read once: for a scan that keeps the text
/// in a `static`/`const`-like place (`static SRC: Lazy...`) or passes it
/// around as `&'static str`. Use inside a function (a block expression).
#[macro_export]
macro_rules! source_static {
    ($path:literal) => {{
        static TEXT: ::std::sync::OnceLock<String> = ::std::sync::OnceLock::new();
        TEXT.get_or_init(|| $crate::lf(include_str!($path))).as_str()
    }};
}

/// `text` (a whole source file) without its test modules: every
/// `#[cfg(...test...)]`-gated INLINE `mod name {` is removed, from its gate to
/// the line that closes it at the same indentation, and everything else stays,
/// including production code written BELOW a test module. A gated `mod name;`
/// (its body is another file) and a gated item that is not a module are left
/// in place. Expects rustfmt'd source (a module closes on a line that is its
/// indent and `}`).
pub fn production(text: &str) -> String {
    strip_test_modules(text, false)
}

/// [`production`] with each removed line left as an empty line, so a line
/// number in a finding is the line number in the file.
pub fn production_keeping_lines(text: &str) -> String {
    strip_test_modules(text, true)
}

/// The index of the line holding the `}` that closes the block opened by the
/// first `{` on or after `lines[start]`. Braces inside strings (plain and raw),
/// char literals and comments do not count, so a raw-string fixture with a
/// lone `}` line inside a test module does not end the module early.
fn block_end_line(lines: &[&str], start: usize) -> usize {
    let mut depth = 0usize;
    let mut opened = false;
    let mut in_block_comment = false;
    // Some(n): inside a raw string closed by `"` + n hashes. Some(usize::MAX): plain string.
    let mut in_str: Option<usize> = None;
    for (li, line) in lines.iter().enumerate().skip(start) {
        let c: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < c.len() {
            if in_block_comment {
                if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    in_block_comment = false;
                    i += 1;
                }
                i += 1;
                continue;
            }
            if let Some(h) = in_str {
                if h == usize::MAX {
                    if c[i] == '\\' {
                        i += 2;
                        continue;
                    }
                    if c[i] == '"' {
                        in_str = None;
                    }
                } else if c[i] == '"' && (1..=h).all(|n| c.get(i + n) == Some(&'#')) {
                    in_str = None;
                    i += h;
                }
                i += 1;
                continue;
            }
            match c[i] {
                '/' if c.get(i + 1) == Some(&'/') => break,
                '/' if c.get(i + 1) == Some(&'*') => {
                    in_block_comment = true;
                    i += 1;
                }
                '"' => in_str = Some(usize::MAX),
                'r' if matches!(c.get(i + 1), Some('"') | Some('#')) && (i == 0 || !(c[i - 1].is_alphanumeric() || c[i - 1] == '_')) => {
                    let mut h = 0;
                    while c.get(i + 1 + h) == Some(&'#') {
                        h += 1;
                    }
                    if c.get(i + 1 + h) == Some(&'"') {
                        in_str = Some(h);
                        i += 1 + h;
                    }
                }
                '\'' => {
                    // A char literal ('x', '\n', '{') but not a lifetime ('a).
                    if c.get(i + 1) == Some(&'\\') {
                        let mut n = i + 2;
                        while n < c.len() && c[n] != '\'' {
                            n += 1;
                        }
                        i = n;
                    } else if c.get(i + 2) == Some(&'\'') {
                        i += 2;
                    }
                }
                '{' => {
                    depth += 1;
                    opened = true;
                }
                '}' => {
                    depth = depth.saturating_sub(1);
                    if opened && depth == 0 {
                        return li;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        // A plain string does not continue past a line unless escaped; the
        // formatted source of this repo has none that spans lines.
    }
    lines.len().saturating_sub(1)
}

/// Is `attr` a `#[cfg(..)]` that compiles its item only in tests: `test`
/// itself, or `all(..)` with `test` among its terms. `not(test)`, a feature
/// named like a test (`feature = "test-hooks"`) and `any(test, ..)` also
/// compile outside tests, so they are production. Pure.
fn is_test_only_cfg(attr: &str) -> bool {
    let Some(inner) = attr.strip_prefix("#[cfg(").and_then(|r| r.strip_suffix(")]")) else { return false };
    let inner = inner.trim();
    if inner == "test" {
        return true;
    }
    let Some(terms) = inner.strip_prefix("all(").and_then(|r| r.strip_suffix(')')) else { return false };
    let mut depth = 0i32;
    let mut term = String::new();
    let mut found = false;
    for c in terms.chars().chain(std::iter::once(',')) {
        match c {
            '(' => {
                depth += 1;
                term.push(c);
            }
            ')' => {
                depth -= 1;
                term.push(c);
            }
            ',' if depth == 0 => {
                found |= term.trim() == "test";
                term.clear();
            }
            _ => term.push(c),
        }
    }
    found
}

fn strip_test_modules(text: &str, keep_lines: bool) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim_start();
        let is_test_gate = is_test_only_cfg(trimmed.trim_end());
        if is_test_gate {
            // The gated item: skip further attributes and blank lines to find it.
            let mut j = i + 1;
            while j < lines.len() && (lines[j].trim().is_empty() || lines[j].trim_start().starts_with("#[")) {
                j += 1;
            }
            let item = lines.get(j).map(|l| l.trim_start()).unwrap_or("");
            let is_inline_mod = (item.starts_with("mod ") || item.starts_with("pub mod ") || item.starts_with("pub(crate) mod "))
                && item.trim_end().ends_with('{');
            if is_inline_mod {
                let k = block_end_line(&lines, j);
                let end = (k + 1).min(lines.len());
                if keep_lines {
                    out.push_str(&"\n".repeat(end - i));
                }
                i = end;
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
        i += 1;
    }
    out
}

/// The body of the first `fn_head` (such as `"pub(crate) fn require_known"`)
/// in `text`: from the head to the first line that is only `close`
/// (`"}"` for a top-level function, `"    }"` for a method).
pub fn body_of<'a>(text: &'a str, fn_head: &str, close: &str) -> &'a str {
    let start = text.find(fn_head).unwrap_or_else(|| panic!("no `{fn_head}` in the source"));
    let rest = &text[start..];
    let end = rest
        .find(&format!("\n{close}\n"))
        .unwrap_or_else(|| panic!("`{fn_head}` has no closing `{close}` line"));
    &rest[..end]
}

/// A function with a body in a source file: its name, and the 0-based lines
/// of its head and of the `}` that closes its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FnSpan {
    pub name: String,
    pub head: usize,
    pub end: usize,
}

/// The name a line declares a function by, when it is a function head:
/// `fn name` after any of `pub`/`pub(..)`, `const`, `async`, `unsafe` and
/// `extern "C"`.
fn fn_head_name(line: &str) -> Option<String> {
    let mut t = line.trim_start();
    loop {
        if let Some(rest) = t.strip_prefix("pub(") {
            t = rest.split_once(')').map(|(_, r)| r.trim_start())?;
        } else if let Some(rest) = ["pub ", "const ", "async ", "unsafe ", "extern \"C\" "]
            .iter()
            .find_map(|q| t.strip_prefix(q))
        {
            t = rest.trim_start();
        } else {
            break;
        }
    }
    let rest = t.strip_prefix("fn ")?;
    let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

/// Every function with a body in `text` (nested ones too), by line. A head
/// whose declaration ends in `;` before its body opens (a trait method with
/// no default) has no body and is left out; a `;` inside `(..)` or `[..]`
/// (`[u8; 32]`) does not end it.
pub fn fn_spans(text: &str) -> Vec<FnSpan> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(name) = fn_head_name(line) else { continue };
        let mut depth = 0i32;
        let mut body = None;
        'head: for l in lines.iter().skip(i) {
            let code = l.split("//").next().unwrap_or("");
            for c in code.chars() {
                match c {
                    '(' | '[' => depth += 1,
                    ')' | ']' => depth -= 1,
                    '{' if depth <= 0 => {
                        body = Some(true);
                        break 'head;
                    }
                    ';' if depth <= 0 => {
                        body = Some(false);
                        break 'head;
                    }
                    _ => {}
                }
            }
        }
        if body == Some(true) {
            out.push(FnSpan { name, head: i, end: block_end_line(&lines, i) });
        }
    }
    out
}

/// The innermost function in `spans` whose head-to-end lines hold `line`.
pub fn enclosing_fn(spans: &[FnSpan], line: usize) -> Option<&FnSpan> {
    spans.iter().filter(|f| f.head <= line && line <= f.end).max_by_key(|f| f.head)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Functions are found with their bodies, a trait method without one is
    /// not, a `;` in an array type does not end a head, and the innermost
    /// function holds a line in a nested one.
    #[test]
    fn functions_are_found_by_their_bodies() {
        let src = "trait T {\n    fn no_body(&self);\n}\npub(crate) async fn outer(k: [u8; 32]) {\n    fn inner() {\n        x();\n    }\n    y();\n}\n";
        let spans = fn_spans(src);
        let names: Vec<&str> = spans.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["outer", "inner"]);
        assert_eq!((spans[0].head, spans[0].end), (3, 8));
        assert_eq!(enclosing_fn(&spans, 5).unwrap().name, "inner");
        assert_eq!(enclosing_fn(&spans, 7).unwrap().name, "outer");
        assert!(enclosing_fn(&spans, 1).is_none());
    }

    /// A scanned file's name uses `/` whatever the platform's separator, so
    /// an allow-list entry such as `crates/x/src/y.rs` matches on Windows. The
    /// path is built with `join`, which uses a backslash there.
    #[test]
    fn a_scanned_name_uses_forward_slashes_on_every_platform() {
        let p = workspace_root().join("crates").join("x").join("src").join("y.rs");
        assert_eq!(workspace_rel(&p), "crates/x/src/y.rs");
        for (rel, _) in workspace_files(&["crates/tunlion-source-scan/src"]) {
            assert!(!rel.contains('\\'), "{rel}");
        }
    }

    #[test]
    fn crlf_reads_as_lf() {
        assert_eq!(lf("a\r\nb\r\n"), "a\nb\n");
    }

    #[test]
    fn a_test_module_is_removed() {
        let src = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n";
        assert_eq!(production(src), "fn a() {}\n");
    }

    #[test]
    fn production_below_a_test_module_stays() {
        let src = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {\n    }\n}\npub struct Below;\n";
        assert_eq!(production(src), "fn a() {}\npub struct Below;\n");
    }

    #[test]
    fn a_lone_brace_line_inside_a_raw_string_does_not_end_a_test_module() {
        let src = "fn a() {}\n#[cfg(test)]\nmod tests {\n    const JS: &str = r#\"\nfunction f() {\n}\n\"#;\n    let c = '}';\n}\nfn b() {}\n";
        assert_eq!(production(src), "fn a() {}\nfn b() {}\n");
    }

    #[test]
    fn keeping_lines_leaves_the_numbering_alone() {
        let src = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\nfn b() {}\n";
        let kept = production_keeping_lines(src);
        assert_eq!(kept.lines().count(), src.lines().count());
        assert_eq!(kept.lines().nth(5), Some("fn b() {}"));
    }

    /// Only a test-only gate cuts: `not(test)`, a test-named feature and
    /// `any(test, ..)` compile into production, so their modules stay.
    #[test]
    fn a_module_that_compiles_outside_tests_is_production() {
        for gate in ["#[cfg(not(test))]", "#[cfg(feature = \"test-hooks\")]", "#[cfg(any(test, feature = \"x\"))]", "#[cfg(all(unix, not(test)))]"] {
            let src = format!("fn a() {{}}\n{gate}\nmod kept {{\n    fn spawns() {{}}\n}}\n");
            assert_eq!(production(&src), src, "{gate}");
        }
        for gate in ["#[cfg(test)]", "#[cfg(all(test, unix))]", "#[cfg(all(unix, test))]", "#[cfg(all(test, feature = \"x\"))]"] {
            let src = format!("fn a() {{}}\n{gate}\nmod gone {{\n    fn t() {{}}\n}}\n");
            assert_eq!(production(&src), "fn a() {}\n", "{gate}");
        }
    }

    #[test]
    fn a_gated_declaration_is_not_a_cut() {
        let src = "#[cfg(test)]\nmod tests;\nfn production_below() {}\n";
        assert_eq!(production(src), src);
    }

    #[test]
    fn every_inline_test_module_goes_and_an_indented_one_closes_at_its_indent() {
        let src = "fn a() {}\n#[cfg(test)]\nmod one {\n}\nfn b() {}\nmod outer {\n    #[cfg(all(test, unix))]\n    mod two {\n        fn x() {}\n    }\n    fn c() {}\n}\n";
        assert_eq!(production(src), "fn a() {}\nfn b() {}\nmod outer {\n    fn c() {}\n}\n");
    }

    #[test]
    fn a_gate_that_is_not_a_test_gate_is_ignored() {
        let src = "#[cfg(feature = \"mesh\")]\nmod m {\n}\nfn z() {}\n";
        assert_eq!(production(src), src);
    }

    #[test]
    fn a_gated_item_that_is_not_a_module_stays() {
        let src = "#[cfg(test)]\nfn helper() {}\nfn z() {}\n";
        assert_eq!(production(src), src);
    }

    #[test]
    fn a_body_runs_to_its_closing_line() {
        let src = "fn x() {\n    a();\n}\nfn y() {}\n";
        assert_eq!(body_of(src, "fn x", "}"), "fn x() {\n    a();");
    }
}
