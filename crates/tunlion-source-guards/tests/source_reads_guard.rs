//! No test reads Rust source any way but through `tunlion_source_scan`.
//!
//! Three things went wrong when each scan read source its own way: a Windows
//! checkout (CRLF) broke the shapes a scan looks for, and the rule for "where
//! production ends" was written, and fixed, in a dozen places, each slightly
//! different. This guard holds the line:
//!
//! 1. A raw embed of a `.rs` file appears only inside the helper's macros and the
//!    two const tables in `dispatch/tests/source.rs` (a const cannot call a
//!    function; every reader of those tables calls `lf`).
//! 2. No file cuts its own text at `#[cfg(test)]`: that is `production`.
//! 3. A file that finds source through `CARGO_MANIFEST_DIR` and reads it uses
//!    the helper's reader, unless listed below with the reason it is not a
//!    scan of Rust source.

/// Files that read through `CARGO_MANIFEST_DIR` without scanning Rust source,
/// each with why.
const NOT_A_SOURCE_SCAN: &[(&str, &str)] = &[
    ("cli/tests/capability_harness.rs", "locates the built binary and the Python backend"),
    ("cli/tests/pty_flows.rs", "locates the Python backend directory"),
];

/// Single reads, in a file that scans source, of something that is not Rust
/// source: (file, a fragment of the line, why).
const NOT_A_SOURCE_READ: &[(&str, &str, &str)] = &[
    ("cli/src/tests.rs", "join(\"Cargo.toml\")", "reads a Cargo manifest, not Rust source"),
    ("cli/src/cli_def.rs", "README.md", "reads the README, not Rust source"),
    (
        "crates/filament-peerloop/src/access_store.rs",
        "Path::new(DIR).join(f)",
        "reads the released-store fixture (an access log and its local state), not Rust source",
    ),
];

fn workspace_sources() -> Vec<(String, String)> {
    tunlion_source_scan::workspace_sources(&["cli", "crates"])
        .into_iter()
        .filter(|(rel, _)| !rel.starts_with("crates/tunlion-source-scan/"))
        .collect()
}

/// Pieces the scans below look for are built so that this file does not
/// contain them (and is not itself a finding).
fn needle(parts: &[&str]) -> String {
    parts.concat()
}

#[test]
fn source_files_are_embedded_only_through_the_helper() {
    let inc = needle(&["include_", "str!(\""]);
    let mut bad = Vec::new();
    for (rel, text) in workspace_sources() {
        if rel == "crates/filament-peerloop/src/recv/dispatch/tests/source.rs" {
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            let mut rest = line;
            while let Some(at) = rest.find(&inc) {
                let arg = &rest[at + inc.len()..];
                if arg.split('"').next().is_some_and(|p| p.ends_with(".rs")) {
                    bad.push(format!("{rel}:{}: {}", i + 1, line.trim()));
                }
                rest = &rest[at + inc.len()..];
            }
        }
    }
    assert!(bad.is_empty(), "embed Rust source with tunlion_source_scan::source!:\n{}", bad.join("\n"));
}

#[test]
fn the_const_tables_are_read_through_lf() {
    let rel = "crates/filament-peerloop/src/recv/dispatch/tests/source.rs";
    let text = tunlion_source_scan::workspace_read(rel);
    assert!(
        text.contains("tunlion_source_scan::lf(") && text.contains("tunlion_source_scan::production("),
        "{rel} embeds files raw in const tables; every reader must normalise through the helper"
    );
}

#[test]
fn no_file_cuts_its_own_text_at_the_test_module() {
    let gate = needle(&["#[cfg(", "test)]"]);
    let mut bad = Vec::new();
    for (rel, text) in workspace_sources() {
        for (i, line) in text.lines().enumerate() {
            let t = line.trim();
            // A scan cuts with `find`/`split` on the gate text in a string.
            let quoted = format!("\"{gate}");
            if t.contains(&quoted) && !t.starts_with("//") {
                bad.push(format!("{rel}:{}: {t}", i + 1));
            }
        }
    }
    assert!(bad.is_empty(), "cut production text with tunlion_source_scan::production:\n{}", bad.join("\n"));
}

/// The line ranges of every `fn` in `lines`: from its `fn` line to the line
/// that closes it at the same indent (rustfmt'd source).
fn fn_ranges(lines: &[&str]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim_start();
        let is_fn = t.starts_with("fn ") || t.starts_with("pub fn ") || t.starts_with("pub(crate) fn ") || t.starts_with("pub(super) fn ") || t.starts_with("async fn ");
        if !is_fn {
            continue;
        }
        let indent = &l[..l.len() - t.len()];
        // A signature that ends in `;` has no body; one that opens `{` on this
        // or a later line closes at `indent}`.
        let close = format!("{indent}}}");
        let mut j = i;
        while j < lines.len() && lines[j].trim_end() != close && !(j == i && t.trim_end().ends_with('}')) {
            j += 1;
        }
        out.push((i, j.min(lines.len() - 1)));
    }
    out
}

#[test]
fn a_scan_that_finds_source_by_manifest_dir_reads_it_through_the_helper() {
    let manifest = needle(&["CARGO_", "MANIFEST_DIR"]);
    let raw = needle(&["fs::read_to_", "string("]);
    let raw_bytes = needle(&["fs::re", "ad("]);
    let mut bad = Vec::new();
    for (rel, text) in workspace_sources() {
        if !text.contains(&manifest) || NOT_A_SOURCE_SCAN.iter().any(|(f, _)| *f == rel) {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        // A function that finds files through the manifest dir is a scan; so is
        // the whole file when it is an integration test (`tests/`).
        let whole_file = rel.contains("/tests/");
        let ranges: Vec<(usize, usize)> = fn_ranges(&lines)
            .into_iter()
            .filter(|&(a, b)| whole_file || lines[a..=b].iter().any(|l| l.contains(&manifest)))
            .collect();
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t.starts_with("//") || !(t.contains(&raw) || t.contains(&raw_bytes)) {
                continue;
            }
            if !(whole_file || ranges.iter().any(|&(a, b)| a <= i && i <= b)) {
                continue;
            }
            if NOT_A_SOURCE_READ.iter().any(|(f, frag, _)| *f == rel && t.contains(frag)) {
                continue;
            }
            bad.push(format!("{rel}:{}: {t}", i + 1));
        }
    }
    assert!(
        bad.is_empty(),
        "a scan that finds files through the manifest dir reads Rust source with the helper (tunlion_source_scan::read / read_to_string); a read of something else is listed in NOT_A_SOURCE_READ with why:\n{}",
        bad.join("\n")
    );
}
