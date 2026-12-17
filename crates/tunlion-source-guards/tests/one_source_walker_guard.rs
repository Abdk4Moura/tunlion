//! Guard test: source scans have ONE walker and ONE namer, the helper crate
//! `tunlion-source-scan` (`workspace_files`, `workspace_sources`,
//! `workspace_rel`). A scan that walks the tree itself, or makes a file's
//! repo-relative name itself, is how the `one_*` guards came to list every file
//! under a backslash name on Windows and miss each allow-list entry: each copy
//! normalized (or forgot to) on its own.
//!
//! Two shapes are refused outside the helper, in production and test code
//! alike (comments never count; the scan is over tokens):
//!   * a function that calls `read_dir` and keeps the files with the `rs`
//!     extension (`"rs"` or `".rs"`): a walk for Rust source;
//!   * `.replace('\\', "/")`: a path name normalized by hand.

use proc_macro2::{Delimiter, TokenStream, TokenTree};

/// The helper itself: the one walker and namer.
const HELPER: &str = "crates/tunlion-source-scan/src/lib.rs";

/// What one file does that only the helper may do, as human-readable lines.
fn findings(src: &str) -> Vec<String> {
    let Ok(stream) = src.parse::<TokenStream>() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    scan(stream, &mut out);
    out.sort();
    out.dedup();
    out
}

fn scan(tokens: TokenStream, out: &mut Vec<String>) {
    let toks: Vec<TokenTree> = tokens.into_iter().collect();
    for (i, t) in toks.iter().enumerate() {
        // `fn name ( .. ) .. { body }`: judge the body.
        if let TokenTree::Ident(id) = t {
            if id == "fn" {
                if let (Some(TokenTree::Ident(name)), Some(body)) = (toks.get(i + 1), next_brace(&toks[i + 1..])) {
                    let (mut reads_dir, mut keeps_rs) = (false, false);
                    facts(body.stream(), &mut reads_dir, &mut keeps_rs);
                    if reads_dir && keeps_rs {
                        out.push(format!("fn {name} walks the tree for Rust source"));
                    }
                }
            }
            if id == "replace" {
                if let Some(TokenTree::Group(g)) = toks.get(i + 1) {
                    if g.delimiter() == Delimiter::Parenthesis && is_backslash_to_slash(g.stream()) {
                        out.push("replace('\\\\', \"/\") names a path by hand".to_string());
                    }
                }
            }
        }
        if let TokenTree::Group(g) = t {
            scan(g.stream(), out);
        }
    }
}

/// The first brace group after a `fn` name: its body (`;` first: no body).
fn next_brace(toks: &[TokenTree]) -> Option<&proc_macro2::Group> {
    for t in toks {
        match t {
            TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => return Some(g),
            TokenTree::Punct(p) if p.as_char() == ';' => return None,
            _ => {}
        }
    }
    None
}

fn facts(tokens: TokenStream, reads_dir: &mut bool, keeps_rs: &mut bool) {
    for t in tokens {
        match t {
            TokenTree::Ident(id) if id == "read_dir" => *reads_dir = true,
            TokenTree::Literal(l) if matches!(l.to_string().as_str(), "\"rs\"" | "\".rs\"") => *keeps_rs = true,
            TokenTree::Group(g) => facts(g.stream(), reads_dir, keeps_rs),
            _ => {}
        }
    }
}

fn is_backslash_to_slash(args: TokenStream) -> bool {
    let lits: Vec<String> = args
        .into_iter()
        .filter_map(|t| match t {
            TokenTree::Literal(l) => Some(l.to_string()),
            _ => None,
        })
        .collect();
    lits == ["'\\\\'", "\"/\""]
}

#[test]
fn only_the_scan_helper_walks_source_or_names_a_path() {
    let mut bad = Vec::new();
    for (rel, src) in tunlion_source_scan::workspace_sources(&["cli", "crates"]) {
        if rel == HELPER {
            continue;
        }
        for f in findings(&src) {
            bad.push(format!("{rel}: {f}"));
        }
    }
    assert!(
        bad.is_empty(),
        "source scans walk and name files through tunlion_source_scan \
         (workspace_files / workspace_sources / workspace_rel), never by hand:\n{}",
        bad.join("\n")
    );
}

/// The two shapes are recognised, and the helper does show them: a scan that
/// found nothing anywhere would be a broken scan, not a clean tree.
#[test]
fn the_guard_recognises_both_shapes() {
    let walk = r#"fn w(d: &Path) { for e in std::fs::read_dir(d).unwrap() { if e.path().extension().is_some_and(|x| x == "rs") {} } }"#;
    assert_eq!(findings(walk), vec!["fn w walks the tree for Rust source".to_string()]);
    let walk = r#"fn v(d: &Path) { for e in std::fs::read_dir(d).unwrap() { if name.ends_with(".rs") {} } }"#;
    assert_eq!(findings(walk), vec!["fn v walks the tree for Rust source".to_string()]);
    let name = r#"fn n(p: &Path) -> String { p.to_string_lossy().replace('\\', "/") }"#;
    assert_eq!(findings(name), vec!["replace('\\\\', \"/\") names a path by hand".to_string()]);
    let other = r#"fn o() { let _ = std::fs::read_dir("/var/log"); let _ = "a-b".replace('-', "_"); }"#;
    assert!(findings(other).is_empty());
    let helper = tunlion_source_scan::workspace_read(HELPER);
    assert!(!findings(&helper).is_empty(), "the helper walks and names; the guard must see it");
}
