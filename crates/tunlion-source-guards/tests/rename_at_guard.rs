//! A device `Rename` is made in one place: `owner_plan::rename_object`, which
//! dates it with `access_store::next_rename_at` (past every rename of the
//! device the signer holds). A rename made anywhere else with the bare clock
//! ties a rename signed in the same second and loses it by hash (mesh-matrix
//! fuzz, netns/root seed 1061). The simulator writes store states directly at
//! its fixed clock and is not a signer.
//!
//! Tokenized, not grepped: any struct expression `Object::Rename { .. }`
//! counts, whatever its field spelling (`at: now`, the shorthand `at`, over
//! several lines). A pattern (a match arm, `let`/`if let`, an or-pattern, a
//! `..` rest, `matches!`) reads one and is not counted.

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};

const HOME: &str = "crates/filament-peerloop/src/owner_plan.rs";
/// Decoding a signed object read off the wire (`Kind::Rename => Object::Rename
/// {..}`) rebuilds what a signer made; it makes none.
const DECODER: &str = "crates/tunlion-objects/src/object.rs";

fn punct(t: Option<&TokenTree>, c: char) -> bool {
    matches!(t, Some(TokenTree::Punct(p)) if p.as_char() == c)
}

fn ident(t: Option<&TokenTree>, s: &str) -> bool {
    matches!(t, Some(TokenTree::Ident(i)) if i == s)
}

/// The `{ .. }` group ends in a bare `..` (a rest pattern; `..base` would be
/// a struct update, which makes one).
fn rest_pattern(g: &proc_macro2::Group) -> bool {
    let t: Vec<TokenTree> = g.stream().into_iter().collect();
    let n = t.len();
    n >= 2 && punct(t.get(n - 1), '.') && punct(t.get(n - 2), '.')
}

/// Where `Object::Rename { .. }` is built as a value: (line, whether the
/// decoder's `Kind::Rename =>` arm is what builds it).
fn constructions(src: &str) -> Vec<(usize, bool)> {
    let Ok(ts) = src.parse::<TokenStream>() else { return vec![(0, false)] };
    let mut out = Vec::new();
    walk(ts, false, &mut out);
    out
}

fn walk(ts: TokenStream, in_matches: bool, out: &mut Vec<(usize, bool)>) {
    let t: Vec<TokenTree> = ts.into_iter().collect();
    for i in 0..t.len() {
        if let TokenTree::Group(g) = &t[i] {
            // `matches!(x, PATTERN)`: everything inside is a pattern.
            let m = i >= 2 && ident(t.get(i - 2), "matches") && punct(t.get(i - 1), '!');
            walk(g.stream(), in_matches || m, out);
        }
        let is_rename = ident(t.get(i), "Object")
            && punct(t.get(i + 1), ':')
            && punct(t.get(i + 2), ':')
            && ident(t.get(i + 3), "Rename");
        let Some(TokenTree::Group(body)) = t.get(i + 4) else { continue };
        if !is_rename || body.delimiter() != Delimiter::Brace || in_matches || rest_pattern(body) {
            continue;
        }
        let next = t.get(i + 5);
        let arm = punct(next, '=') && punct(t.get(i + 6), '>');
        let binds = matches!(next, Some(TokenTree::Punct(p)) if p.as_char() == '=' && p.spacing() == Spacing::Alone);
        let or_pattern = punct(next, '|') && !punct(t.get(i + 6), '|');
        if arm || binds || or_pattern || ident(next, "if") || (i > 0 && ident(t.get(i - 1), "let")) {
            continue;
        }
        let decoded = i >= 6
            && ident(t.get(i - 6), "Kind")
            && punct(t.get(i - 5), ':')
            && punct(t.get(i - 4), ':')
            && ident(t.get(i - 3), "Rename")
            && punct(t.get(i - 2), '=')
            && punct(t.get(i - 1), '>');
        out.push((t[i].span().start().line, decoded));
    }
}

/// The lines of `pub fn rename_object(` in `src`: from its signature to the
/// `}` that closes it (rustfmt'd, top level).
fn rename_object_lines(src: &str) -> std::ops::RangeInclusive<usize> {
    let start = src.lines().position(|l| l.starts_with("pub fn rename_object(")).expect("owner_plan::rename_object") + 1;
    let end = src.lines().enumerate().skip(start).find(|(_, l)| *l == "}").map(|(i, _)| i + 1).expect("its closing brace");
    start..=end
}

#[test]
fn only_rename_object_makes_a_device_rename() {
    let mut bad = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates", "desktop"]) {
        if rel.contains("/sim/") || rel.ends_with("tests.rs") || rel.contains("/tests/") || rel.contains("/target") {
            continue;
        }
        let text = tunlion_source_scan::production_keeping_lines(&text);
        for (line, decoded) in constructions(&text) {
            let home = rel == HOME && rename_object_lines(&text).contains(&line);
            if home || (rel == DECODER && decoded) {
                continue;
            }
            let shown = text.lines().nth(line.saturating_sub(1)).unwrap_or("(does not tokenize)").trim();
            bad.push(format!("{rel}:{line}: {shown}"));
        }
    }
    assert!(bad.is_empty(), "make a device rename with owner_plan::rename_object:\n{}", bad.join("\n"));
}

/// The forms that make a rename are seen, whatever the field spelling (the
/// shorthand `at` is the original bug again); the forms that read one are
/// not. Audit 0.9.10 #8: the line scan missed the shorthand.
#[test]
fn the_guard_sees_every_construction_and_no_pattern() {
    for (src, why) in [
        ("fn f() { let at = now_utc_secs(); store.add(Object::Rename { device, name, at }); }", "shorthand"),
        ("fn f() -> Object { Object::Rename { device, name, at: now_utc_secs() } }", "an at: field"),
        ("fn f() { let o = Object::Rename {\n    device,\n    name,\n    at: now,\n};\n}", "over lines"),
        ("fn f() { v.push(Object::Rename { at, name, device }); }", "fields in any order"),
        ("fn f() { let o = tunlion_objects::Object::Rename { device, name, at }; }", "a full path"),
        ("fn f() { let o = items.map(|r| Object::Rename { device: r.0, name: r.1, at }); }", "in a closure"),
    ] {
        assert_eq!(constructions(src).len(), 1, "{why}: {src}");
    }
    for src in [
        "fn f() { match o { Object::Rename { device, name, at } => g(at), _ => {} } }",
        "fn f() { if let Object::Rename { device, name, at } = o { g(at) } }",
        "fn f() { let Object::Rename { name: to, .. } = &o else { return }; }",
        "fn f() { match o { Object::Enrol { device, .. } | Object::Rename { device, .. } => 1, _ => 0 }; }",
        "fn f() { match o { Object::Rename { device, name, at } | Object::Other { device, name, at } => 1, _ => 0 }; }",
        "fn f() { matches!(o, Object::Rename { device, name, at }) }",
        "fn f() { match o { Object::Rename { at, .. } if at > 0 => 1, _ => 0 }; }",
        "fn f() { let m = MountOp::Rename { from, to }; }",
        "fn f() { let g = Object::GroupRename { group, prev, name }; }",
    ] {
        assert!(constructions(src).is_empty(), "a pattern or another type: {src}");
    }
    // The decoder's arm is told apart from a construction anywhere else.
    assert_eq!(constructions("fn f() { match k { Kind::Rename => Object::Rename { device, name, at }, } }"), vec![(1, true)]);
}

#[test]
fn rename_object_dates_the_rename_past_every_one_held() {
    let src = tunlion_source_scan::workspace_read("crates/filament-peerloop/src/owner_plan.rs");
    let body = tunlion_source_scan::body_of(&src, "pub fn rename_object(", "}");
    assert!(body.contains("next_rename_at("), "rename_object must date the rename with access_store::next_rename_at");
    let store = tunlion_source_scan::workspace_read("crates/filament-peerloop/src/access_store.rs");
    assert_eq!(store.matches("fn next_rename_at(").count(), 1, "one rule for a rename's date");
}
