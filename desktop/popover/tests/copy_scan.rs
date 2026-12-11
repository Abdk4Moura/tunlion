//! House rules for every word the desktop app can show, checked at the
//! source: no em dash anywhere in the UI files or the Rust that builds
//! sentences, and no literal 64-digit hex key in a .slint file.
use std::path::{Path, PathBuf};

fn files(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target" || n == "tests") {
                continue;
            }
            files(&p, exts, out);
        } else if p.extension().and_then(|x| x.to_str()).is_some_and(|x| exts.contains(&x)) {
            out.push(p);
        }
    }
}

fn roots() -> Vec<PathBuf> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    ["popover/ui", "popover/src", "ui-slint", "common/src", "tray/src"].iter().map(|r| here.join("..").join(r)).collect()
}

#[test]
fn no_em_dash_in_the_desktop_sources() {
    let mut all = vec![];
    for r in roots() {
        files(&r, &["slint", "rs"], &mut all);
    }
    assert!(all.len() > 20, "found only {} files: the roots moved", all.len());
    let bad: Vec<String> = all
        .iter()
        .filter_map(|p| {
            let s = std::fs::read_to_string(p).ok()?;
            let n = s.lines().position(|l| l.contains('\u{2014}'))?;
            Some(format!("{}:{}", p.display(), n + 1))
        })
        .collect();
    assert!(bad.is_empty(), "an em dash in words the app can show: {bad:?}");
}

#[test]
fn no_long_hex_key_in_the_ui_files() {
    let mut all = vec![];
    for r in roots() {
        files(&r, &["slint"], &mut all);
    }
    for p in all {
        let s = std::fs::read_to_string(&p).unwrap();
        let run = s.as_bytes().split(|b| !b.is_ascii_hexdigit()).map(<[u8]>::len).max().unwrap_or(0);
        assert!(run < 40, "{} has a run of {run} hex digits", p.display());
    }
}

/// A Text with no colour is drawn in the toolkit's default, near black:
/// unreadable on the dark panel, and fine in light, so a light render hides
/// it. Every Text in the window's .slint files names its colour.
#[test]
fn every_text_names_its_colour() {
    let mut all = vec![];
    for r in roots() {
        files(&r, &["slint"], &mut all);
    }
    let mut bad = vec![];
    for p in all {
        let s = std::fs::read_to_string(&p).unwrap();
        let b = s.as_bytes();
        let mut from = 0;
        while let Some(i) = s[from..].find("Text {") {
            let at = from + i;
            from = at + 6;
            // Whole words only: TextInput, SectionText and the like are other things.
            if at > 0 && (b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'-' || b[at - 1] == b'_') {
                continue;
            }
            let mut depth = 1;
            let mut j = from;
            while depth > 0 && j < b.len() {
                depth += i32::from(b[j] == b'{') - i32::from(b[j] == b'}');
                j += 1;
            }
            // Only the Text's own properties, not its children's.
            let own: String = s[from..j].lines().filter(|l| l.trim_start().starts_with("color:")).collect();
            if own.is_empty() {
                bad.push(format!("{}:{}", p.display(), s[..at].matches('\n').count() + 1));
            }
        }
    }
    assert!(bad.is_empty(), "a Text with no colour: {bad:?}");
}
