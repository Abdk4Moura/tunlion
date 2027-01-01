//! The guard for FocusVisible (desktop/ui-slint/components.slint): every
//! control's focus look goes through `FocusVisible.shown`, and every press
//! that focuses a control says so first (`FocusVisible.pointer()`), so no
//! control draws a ring after a click. Text fields (TextInput) keep their
//! focus border: typing needs it.
use std::path::Path;

fn slint_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            slint_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "slint") {
            out.push(p);
        }
    }
}

#[test]
fn every_focus_look_and_focusing_press_goes_through_focus_visible() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![];
    slint_files(&root.join("ui"), &mut files);
    slint_files(&root.join("../ui-slint"), &mut files);
    assert!(files.len() > 5, "no .slint files found");
    let mut bad = vec![];
    for f in &files {
        let src = std::fs::read_to_string(f).unwrap();
        let lines: Vec<&str> = src.lines().collect();
        // The ids of text inputs: their focus border stays.
        let inputs: Vec<String> = lines.iter().filter_map(|l| l.trim().strip_suffix(" := TextInput {").map(str::to_string)).collect();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim();
            let looks = (t.starts_with("if ") && !t.starts_with("if (")) || t.starts_with("border-color:") || t.starts_with("background:") || t.starts_with("opacity:");
            if looks && t.contains(".has-focus") {
                let raw = t.split(".has-focus").count() - 1;
                let through = t.matches("FocusVisible.shown(").count();
                let text = inputs.iter().filter(|id| t.contains(&format!("{id}.has-focus"))).count();
                if raw > through + text {
                    bad.push(format!("{}:{}: focus look not through FocusVisible.shown: {t}", f.display(), i + 1));
                }
            }
            // A press that focuses a control: `clicked => {` (or a row's
            // `pressed => {`) whose body focuses something.
            if t.ends_with(".focus();") && !inputs.iter().any(|id| t == format!("{id}.focus();")) {
                let Some(opener) = lines[..i].iter().rposition(|p| p.trim().ends_with("{")) else { continue };
                let head = lines[opener].trim();
                if (head == "clicked => {" || head == "pressed => {") && !lines[opener..i].iter().any(|p| p.trim() == "FocusVisible.pointer();") {
                    bad.push(format!("{}:{}: a press focuses without FocusVisible.pointer(): {head}", f.display(), i + 1));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
