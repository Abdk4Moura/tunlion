//! Whose device it is, is the access store's answer (the owner-signed
//! `Enrol`), never a field in `devices.json`. The record's `invitedAs` says
//! only "a person's" or "a runner"; no code writes or reads an own-device
//! value there. Every production line that names the field must name the
//! kind it means, and that kind is a person or a runner. The one general
//! writer it once had is gone.

/// Why `code` (one production line, comment cut) is an own-device mark, if it is.
fn mark(code: &str) -> Option<&'static str> {
    if code.contains("devices_mark_invited_as(") {
        Some("the general invited-kind writer")
    } else if code.contains("invitedAs") && code.contains("\"device\"") {
        Some("an own-device invitedAs")
    } else if code.contains("invitedAs") && !(code.contains("\"person\"") || code.contains("\"runner\"")) {
        Some("invitedAs without the person or runner kind it means")
    } else {
        None
    }
}

#[test]
fn no_code_writes_or_reads_an_own_device_mark() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel.ends_with("_tests.rs") {
            continue;
        }
        scanned += 1;
        for (i, line) in tunlion_source_scan::production_keeping_lines(&text).lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if let Some(why) = mark(code) {
                hits.push(format!("{rel}:{}: {why}", i + 1));
            }
        }
    }
    assert!(scanned > 100, "guard scanned only {scanned} files");
    assert!(
        hits.is_empty(),
        "ownership is the access store's Enrol, never a devices.json mark:\n{}",
        hits.join("\n")
    );
}

/// The guard's own rule, on the shapes it must catch and the ones it allows.
#[test]
fn the_guard_sees_an_own_device_mark() {
    let bad = [
        r#"rec["invitedAs"] = json!(kind);"#,
        r#"recorded_own: r["invitedAs"].as_str() == Some("device"),"#,
        r#"store.devices_mark_invited_as(&n, "device")"#,
    ];
    let good = [
        r#"rec["invitedAs"] = json!("person");"#,
        r#"record["invitedAs"].as_str() == Some("runner")"#,
    ];
    for b in bad {
        assert!(mark(b).is_some(), "{b}");
    }
    for g in good {
        assert!(mark(g).is_none(), "{g}");
    }
}
