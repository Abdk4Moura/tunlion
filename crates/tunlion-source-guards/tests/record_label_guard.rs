//! A device record's label is read and written through the store
//! (`record_label`, `set_record_label`, `LABEL_FIELD`), and the field's name is
//! spelled once, in `filament-id`. A read of `["name"]` on a variable that
//! holds a device record is the old field: it finds nothing, and it is the way
//! a lookup by name creeps back in.

const VARS: &[&str] = &["r", "d", "record", "existing", "prior_record", "rec"];

/// Whether `line` reads `["name"]` off a variable that holds a device record.
fn reads_old_field(line: &str) -> bool {
    VARS.iter().any(|v| {
        let needle = format!("{v}[\"name\"]");
        line.match_indices(&needle).any(|(i, _)| {
            line[..i].chars().next_back().is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '.'))
        })
    })
}

const ALLOWED: &[&str] = &[
    "crates/filament-peerloop/src/recv/store.rs",
    "crates/filament-peerloop/src/recv/store/records.rs",
    "crates/filament-id/src/lib.rs",
    // rows and frames that are not device records, which a record variable
    // name happens to hold: the table rows of the devices view, the refusal
    // rows, a signaling roster entry.
    "cli/src/dispatch/devices_view.rs",
    "cli/src/daemon_health.rs",
    "crates/filament-peerloop/src/conn.rs",
    // the `devices --json` rows (and the perms rows beside them) keep their
    // public `name`: a listing, not the stored record.
    "cli/src/dispatch.rs",
    "cli/src/requests_report.rs",
    "desktop/popover/src/window_model.rs",
];

fn is_test_file(rel: &str) -> bool {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    file == "tests.rs" || file.ends_with("_tests.rs") || file.ends_with("_faults.rs") || rel.contains("/tests/")
}

fn hits_in(rel: &str, text: &str) -> Vec<String> {
    let body = tunlion_source_scan::production_keeping_lines(text);
    body.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//") && reads_old_field(l))
        .map(|(i, _)| format!("{rel}:{}", i + 1))
        .collect()
}

#[test]
fn no_record_is_read_by_the_old_name_field() {
    let mut hits = Vec::new();
    let mut scanned = 0;
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if ALLOWED.contains(&rel.as_str()) || is_test_file(&rel) || rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        scanned += 1;
        hits.extend(hits_in(&rel, &text));
    }
    assert!(scanned > 100, "the scan saw {scanned} files");
    assert!(hits.is_empty(), "read a record's label through the store: {hits:#?}");
}

#[test]
fn the_guard_sees_the_old_field() {
    assert!(!hits_in("cli/src/x.rs", "fn f(d: &Value) { let n = d[\"name\"].as_str(); }\n").is_empty());
}
