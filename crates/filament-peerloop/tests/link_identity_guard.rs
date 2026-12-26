//! The raw `Link::identity_device_pub` field belongs to the identity machine.
//! Every other file asks for a link's key by what it needs: a decision reads
//! `access_gate::peer_device_key`, a teardown sweep `link_named_keys`, and a
//! caller that checks the binding itself `Link::claimed_key()`.

/// The files that own the field: the link struct and its builders, the
/// identity proofs, the gate.
const OWNERS: &[&str] = &[
    "conn.rs",
    "conn/direct.rs",
    "conn/stall.rs",
    "conn/builds.rs",
    "conn/warm_identity_tests.rs",
    "identity.rs",
    "recv/identity.rs",
    "access_gate.rs",
];

#[test]
fn no_file_outside_the_identity_machine_reads_the_raw_link_key() {
    let mut bad = Vec::new();
    for (full, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        let rel = full.strip_prefix("crates/filament-peerloop/src/").unwrap_or(&full).to_string();
        if OWNERS.contains(&rel.as_str()) {
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            if line.contains(".identity_device_pub") || line.trim_start().starts_with("identity_device_pub:") && !rel.ends_with("sync.rs") && !rel.ends_with("shell.rs") && !rel.ends_with("shell_gate.rs") {
                bad.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "these files read the raw link key; use peer_device_key (decision), link_named_keys (sweep) or Link::claimed_key():\n{}",
        bad.join("\n")
    );
}

/// The binding is compared in one place (`Link::is_proven`, `proved_key`, the
/// gate's own rule); no other file asks "is this link's identity proven" by
/// reading `identity_binding` itself.
#[test]
fn no_file_outside_the_identity_machine_compares_the_link_binding() {
    let mut bad = Vec::new();
    for (full, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        let rel = full.strip_prefix("crates/filament-peerloop/src/").unwrap_or(&full).to_string();
        if OWNERS.contains(&rel.as_str()) || rel.contains("/tests/") || rel.ends_with("tests.rs") {
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            let reads = line.contains(".identity_binding") && !line.contains(".identity_binding =");
            if reads || line.contains("gate_binding(") {
                bad.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(bad.is_empty(), "ask Link::is_proven / proved_key, not the binding:\n{}", bad.join("\n"));
}

/// A site that needs the key a link merely CLAIMS says why, on the line above
/// (`// claimed_key: ...`). Decisions use peer_device_key, sweeps swept_key,
/// proof-bound uses proved_key.
#[test]
fn every_use_of_a_claimed_key_says_why() {
    let mut bad = Vec::new();
    for (full, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        let rel = full.strip_prefix("crates/filament-peerloop/src/").unwrap_or(&full).to_string();
        if OWNERS.contains(&rel.as_str()) {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if line.contains(".claimed_key()") && !line.trim_start().starts_with("//") {
                let said = i > 0 && lines[i - 1].contains("claimed_key:");
                if !said {
                    bad.push(format!("{rel}:{}: {}", i + 1, line.trim()));
                }
            }
        }
    }
    assert!(bad.is_empty(), "say why the claim is needed (// claimed_key: ...):\n{}", bad.join("\n"));
}

/// Which device a link is has one decision, `recv::identity::binds_another_device`:
/// every production site that binds a link's device key from a proof asks it
/// in the same function. A brokered link is bound to its broker's identity,
/// proven on the broker's own link, not to a key proved on this one.
#[test]
fn every_device_key_binding_asks_the_one_decision() {
    const BINDERS: &[&str] = &[".admit_fleet(", ".admit_delegated(", ".bind_mesh_member_key(", "mark_link_proven(l,"];
    const DECISION: &str = "binds_another_device(";
    const BROKERED: &str = "pub fn bind_brokered_link(";
    let mut bad = Vec::new();
    for (full, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        let rel = full.strip_prefix("crates/filament-peerloop/src/").unwrap_or(&full).to_string();
        if rel.contains("/tests/") || rel.ends_with("tests.rs") {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        let lines: Vec<&str> = prod.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !BINDERS.iter().any(|b| line.contains(b)) || line.trim_start().starts_with("//") {
                continue;
            }
            let start = (0..=i).rev().find(|&j| lines[j].trim_start().starts_with("pub fn ") || lines[j].trim_start().starts_with("fn ") || lines[j].trim_start().starts_with("pub(crate) fn ") || lines[j].trim_start().starts_with("pub async fn ") || lines[j].trim_start().starts_with("async fn ")).unwrap_or(0);
            let body = lines[start..=i].join("\n");
            if !body.contains(DECISION) && !lines[start].contains(BROKERED) {
                bad.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(bad.is_empty(), "these sites bind a link's device key without asking binds_another_device:\n{}", bad.join("\n"));
}

/// A cut device's link is ended by the one cut (`Conn::cut_link`, its frame
/// carrying the signed objects that cut it): no adoption or enrolment site
/// builds a bare `link-revoked` for a cut key.
#[test]
fn a_cut_link_is_told_with_the_one_cut_frame() {
    let mut bad = Vec::new();
    for (full, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        let rel = full.strip_prefix("crates/filament-peerloop/src/").unwrap_or(&full).to_string();
        if !matches!(rel.as_str(), "conn/direct.rs" | "recv/enrollment.rs" | "conn.rs") {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        for (i, line) in prod.lines().enumerate() {
            if line.contains("\"link-revoked\"") && line.contains("json!") {
                bad.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(bad.is_empty(), "end a cut link with Conn::cut_link:\n{}", bad.join("\n"));
}

/// Every refusal of a cut or revoked key is recorded by the one decision
/// (`Conn::refuse_key`), whichever step recognises the key first (its link,
/// its hello, adoption, enrolment, the owner's cut): each function that tells
/// a cut (`cert_revoked_frame`) records it, and the transplant refusal of a
/// refused key is said only where that record is said (`say_key_refusals`).
/// The other transplant refusal is the admitted sibling's, whose link stays
/// up and whose name is not adopted: said by the one writer of a sibling's
/// named record (`write_sibling_record`), which the hello and the owed-record
/// pass both call, so the record and its refusal are decided in one place.
#[test]
fn every_cut_or_revoked_refusal_is_recorded_by_the_one_decision() {
    let mut unrecorded = Vec::new();
    let mut said = Vec::new();
    for (full, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        if full.contains("/tests/") || full.ends_with("_tests.rs") {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        let spans = tunlion_source_scan::fn_spans(&prod);
        let lines: Vec<&str> = prod.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let Some(f) = tunlion_source_scan::enclosing_fn(&spans, i) else { continue };
            if line.contains("cert_revoked_frame(") && f.name != "cert_revoked_frame" {
                let body = lines[f.head..=f.end].join("\n");
                if !body.contains("refuse_key(") {
                    unrecorded.push(format!("{full}:{}: {} in fn {}", i + 1, line.trim(), f.name));
                }
            }
            if line.contains("name_taken_line(") && f.name != "name_taken_line" {
                said.push(f.name.clone());
            }
        }
    }
    assert!(unrecorded.is_empty(), "a cut told without recording its refusal (Conn::refuse_key):\n{}", unrecorded.join("\n"));
    said.sort();
    assert_eq!(said, ["say_key_refusals", "write_sibling_record"], "the transplant refusal of a refused key is said only by say_key_refusals");
}
