//! Guard test: each state file has exactly ONE store module owning its format
//! and its locking; every other reader and writer calls it.
//!
//! Tokenizes non-test Rust source under `cli/src/` and `crates/*/src/` with
//! `proc_macro2` so comments and `#[cfg(test)]` blocks are ignored, while
//! string literals in production code are checked.

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Collect string literals and identifiers from `tokens`, skipping doc comments.
fn collect_all_tokens(tokens: TokenStream, lits: &mut Vec<String>, idents: &mut Vec<String>) {
    let mut iter = tokens.into_iter().peekable();
    while let Some(tok) = iter.next() {
        // Skip `#[doc = "..."]` and `#![doc = "..."]` attribute bodies.
        if let TokenTree::Punct(p) = &tok {
            if p.as_char() == '#' {
                if let Some(TokenTree::Punct(bang)) = iter.peek() {
                    if bang.as_char() == '!' {
                        iter.next();
                    }
                }
                if let Some(TokenTree::Group(g)) = iter.peek() {
                    if g.delimiter() == Delimiter::Bracket && is_doc_attr(g.stream()) {
                        iter.next();
                        continue;
                    }
                    // `#[cfg(test)]` items are not production code: skip the
                    // attribute and the item it gates, through its braces.
                    if g.delimiter() == Delimiter::Bracket && is_cfg_test_attr(g.stream()) {
                        iter.next();
                        for t in iter.by_ref() {
                            if matches!(&t, TokenTree::Group(b) if b.delimiter() == Delimiter::Brace)
                                || matches!(&t, TokenTree::Punct(p) if p.as_char() == ';')
                            {
                                break;
                            }
                        }
                        continue;
                    }
                }
            }
        }
        match tok {
            TokenTree::Literal(lit) => {
                let s = lit.to_string();
                if s.starts_with('"') || s.starts_with("r\"") || s.starts_with("r#") {
                    lits.push(s);
                }
            }
            TokenTree::Ident(id) => {
                idents.push(id.to_string());
            }
            TokenTree::Group(g) => {
                collect_all_tokens(g.stream(), lits, idents);
            }
            _ => {}
        }
    }
}

fn is_cfg_test_attr(stream: TokenStream) -> bool {
    let mut it = stream.into_iter();
    let (Some(TokenTree::Ident(c)), Some(TokenTree::Group(g))) = (it.next(), it.next()) else { return false };
    c == "cfg" && g.stream().to_string() == "test"
}

fn is_doc_attr(stream: TokenStream) -> bool {
    matches!(stream.into_iter().next(), Some(TokenTree::Ident(id)) if id == "doc")
}

fn scan_prod_files(mut check: impl FnMut(&str, &[String], &[String]) -> bool) -> Vec<String> {
    let root = workspace_root();
    let mut files = Vec::new();
    collect_rs_files(&root.join("cli/src"), &mut files);
    if let Ok(crates) = std::fs::read_dir(root.join("crates")) {
        for entry in crates.flatten() {
            let src = entry.path().join("src");
            if src.is_dir() {
                collect_rs_files(&src, &mut files);
            }
        }
    }
    files.sort();

    let mut violations = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(src) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(stream) = src.parse::<TokenStream>() else {
            continue;
        };
        let (mut lits, mut idents) = (Vec::new(), Vec::new());
        collect_all_tokens(stream, &mut lits, &mut idents);
        if check(&rel, &lits, &idents) {
            violations.push(rel);
        }
    }
    violations
}

fn check_state_file_ownership(file_needle: &str, allowed_rel_paths: &[&str]) {
    let violations = scan_prod_files(|rel, lits, _| {
        !allowed_rel_paths.iter().any(|a| *a == rel) && lits.iter().any(|l| l.contains(file_needle))
    });
    assert!(
        violations.is_empty(),
        "production files outside the owner reference `{file_needle}`: {violations:#?}"
    );
}

fn check_ident_ownership(ident_needle: &str, allowed_rel_paths: &[&str]) {
    let violations = scan_prod_files(|rel, _, idents| {
        !allowed_rel_paths.iter().any(|a| *a == rel) && idents.iter().any(|id| id == ident_needle)
    });
    assert!(
        violations.is_empty(),
        "production files outside the owner reference `{ident_needle}`: {violations:#?}"
    );
}

#[test]
fn devices_json_has_one_owner() {
    check_state_file_ownership(
        "devices.json",
        &[
            "crates/filament-peerloop/src/recv/store.rs",
            "cli/src/state_files.rs",
        ],
    );
}

#[test]
fn devices_path_has_no_external_callers() {
    check_ident_ownership(
        "devices_path",
        &[
            "crates/filament-peerloop/src/recv/store.rs",
            "crates/filament-peerloop/src/recv/store/tests.rs",
            "cli/src/devices_store.rs",
        ],
    );
}

#[test]
fn revoked_keys_json_has_one_owner() {
    check_state_file_ownership(
        "revoked-keys.json",
        &[
            "crates/filament-peerloop/src/recv/store/revocations.rs",
            "cli/src/state_files.rs",
        ],
    );
}

#[test]
fn armed_json_has_one_owner() {
    check_state_file_ownership(
        "armed.json",
        &[
            "crates/filament-peerloop/src/recv/store/invitations.rs",
            "cli/src/state_files.rs",
        ],
    );
}

/// Membership has one home, the access store: no production code names a
/// roster file, so no admission, dial plan, recognition or device name can
/// read one. The one file allowed to name it is the store test that writes one
/// to prove it is never read.
#[test]
fn roster_json_has_no_owner() {
    check_state_file_ownership("roster.json", &["crates/filament-peerloop/src/recv/store/tests.rs"]);
    check_state_file_ownership("roster-state.json", &[]);
}

#[test]
fn transfers_json_has_one_owner() {
    check_state_file_ownership(
        "transfers.json",
        &[
            "crates/filament-peerloop/src/recv/store/transfers.rs",
            "cli/src/state_files.rs",
        ],
    );
}

#[test]
fn caps_json_has_one_owner() {
    check_state_file_ownership(
        "caps.json",
        &[
            "crates/filament-peerloop/src/access_store.rs",
            "cli/src/state_files.rs",
        ],
    );
}

#[test]
fn used_invitations_json_has_one_owner() {
    check_state_file_ownership(
        "used-invitations.json",
        &[
            "crates/filament-peerloop/src/recv/store.rs",
            "crates/filament-peerloop/src/recv/store/invitations.rs",
            "cli/src/state_files.rs",
            "cli/src/mount_cmd.rs",
        ],
    );
}

#[test]
fn overlay_key_has_one_owner() {
    check_state_file_ownership(
        "overlay.ed25519",
        &[
            "crates/filament-peerloop/src/recv/store.rs",
            "cli/src/mount_cmd.rs",
            "cli/src/platform/mod.rs",
        ],
    );
}

#[test]
fn requests_json_has_one_owner() {
    check_state_file_ownership(
        "requests.json",
        &[
            "cli/src/main.rs",
            "cli/src/mount_cmd.rs",
        ],
    );
}

#[test]
fn expose_json_has_one_owner() {
    check_state_file_ownership(
        "expose.json",
        &[
            "cli/src/expose.rs",
            "cli/src/mount_cmd.rs",
        ],
    );
}

#[test]
fn mounts_json_has_one_owner() {
    check_state_file_ownership(
        "mounts.json",
        &[
            "cli/src/mount.rs",
            "crates/filament-peerloop/src/mount/daemon.rs",
            "cli/src/mount_cmd.rs",
        ],
    );
}

#[test]
fn proxy_json_has_one_owner() {
    check_state_file_ownership(
        "proxy.json",
        &[
            "cli/src/proxy_state.rs",
            "cli/src/mount_cmd.rs",
        ],
    );
}

#[test]
fn l2_allow_json_has_one_owner() {
    check_state_file_ownership(
        "l2-allow.json",
        &[
            "cli/src/l2_policy.rs",
            "crates/filament-peerloop/src/l2/mux.rs",
            "cli/src/mount_cmd.rs",
        ],
    );
}

#[test]
fn signaling_dns_json_has_one_owner() {
    check_state_file_ownership(
        "signaling-dns.json",
        &[
            "crates/filament-transport/src/net/resolve.rs",
            "cli/src/mount_cmd.rs",
        ],
    );
}

#[test]
fn recent_json_has_one_owner() {
    check_state_file_ownership(
        "recent.json",
        &[
            "cli/src/first_screen.rs",
        ],
    );
}

#[test]
fn device_id_has_one_owner() {
    check_state_file_ownership(
        "device.id",
        &[
            "cli/src/main.rs",
            "cli/src/mount_cmd.rs",
            "cli/src/platform/mod.rs",
        ],
    );
}

#[test]
fn process_exit_only_in_entry() {
    let violations = scan_prod_files(|rel, _, idents| {
        if !rel.starts_with("cli/src/") {
            return false;
        }
        if rel == "cli/src/exit_codes.rs" {
            return false;
        }
        idents.windows(2).any(|w| w[0] == "process" && w[1] == "exit")
    });
    assert!(
        violations.is_empty(),
        "cli/src files outside exit_codes.rs call process::exit: {violations:#?}"
    );
}

#[test]
fn daemon_health_single_owner() {
    let marker_violations = scan_prod_files(|_, prod, idents| {
        prod.iter().any(|l| l.contains("\"up.ready\""))
            || idents
                .iter()
                .any(|id| id == "ready_marker" || id == "ready_marker_pid")
    });
    assert!(
        marker_violations.is_empty(),
        "up.ready marker file must not be used (use inherited ready pipe): {marker_violations:#?}"
    );

    let status_violations = scan_prod_files(|rel, _, idents| {
        if rel != "cli/src/status_cmd.rs" {
            return false;
        }
        idents.iter().any(|id| {
            matches!(
                id.as_str(),
                "daemon_responds" | "process_stopped" | "election_holder" | "pidfile_is_young"
            )
        })
    });
    assert!(
        status_violations.is_empty(),
        "status_cmd.rs must query daemon health only through daemon_health::check(): {status_violations:#?}"
    );
}
