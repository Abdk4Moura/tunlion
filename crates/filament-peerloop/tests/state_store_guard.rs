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
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "tests.rs" || name.ends_with("_tests.rs") || name == "lan_pair_faults.rs" {
                continue;
            }
            out.push(path);
        }
    }
}

/// Collect string literals or identifiers from `tokens`, skipping `#[cfg(test)]` items.
fn collect_prod_tokens(tokens: TokenStream, lits: &mut Vec<String>, idents: &mut Vec<String>) {
    let mut iter = tokens.into_iter().peekable();
    while let Some(tok) = iter.next() {
        // Detect `#[...]` or `#![...]` attributes: skip `#[cfg(test)]` + its item,
        // and skip attribute bodies (such as `#[doc = "..."]` / `#![doc = "..."]`).
        if let TokenTree::Punct(p) = &tok {
            if p.as_char() == '#' {
                if let Some(TokenTree::Punct(bang)) = iter.peek() {
                    if bang.as_char() == '!' {
                        iter.next();
                    }
                }
                if let Some(TokenTree::Group(g)) = iter.peek() {
                    if g.delimiter() == Delimiter::Bracket {
                        let is_test = is_cfg_test(g.stream());
                        iter.next();
                        if is_test {
                            skip_next_item(&mut iter);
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
                collect_prod_tokens(g.stream(), lits, idents);
            }
            _ => {}
        }
    }
}

fn is_cfg_test(stream: TokenStream) -> bool {
    let toks: Vec<TokenTree> = stream.into_iter().collect();
    if toks.len() == 2 {
        if let (TokenTree::Ident(cfg), TokenTree::Group(inner)) = (&toks[0], &toks[1]) {
            if cfg == "cfg" && inner.delimiter() == Delimiter::Parenthesis {
                let inner_toks: Vec<TokenTree> = inner.stream().into_iter().collect();
                if inner_toks.len() == 1 {
                    if let TokenTree::Ident(id) = &inner_toks[0] {
                        return id == "test";
                    }
                }
            }
        }
    }
    false
}

fn skip_next_item(iter: &mut std::iter::Peekable<proc_macro2::token_stream::IntoIter>) {
    while let Some(tok) = iter.next() {
        match tok {
            TokenTree::Punct(p) if p.as_char() == ';' => break,
            TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => break,
            _ => {}
        }
    }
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
        collect_prod_tokens(stream, &mut lits, &mut idents);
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
            "cli/src/devices_store.rs",
            "cli/src/state_files.rs",
            "cli/src/mount_cmd.rs",
            "cli/src/platform/mod.rs",
        ],
    );
}

#[test]
fn devices_path_has_no_external_callers() {
    check_ident_ownership(
        "devices_path",
        &[
            "crates/filament-peerloop/src/recv/store.rs",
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
            "cli/src/mount_cmd.rs",
            "cli/src/platform/control.rs",
        ],
    );
}

#[test]
fn roster_json_has_one_owner() {
    check_state_file_ownership(
        "roster.json",
        &[
            "crates/filament-peerloop/src/recv/store/roster.rs",
            "cli/src/mount_cmd.rs",
        ],
    );
}

#[test]
fn transfers_json_has_one_owner() {
    check_state_file_ownership(
        "transfers.json",
        &[
            "crates/filament-peerloop/src/recv/store/transfers.rs",
            "cli/src/mount_cmd.rs",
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
            "cli/src/mount_cmd.rs",
            "cli/src/platform/mod.rs",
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
