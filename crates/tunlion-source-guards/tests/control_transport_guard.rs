//! Guard test: the local control channel has ONE transport,
//! `tunlion_client::transport` (`ControlStream` / `ControlListener`): a unix
//! socket on unix, a named pipe on Windows. No other file names a unix-domain
//! socket type, so a new control site cannot quietly become unix-only again
//! (which is how Windows ended up with no control channel at all: every site
//! named `UnixStream` behind `cfg(unix)`).
//!
//! Tokenizes every Rust file under `cli/` and `crates/` with `proc_macro2`, so
//! comments and doc comments never count but test code does: a test that binds
//! a unix socket for the control channel cannot run on Windows either.

use proc_macro2::{TokenStream, TokenTree};

/// The unix-domain stream socket types, std and tokio alike. (A datagram
/// socket is never the control channel: `UnixDatagram` is systemd's notify
/// protocol, `sdnotify.rs`, which is unix by definition.)
const NEEDLES: &[&str] = &["UnixStream", "UnixListener"];

/// Files that may name them, each for a reason that is not the control
/// channel. Anything else is a violation.
const ALLOWED: &[(&str, &str)] = &[
    ("crates/tunlion-client/src/transport.rs", "the control transport itself"),
    (
        "crates/filament-peerloop/src/l3/tun/utun_helper.rs",
        "the macOS privileged utun helper: passes a TUN descriptor over SCM_RIGHTS, which only a unix socket carries",
    ),
    (
        "crates/filament-peerloop/src/l3/mod.rs",
        "a test of that helper's client, which hands it a descriptor from a socketpair",
    ),
    (
        "crates/filament-peerloop/src/shell/user_env.rs",
        "a test that a socket FILE is classified as one by lstat; it needs a real socket node",
    ),
];

fn names_a_unix_socket(tokens: TokenStream, found: &mut Vec<String>) {
    for tok in tokens {
        match tok {
            TokenTree::Ident(id) => {
                let s = id.to_string();
                if NEEDLES.contains(&s.as_str()) {
                    found.push(s);
                }
            }
            TokenTree::Group(g) => names_a_unix_socket(g.stream(), found),
            _ => {}
        }
    }
}

fn violations() -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for (rel, src) in tunlion_source_scan::workspace_sources(&["cli", "crates"]) {
        if ALLOWED.iter().any(|(a, _)| *a == rel) {
            continue;
        }
        let Ok(stream) = src.parse::<TokenStream>() else {
            continue;
        };
        let mut found = Vec::new();
        names_a_unix_socket(stream, &mut found);
        if !found.is_empty() {
            found.sort();
            found.dedup();
            out.push((rel, found));
        }
    }
    out.sort();
    out
}

#[test]
fn only_the_control_transport_names_a_unix_socket() {
    let v = violations();
    assert!(
        v.is_empty(),
        "these files name a unix-domain socket type; the control channel goes through \
         tunlion_client::{{ControlStream, ControlListener}} so it works on Windows too \
         (crates/tunlion-client/src/transport.rs):\n{v:#?}"
    );
}

/// The scan reads what it should: the transport itself (allowed) does name
/// the types, so a scan that found nothing anywhere would be a broken scan,
/// not a clean tree.
#[test]
fn the_scan_sees_the_transport_naming_them() {
    let src = tunlion_source_scan::workspace_read("crates/tunlion-client/src/transport.rs");
    let mut found = Vec::new();
    names_a_unix_socket(src.parse::<TokenStream>().expect("parses"), &mut found);
    assert!(found.iter().any(|f| f == "UnixStream"), "the scan finds nothing: {found:?}");
    for (allowed, _) in ALLOWED {
        assert!(
            tunlion_source_scan::workspace_root().join(allowed).exists(),
            "an allowed file is gone, so its entry must go too: {allowed}"
        );
    }
}
