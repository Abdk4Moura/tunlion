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

/// What asks the running daemon over the control channel: the `ctl` client
/// module, the daemon probes, the transport's own types.
const CONTROL_USE: &[&str] = &[
    "ctl",
    "daemon_running",
    "daemon_present",
    "ControlStream",
    "ControlListener",
];

/// Platform gates on a control-channel use that are about something other than
/// the channel. Anything else is a violation: the transport works on every
/// platform, so a `cfg(unix)` in front of it only takes the daemon away from
/// Windows (as `lockdown off` lost it).
const GATE_ALLOWED: &[(&str, &str)] = &[
    (
        "cli/src/l2/terminal.rs",
        "the warm shell forwards SIGWINCH as a resize; Windows has no SIGWINCH",
    ),
    (
        "cli/src/l2/ssh.rs",
        "the revive nudge belongs to the kernel overlay ssh path, which is Linux-only",
    ),
];

/// Is this `cfg(...)` group about the platform?
fn platform_cfg(g: &proc_macro2::Group) -> bool {
    let s = g.stream().to_string();
    ["unix", "windows", "target_os", "target_family"].iter().any(|k| s.contains(k))
}

fn uses_control(tokens: &[TokenTree]) -> bool {
    tokens.iter().any(|t| match t {
        TokenTree::Ident(id) => CONTROL_USE.contains(&id.to_string().as_str()),
        TokenTree::Group(g) => uses_control(&g.stream().into_iter().collect::<Vec<_>>()),
        _ => false,
    })
}

/// The tokens a gate at `from` covers: up to the end of its statement (`;`) or
/// through the first block, whichever comes first.
fn gated(tokens: &[TokenTree], from: usize) -> &[TokenTree] {
    let mut end = from;
    while end < tokens.len() {
        match &tokens[end] {
            TokenTree::Punct(p) if p.as_char() == ';' => break,
            TokenTree::Group(g) if g.delimiter() == proc_macro2::Delimiter::Brace => break,
            _ => end += 1,
        }
    }
    &tokens[from..(end + 1).min(tokens.len())]
}

fn platform_gated_control(tokens: TokenStream, found: &mut Vec<usize>) {
    let t: Vec<TokenTree> = tokens.into_iter().collect();
    for i in 0..t.len() {
        // `#[cfg(unix)] <item or statement>`
        if let (TokenTree::Punct(p), Some(TokenTree::Group(attr))) = (&t[i], t.get(i + 1)) {
            if p.as_char() == '#' && attr.delimiter() == proc_macro2::Delimiter::Bracket {
                let inner: Vec<TokenTree> = attr.stream().into_iter().collect();
                if let [TokenTree::Ident(id), TokenTree::Group(args)] = inner.as_slice() {
                    if id == "cfg" && platform_cfg(args) && uses_control(gated(&t, i + 2)) {
                        found.push(id.span().start().line);
                    }
                }
            }
        }
        // `cfg!(unix) && <expression>`
        if let (TokenTree::Ident(id), Some(TokenTree::Punct(bang)), Some(TokenTree::Group(args))) =
            (&t[i], t.get(i + 1), t.get(i + 2))
        {
            if id == "cfg" && bang.as_char() == '!' && platform_cfg(args) && uses_control(gated(&t, i + 3)) {
                found.push(id.span().start().line);
            }
        }
        if let TokenTree::Group(g) = &t[i] {
            platform_gated_control(g.stream(), found);
        }
    }
}

fn gate_violations() -> Vec<(String, Vec<usize>)> {
    let mut out = Vec::new();
    for (rel, src) in tunlion_source_scan::workspace_sources(&["cli", "crates"]) {
        if ALLOWED.iter().any(|(a, _)| *a == rel)
            || GATE_ALLOWED.iter().any(|(a, _)| *a == rel)
            || rel.starts_with("cli/src/platform/")
        {
            continue;
        }
        let Ok(stream) = src.parse::<TokenStream>() else {
            continue;
        };
        let mut found = Vec::new();
        platform_gated_control(stream, &mut found);
        if !found.is_empty() {
            out.push((rel, found));
        }
    }
    out.sort();
    out
}

/// No control-channel use sits behind a platform gate: the one transport
/// carries it on unix and Windows alike. `cli/src/platform/` is the adapter
/// and may branch.
#[test]
fn no_control_channel_use_is_gated_on_the_platform() {
    let v = gate_violations();
    assert!(
        v.is_empty(),
        "these files gate a control-channel use on the platform (file, lines); the transport \
         works on Windows too, so ask the daemon on every platform:\n{v:#?}"
    );
}

/// The gate scan finds what it should: a `cfg!(unix) &&` before a daemon
/// probe, and a `#[cfg(unix)]` block around a `ctl` call; not a gate on
/// something else.
#[test]
fn the_gate_scan_sees_a_gated_daemon_ask() {
    let scan = |src: &str| {
        let mut found = Vec::new();
        platform_gated_control(src.parse::<TokenStream>().expect("parses"), &mut found);
        found.len()
    };
    assert_eq!(scan("fn f() { let d = cfg!(unix) && crate::daemon_running(); }"), 1);
    assert_eq!(scan("fn f() { #[cfg(unix)] { if crate::ctl::daemon_present() {} } }"), 1);
    assert_eq!(scan("fn f() { #[cfg(unix)] let w = signal(); let d = crate::daemon_running(); }"), 0);
    assert_eq!(scan("fn f() { let d = crate::daemon_running(); }"), 0);
    for (allowed, _) in GATE_ALLOWED {
        assert!(
            tunlion_source_scan::workspace_root().join(allowed).exists(),
            "an allowed file is gone, so its entry must go too: {allowed}"
        );
    }
}
