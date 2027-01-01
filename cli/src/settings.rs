//! Typed, discoverable persistent settings: the backing for `tunlion set`
//! (list all), `tunlion set <key>` (read one), `tunlion set <key> <value>`
//! (write one) and `tunlion set <key> --unset` (reset one).
//!
//! Design follows the evidence on world-class CLI config surfaces (clig.dev,
//! the 12-factor CLI doc, and how git/gh/aws actually behave), chosen over the
//! Tailscale `set --flag` model after its own maintainers documented that the
//! flag model "tries to safely do a bad job" at being both declarative and
//! imperative (tailscale/tailscale#15460):
//!
//!  - `key value` is the canonical surface (git/gh/npm/aws lineage): it scales
//!    without flag explosion and stays compatible with the legacy
//!    `tunlion config <key> <value>` file (`key value` lines).
//!  - `set` is strictly imperative and PARTIAL: it touches only the key you
//!    name, never resetting anything you did not mention (the exact Tailscale
//!    bug, designed out here).
//!  - Resolution precedence is a fixed ladder, surfaced via provenance like
//!    git's `--show-origin` / aws's TYPE/LOCATION:
//!        env  >  per-peer override  >  global config  >  built-in default
//!  - Humans first, machines second: a TTY gets an aligned, colored table; a
//!    pipe gets tab-separated `key<TAB>value<TAB>scope` rows with no color and
//!    no borders; `--json` gives the complete structured view either way.
//!  - Values go to stdout, all messaging/confirmation to stderr, so
//!    `$(tunlion get drop-dir)` is exactly the value.
//!
//! Storage: global settings live in the existing `config` file (one `key value`
//! line each, so name/server/dir stay byte-compatible with the old `config`
//! command and its readers). Per-peer overrides live alongside in `peerconf`
//! (JSON: `{ "<device>": { "<key>": "<value>" } }`).

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};
use serde_json::{json, Value};

use crate::ui;

// --------------------------------------------------------------- registry --

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Bool,
    Str,
    Path,
    Enum(&'static [&'static str]),
    /// Comma-separated list; each item is validated by the setting's own
    /// parse fn (e.g. interface name, CIDR, or friendly group).
    List,
}

#[derive(Clone, Copy, PartialEq)]
pub enum ScopeKind {
    /// Global only (a single machine-wide value).
    GlobalOnly,
    /// Global default, optionally overridden per known device via `--peer`.
    GlobalOrPeer,
}

pub struct Setting {
    /// Canonical name (what the readout prints, what `--peer` keys on).
    pub key: &'static str,
    /// Accepted alternate spellings (for input + did-you-mean).
    pub aliases: &'static [&'static str],
    /// On-disk key (legacy-compatible: drop-dir stores as `dir`).
    pub store: &'static str,
    pub kind: Kind,
    /// Built-in default rendered value (some keys compute it; see `effective_default`).
    pub default: &'static str,
    pub scope: ScopeKind,
    /// Environment variable that overrides everything (highest precedence).
    pub env: Option<&'static str>,
    /// True when the running `up` daemon must restart to pick the change up.
    pub daemon: bool,
    pub help: &'static str,
}

/// What the `name` setting is, in the words `set` and its help show. It says
/// what happens: on one of the owner's devices the name others list is the
/// owner-signed one, so a change signs a rename ([`set_own_name`]).
pub(crate) const NAME_HELP: &str = "This device's name, the one other devices list it by. On one of your devices the owner signs it, so a change is a signed rename that asks for owner proof, as `tunlion devices rename laptop studio` does for another device (default: this host's name). TUNLION_NAME sets it only until the owner names this device";

const RELAY_VALS: &[&str] = &["auto", "always", "never"];
const L3_MODE_VALS: &[&str] = &["auto", "kernel", "userspace"];
const EXPLICIT_ONLY_VALS: &[&str] = &["auto", "on", "off"];
const LOCKDOWN_VALS: &[&str] = &["off", "on"];

pub fn registry() -> &'static [Setting] {
    static R: &[Setting] = &[
        Setting {
            key: "name",
            aliases: &[],
            store: "name",
            kind: Kind::Str,
            default: "",
            scope: ScopeKind::GlobalOnly,
            env: Some("TUNLION_NAME"),
            daemon: true,
            help: NAME_HELP,
        },
        Setting {
            key: "server",
            aliases: &["signaling"],
            store: "server",
            kind: Kind::Str,
            default: crate::DEFAULT_SERVER,
            scope: ScopeKind::GlobalOnly,
            env: Some("TUNLION_SERVER"),
            daemon: true,
            help: "Signaling server URL",
        },
        Setting {
            key: "drop-dir",
            aliases: &["dir"],
            store: "dir",
            kind: Kind::Path,
            default: "~/Tunlion",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "Where received files are saved",
        },
        Setting {
            key: "relay",
            aliases: &[],
            store: "relay",
            kind: Kind::Enum(RELAY_VALS),
            default: "auto",
            scope: ScopeKind::GlobalOrPeer,
            env: None,
            daemon: true,
            help: "Relay policy: auto (direct, fall back to relay), always (force TURN), never (direct-only). Per-peer: tunlion set relay never --peer dvps",
        },
        Setting {
            key: "shell-program",
            aliases: &[],
            store: "shell-program",
            kind: Kind::Str,
            default: "",
            scope: ScopeKind::GlobalOnly,
            env: Some("TUNLION_SHELL"),
            daemon: true,
            help: "Shell program for PTY sessions (e.g. \"bash -l\", \"pwsh -NoLogo\"). Args allowed. Overrides platform default.",
        },
        Setting {
            key: "prefer",
            aliases: &["via"],
            store: "prefer",
            kind: Kind::List,
            default: "",
            scope: ScopeKind::GlobalOrPeer,
            env: None,
            daemon: false,
            help: "Interfaces to prefer, in order: interface name (wl1, eth0), friendly group (wifi, ethernet), or CIDR (100.64.0.0/10). Non-preferred interfaces are still used as fallback.",
        },
        Setting {
            key: "avoid",
            aliases: &["exclude"],
            store: "interfaces",
            kind: Kind::List,
            default: "",
            scope: ScopeKind::GlobalOrPeer,
            env: None,
            daemon: false,
            help: "Deny-list (open set): interfaces or subnets never to use. Complements only/include; setting either replaces the membership config.",
        },
        Setting {
            key: "only",
            aliases: &["include"],
            store: "interfaces",
            kind: Kind::List,
            default: "",
            scope: ScopeKind::GlobalOrPeer,
            env: None,
            daemon: false,
            help: "Allow-list (closed set): only these interfaces or subnets are eligible. Complements avoid; setting either replaces the membership config.",
        },
        // Subnet routes and exit nodes are the owner's grants, signed from
        // any device (`tunlion grant phone route:192.168.1.0/24 --on studio`):
        // the router serves what a grant names it for and it is on
        // (filament_peerloop::mesh::route::served_prefixes), the receiver
        // installs what a grant gives it (decide_route). No setting adds a
        // route. Which granted exit node a device uses is its own choice.
        Setting {
            key: "exit-node",
            aliases: &["exit"],
            store: "exit-node",
            kind: Kind::Str,
            default: "granted",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "The exit node this device sends its internet traffic through: granted (the one the owner granted it, the default), none, or one of the granted devices by name.",
        },
        Setting {
            key: "route-snat",
            aliases: &["masquerade"],
            kind: Kind::Bool,
            store: "route-snat",
            // ON by default: a LAN host replying to an overlay address it has no
            // route for is the common case, and without masquerading the reply is
            // simply lost. Off is correct only when the LAN routes back to the
            // overlay, which is the rarer, deliberate setup.
            default: "on",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "Masquerade forwarded subnet traffic as this machine, so LAN hosts can reply without a route back to the overlay. Turn off only if the LAN already routes to your overlay range.",
        },
        Setting {
            key: "wireguard",
            aliases: &["wg"],
            store: "wireguard",
            kind: Kind::Bool,
            // OFF by default because it changes the DATA PLANE. The QUIC
            // datagram path is what every gate measures and what works without
            // privilege; WireGuard needs the module, the tools and
            // CAP_NET_ADMIN, and silently switching the plane a user's traffic
            // rides on is not something a default should do.
            default: "off",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "Carry overlay traffic to DIRECT peers over kernel WireGuard instead of QUIC datagrams. Linux only, needs wireguard-tools and CAP_NET_ADMIN; falls back to the QUIC path per peer when unavailable.",
        },
        Setting {
            key: "auto-extract",
            aliases: &["extract", "unzip"],
            store: "auto-extract",
            kind: Kind::Bool,
            default: "off",
            scope: ScopeKind::GlobalOrPeer,
            env: None,
            daemon: true,
            help: "Unpack received .tar/.tar.gz archives into the drop dir (off by default)",
        },
        Setting {
            key: "shell-user",
            aliases: &[],
            store: "shell-user",
            kind: Kind::Str,
            default: "",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "Accounts this machine lends to shells and exec, comma separated (default: the daemon's own account); only a root daemon can switch accounts",
        },
        Setting {
            key: "tun-addr",
            aliases: &["overlay"],
            store: "tun-addr",
            kind: Kind::Str,
            // DEFAULT-ON (2026-08-25). "auto" derives the address from the
            // overlay key, so a fresh install has an IP plane to its paired
            // devices without a second command. `tunlion up` installs the
            // one-time kernel-overlay right (macOS helper, Linux setcap + the
            // resolved polkit rule) when it is missing, so the common case is a
            // real kernel route; declining or no terminal still falls back to
            // the userspace netstack. Set to "" to turn L3 off.
            default: "auto",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "L3 overlay address as IP/PREFIX (e.g. 10.9.0.1/24), \"auto\" to derive it from your key, empty = L3 off",
        },
        Setting {
            key: "l3-mode",
            aliases: &[],
            store: "l3-mode",
            kind: Kind::Enum(L3_MODE_VALS),
            default: "auto",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "L3 backend: auto (kernel TUN when the platform and rights allow it, else userspace; up acquires the one-time right), kernel (require the TUN), userspace (zero-privilege netstack; host firewall NOT enforced, expose honored)",
        },
        Setting {
            key: "explicit-only",
            aliases: &[],
            store: "explicit-only",
            kind: Kind::Enum(EXPLICIT_ONLY_VALS),
            // auto: on for an owner device (the one holding the owner key),
            // off for the rest of the fleet.
            default: "auto",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "Over the overlay, reach only the ports this device shares with `tunlion expose`: on, off, or auto (on for a primary device). Off lets your fleet's devices reach anything listening here; paired devices outside the fleet always reach only shared ports.",
        },
        Setting {
            key: "lockdown",
            aliases: &[],
            store: "lockdown",
            kind: Kind::Enum(LOCKDOWN_VALS),
            default: "off",
            // This device only, set at this device: no --peer form, and
            // nothing received from another device writes it.
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "Lockdown: on refuses every remote shell, command, folder, sync and forward to this device, whatever is granted; files can still be sent here. It can be turned off only on this device.",
        },
        Setting {
            key: "warm-peers",
            aliases: &[],
            store: "warm-peers",
            kind: Kind::List,
            default: "",
            scope: ScopeKind::GlobalOnly,
            env: Some("TUNLION_WARM_PEERS"),
            daemon: true,
            help: "Peers to keep connected (comma-separated names). These stay warm for instant ssh/ping. Recently-used peers are also kept warm automatically (last 5).",
        },
        Setting {
            key: "warm-max",
            aliases: &[],
            store: "warm-max",
            kind: Kind::Str,
            default: "12",
            scope: ScopeKind::GlobalOnly,
            env: Some("TUNLION_WARM_MAX"),
            daemon: true,
            help: "Keep at most this many online peers warm (most recently used win). Others stay discoverable via signaling and connect on demand.",
        },
        Setting {
            key: "auto-proxy",
            aliases: &[],
            store: "auto-proxy",
            kind: Kind::Bool,
            default: "on",
            scope: ScopeKind::GlobalOnly,
            env: Some("TUNLION_AUTO_PROXY"),
            daemon: true,
            help: "When kernel TUN is unavailable, auto-start a SOCKS5 proxy on 127.0.0.1:1080 so native tools reach devices by name. It requires a username/password (the password is in proxy.token in the config dir, owner-only). Turn off with `tunlion set auto-proxy off`.",
        },
        Setting {
            key: "verbosity",
            aliases: &[],
            store: "verbosity",
            kind: Kind::Str,
            default: "info",
            scope: ScopeKind::GlobalOnly,
            env: Some("TUNLION_LOG"),
            daemon: false,
            help: "Default verbosity level: quiet (errors only), info (progress + results), debug (-v equivalent, route/tunnel), trace (-vv equivalent, ICE/per-frame). CLI flags override.",
        },
        // Local discovery (docs/protocol/local-discovery.md). `lan` is a
        // member of the transport set the carriers design names; `auto` is
        // every transport. Only `lan` membership is acted on today, so a pinned
        // list must keep `direct` and `relay` (the `relay` setting still
        // governs relay); the validator says so instead of accepting a list it
        // would not honour.
        Setting {
            key: "network.transports",
            aliases: &["transports"],
            store: "network.transports",
            kind: Kind::List,
            default: "auto",
            scope: ScopeKind::GlobalOnly,
            env: Some("TUNLION_TRANSPORTS"),
            daemon: true,
            help: "Which transports to use: auto (all), or a list of lan, direct, relay. Leave out lan to turn off local discovery (no beacons, no listener, no dialing remembered addresses): tunlion set network.transports direct,relay",
        },
        Setting {
            key: "network.lan-skip",
            aliases: &["lan-skip"],
            store: "network.lan-skip",
            kind: Kind::List,
            default: "",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "Interfaces where local discovery stays silent (no beacons, no probes, no replies): interface names or CIDRs, e.g. eth1,10.20.0.0/16. Remembered addresses of paired devices are still dialed.",
        },
        // Privacy. Telemetry is on unless turned off, like the Google STUN
        // default (owner decision 2027-01-01). This `default` is the one
        // place that decides it: setup's question (`default_on`), the daemon
        // (diag::telemetry_opted_in), `get`, doctor and the desktop app's
        // Settings all read it. Nothing leaves the machine while it is off
        // (diag::beacon_allowed).
        Setting {
            key: "telemetry",
            aliases: &[],
            store: "telemetry",
            kind: Kind::Bool,
            default: "on",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: false,
            help: "Send connection diagnostics (timings and failure reasons only, no names or contents) to the signaling server to help fix failures. On unless you turn it off.",
        },
        // The STUN servers asked to find direct paths. The owner's list is the
        // only source: the signaling server's advertised STUN is ignored
        // (filament_transport::net::ice_with_stun). `none` is the empty list.
        Setting {
            key: "stun",
            aliases: &[],
            store: "stun",
            kind: Kind::List,
            default: filament_transport::net::DEFAULT_STUN,
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: false,
            help: "STUN servers that find direct paths; each sees this device's public IP. Add one: tunlion set stun +stun:host:port. Remove one: tunlion set stun -- -stun:host:port. None: tunlion set stun none (devices still connect through the relay).",
        },
        // One UDP port for every direct connection of this device
        // (filament_transport::direct::port decides it, the daemon's direct
        // listener binds it), so a firewalled host opens exactly one port.
        Setting {
            key: filament_transport::direct::port::SETTING,
            aliases: &[],
            store: filament_transport::direct::port::SETTING,
            kind: Kind::Str,
            default: "auto",
            scope: ScopeKind::GlobalOnly,
            env: None,
            daemon: true,
            help: "The UDP port direct connections use on this device: auto (47822) or a port from 1 to 65535. On a firewalled host, allow incoming UDP on it in the firewall. Takes effect when the daemon restarts; if another program holds it, the daemon uses a random port and doctor says so.",
        },
        Setting {
            key: "gate.settle_ms",
            aliases: &[],
            store: "gate_settle_ms",
            kind: Kind::Str,
            default: "2000",
            scope: ScopeKind::GlobalOnly,
            env: Some("TUNLION_GATE_SETTLE_MS"),
            daemon: false,
            help: "How long a shell-class open waits for identity proof before denying (ms); clamped to 5000 max, garbage means default.",
        },
    ];
    R
}

/// Resolve a key (canonical or alias) to its `Setting`.
pub fn find(name: &str) -> Option<&'static Setting> {
    let n = name.trim();
    registry()
        .iter()
        .find(|s| s.key == n || s.aliases.contains(&n))
}

/// Closest known key name (canonical or alias) within edit-distance 2.
pub fn did_you_mean(name: &str) -> Option<&'static str> {
    let mut best: Option<(&'static str, usize)> = None;
    for s in registry() {
        for cand in std::iter::once(s.key).chain(s.aliases.iter().copied()) {
            let d = levenshtein(name, cand);
            if d <= 2 && best.map(|(_, bd)| d < bd).unwrap_or(true) {
                best = Some((s.key, d)); // suggest the canonical name
            }
        }
    }
    best.map(|(k, _)| k)
}

pub(crate) fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

// ------------------------------------------------------------------ store --

pub(crate) fn config_dir() -> PathBuf {
    crate::platform::Paths::config_dir()
}

fn global_path() -> PathBuf {
    config_dir().join("config")
}

fn peer_path() -> PathBuf {
    config_dir().join("peerconf")
}

fn global_get(store: &str) -> Option<String> {
    global_get_at(&config_dir(), store)
}

/// A settings file through the one reader of state files: in the daemon it
/// is read once and served from memory until a change event (its own write,
/// or another process's seen by the watcher), not read again on every ask
/// (20 warm execs read `config` 611 times on one member).
fn read_settings_file(path: &Path) -> Option<String> {
    let bytes = filament_peerloop::recv::store::read_state_shared(path).ok()?;
    String::from_utf8(bytes.as_ref().clone()).ok()
}

fn global_get_at(root: &Path, store: &str) -> Option<String> {
    read_settings_file(&root.join("config"))?.lines().find_map(|l| {
        let (k, v) = l.split_once(char::is_whitespace)?;
        (k == store && !v.trim().is_empty()).then(|| v.trim().to_string())
    })
}

fn global_put(store: &str, value: &str) -> Result<()> {
    let p = global_path();
    crate::state_files::before_write(&p)?;
    let mut lines: Vec<String> = std::fs::read_to_string(&p)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.split_whitespace().next() != Some(store))
        .map(|l| l.to_string())
        .collect();
    lines.push(format!("{store} {value}"));
    // Route through SecretFile rather than hand-rolling the temp-and-rename.
    // The comment this replaces claimed parity with the devices.json fix and did
    // not have it: this used a FIXED temp name (`config.tmp`, no pid) and never
    // fsynced, where SecretFile::write_raw suffixes the pid, fsyncs the file and
    // then the parent directory. The fixed name is what made
    // the (since removed) ssh.cert_ttl test fail on Windows and only on Windows,
    // at its SECOND `set` -- the first rename has no destination to replace, the
    // second does, and on Windows a rename onto an existing path fails outright
    // if anything still holds a handle to it (#349). Same write, one
    // implementation, and the hardened one.
    let written = crate::platform::SecretFile::write_str(&p, &(lines.join("\n") + "\n"));
    filament_peerloop::recv::store::state_changed(&p);
    written?;
    Ok(())
}

fn global_remove(store: &str) -> Result<bool> {
    let p = global_path();
    let Ok(raw) = std::fs::read_to_string(&p) else { return Ok(false) };
    let kept: Vec<&str> = raw
        .lines()
        .filter(|l| l.split_whitespace().next() != Some(store))
        .collect();
    let removed = kept.len() != raw.lines().count();
    if removed {
        crate::state_files::before_write(&p)?;
        let written = if kept.iter().all(|l| l.trim().is_empty()) {
            // An empty `config` reads as a truncation (state_files), so the
            // last key going removes the file instead of leaving it empty.
            std::fs::remove_file(&p).map_err(anyhow::Error::from)
        } else {
            crate::platform::SecretFile::write_str(&p, &(kept.join("\n") + "\n")).map_err(anyhow::Error::from)
        };
        filament_peerloop::recv::store::state_changed(&p);
        written?;
    }
    Ok(removed)
}

fn peer_load() -> serde_json::Map<String, Value> {
    peer_load_at(&config_dir())
}

fn peer_load_at(root: &Path) -> serde_json::Map<String, Value> {
    read_settings_file(&root.join("peerconf"))
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn peer_save(m: &serde_json::Map<String, Value>) -> Result<()> {
    crate::state_files::before_write(&peer_path())?;
    let written = crate::platform::SecretFile::write_str(&peer_path(), &serde_json::to_string_pretty(&Value::Object(m.clone()))?);
    filament_peerloop::recv::store::state_changed(&peer_path());
    written?;
    Ok(())
}

fn peer_get(device: &str, store: &str) -> Option<String> {
    peer_get_at(&config_dir(), device, store)
}

fn peer_get_at(root: &Path, device: &str, store: &str) -> Option<String> {
    peer_load_at(root)
        .get(device)?
        .get(store)?
        .as_str()
        .map(|s| s.to_string())
}

// ------------------------------------------------------------- resolution --

#[derive(Clone)]
pub enum Origin {
    Env(&'static str),
    Peer(String),
    Global,
    Default,
    /// This device's name as the owner signed it: not stored here.
    Signed,
}

impl Origin {
    pub(crate) fn label(&self) -> String {
        match self {
            Origin::Env(v) => format!("env:{v}"),
            Origin::Peer(d) => format!("peer:{d}"),
            Origin::Global => "config".into(),
            Origin::Default => "default".into(),
            Origin::Signed => "owner-signed".into(),
        }
    }
}

pub(crate) fn effective_default(s: &Setting) -> String {
    match s.key {
        "name" => crate::default_display_name(),
        "drop-dir" => crate::default_drop_dir().display().to_string(),
        _ => s.default.to_string(),
    }
}

/// Resolve the effective value of a setting and where it came from.
/// `peer` is consulted only for `GlobalOrPeer` settings.
pub fn resolve(s: &Setting, peer: Option<&str>) -> (String, Origin) {
    // This device's name is the one maker's (`display_name`): once the owner
    // signed one, that is the name, whatever is stored here.
    // A store that does not answer leaves the stored name, which is the last
    // signed name this device read (`signed_name_read` keeps it in step).
    if s.key == "name" {
        if let crate::SignedName::Named(signed) = crate::own_signed_name() {
            return (signed, Origin::Signed);
        }
    }
    resolve_at(&config_dir(), s, peer)
}

fn resolve_at(root: &Path, s: &Setting, peer: Option<&str>) -> (String, Origin) {
    if let Some(ev) = s.env {
        if let Ok(v) = std::env::var(ev) {
            if !v.is_empty() {
                return (v, Origin::Env(ev));
            }
        }
    }
    if let Some(p) = peer {
        if s.scope == ScopeKind::GlobalOrPeer {
            if let Some(v) = peer_get_at(root, p, s.store) {
                return (decode_membership(s, v), Origin::Peer(p.to_string()));
            }
        }
    }
    if let Some(v) = global_get_at(root, s.store) {
        return (decode_membership(s, v), Origin::Global);
    }
    (effective_default(s), Origin::Default)
}

/// Decode the shared "interfaces" store or "prefer" store (JSON) into the
/// view appropriate for the requested key.
fn decode_store_value(s: &Setting, raw: String) -> String {
    if s.store == "interfaces" {
        if let Ok(obj) = serde_json::from_str::<Value>(&raw) {
            let mode = obj["m"].as_str().unwrap_or("");
            let items = obj["i"].as_str().unwrap_or("");
            let want_mode = match s.key {
                "avoid" | "exclude" => "avoid",
                "only" | "include" => "only",
                _ => "avoid",
            };
            if mode == want_mode { return items.to_string(); }
        }
        return String::new();
    }
    if s.store == "prefer" {
        if let Ok(obj) = serde_json::from_str::<Value>(&raw) {
            if let Some(order) = obj["o"].as_str() {
                return order.to_string();
            }
        }
    }
    raw
}

fn decode_membership(s: &Setting, raw: String) -> String {
    decode_store_value(s, raw)
}

// -- typed convenience for behavioral consumers (up/recv/relay wiring) ------

/// Effective boolean for a Bool key, peer-aware (peer override > global > default).
pub fn get_bool(key: &str, peer: Option<&str>) -> bool {
    let Some(s) = find(key) else { return false };
    truthy(&resolve(s, peer).0)
}

/// Effective string for a key, or None when it resolves to the empty default.
/// Read the prefer strength (soft|hard) from the raw store, or "soft" if unset.
pub fn prefer_strength(peer: Option<&str>) -> &'static str {
    let raw = if let Some(p) = peer {
        peer_get(p, "prefer").unwrap_or_default()
    } else {
        global_get("prefer").unwrap_or_default()
    };
    if let Ok(obj) = serde_json::from_str::<Value>(&raw) {
        if obj["s"].as_str() == Some("hard") {
            return "hard";
        }
    }
    "soft"
}

/// Read the RAW store value (no decode) for the interfaces membership config.
/// Returns the JSON string or empty so the filter can parse mode+items directly.
/// `root` is the explicit engine root; there is no ambient-root variant here.
pub(crate) fn raw_membership_at(root: &Path, peer: Option<&str>) -> String {
    if let Some(p) = peer {
        if let Some(v) = peer_get_at(root, p, "interfaces") {
            return v;
        }
    }
    global_get_at(root, "interfaces").unwrap_or_default()
}

/// Effective string for a key, or None when it resolves to the empty default.
/// Whether this device is in lockdown (`tunlion set lockdown on`), read the
/// way the gates read it.
pub(crate) fn lockdown_on() -> bool {
    let file = global_path();
    filament_peerloop::access_gate::read_lockdown_file(&file).0
        || filament_peerloop::access_gate::latch_path_for(&file).exists()
}

/// Write "lockdown off" to the settings file: only after the owner's approval
/// was verified (lockdown_off::approve_here).
pub(crate) fn write_lockdown_off() -> Result<()> {
    global_put("lockdown", "off")
}

/// Why this device's lockdown setting cannot be trusted (an unreadable
/// settings file, a value other than on or off), or `None`. Lockdown then
/// counts as off, and `status` says so.
pub(crate) fn lockdown_problem() -> Option<String> {
    filament_peerloop::access_gate::read_lockdown_file(&global_path()).1
}

/// The settings file every `tunlion set` key lives in.
pub(crate) fn global_config_file() -> PathBuf {
    global_path()
}

/// The refusal for turning lockdown off from a served shell or exec: only
/// someone at the device turns it off. `None` for any other change. Pure.
pub(crate) fn lockdown_off_refusal(key: &str, turning_off: bool, remote: bool) -> Option<&'static str> {
    (key == "lockdown" && turning_off && remote).then_some(LOCKDOWN_REMOTE_OFF)
}

pub(crate) const LOCKDOWN_REMOTE_OFF: &str =
    "refused: lockdown is turned off only by someone at this device, never from a remote session";

/// What `set lockdown on` says when the daemon answered with sessions still
/// closing: how many, and that they end within seconds. Pure.
pub(crate) fn lockdown_left_line(sent: Option<&str>, left: u64) -> Option<String> {
    (sent == Some("on") && left > 0).then(|| {
        let s = if left == 1 { "" } else { "s" };
        format!("{left} served session{s} had not finished closing when the daemon answered; they end within seconds.")
    })
}

/// After `set lockdown on`: temporary access served outside the daemon (a
/// foreground `pair`) is told by nobody, and ends when it next reads the
/// settings file.
fn lockdown_outside_note(key: &str, value: &str, color: bool) {
    if key == "lockdown" && value == "on" {
        ui::say(&format!(
            "  {}",
            ui::paint_when(color, ui::Tone::Dim, "Temporary sessions served outside the daemon end within about a second.")
        ));
    }
}

/// Whether this process runs in a shell or exec served to another device.
fn in_remote_session() -> bool {
    std::env::var_os(filament_peerloop::shell::user_env::REMOTE_SESSION_ENV).is_some()
}

pub fn get_str(key: &str, peer: Option<&str>) -> Option<String> {
    get_str_at(&config_dir(), key, peer)
}

pub(crate) fn get_str_at(root: &Path, key: &str, peer: Option<&str>) -> Option<String> {
    let s = find(key)?;
    let (v, origin) = resolve_at(root, s, peer);
    match origin {
        Origin::Default if v.is_empty() => None,
        _ => Some(v),
    }
}


fn truthy(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "yes" | "1")
}

// ------------------------------------------------------ validate / canon --

/// Canonicalize + validate a raw input value for a setting; returns the form
/// to persist, or a human error explaining what was expected.
fn canonicalize(s: &Setting, raw: &str) -> Result<String> {
    let raw = raw.trim();
    match s.kind {
        Kind::Bool => match raw.to_ascii_lowercase().as_str() {
            "on" | "true" | "yes" | "1" => Ok("on".into()),
            "off" | "false" | "no" | "0" => Ok("off".into()),
            _ => bail!("'{}' expects on/off (also true/false, yes/no, 1/0)", s.key),
        },
        Kind::Enum(vals) => {
            let lc = raw.to_ascii_lowercase();
            if vals.contains(&lc.as_str()) {
                Ok(lc)
            } else {
                bail!("'{}' expects one of: {}", s.key, vals.join(", "))
            }
        }
        Kind::Path => {
            if raw.is_empty() {
                bail!("'{}' needs a path", s.key);
            }
            let expanded = expand_tilde(raw);
            // Validate writability without surprising side effects: the dir
            // itself, or its nearest existing ancestor, must be writable.
            let probe = if expanded.exists() {
                expanded.clone()
            } else {
                expanded
                    .ancestors()
                    .find(|a| a.exists())
                    .map(|a| a.to_path_buf())
                    .unwrap_or_else(|| PathBuf::from("/"))
            };
            let writable = std::fs::metadata(&probe)
                .map(|m| !m.permissions().readonly())
                .unwrap_or(false);
            if !writable {
                bail!("{} is not writable (or its parent does not exist)", probe.display());
            }
            // Stored absolute: a relative value is resolved against the
            // directory `set` ran in, never left for the daemon's own working
            // directory to reinterpret. `~/` stays as given (portable, and
            // already anchored at the home directory).
            if raw.starts_with("~/") || Path::new(raw).is_absolute() {
                Ok(raw.to_string())
            } else {
                Ok(crate::identity_flow::absolute_path(Path::new(raw))?.display().to_string())
            }
        }
        Kind::Str if s.key == "shell-user" => validate_lend(raw),
        Kind::Str if s.key == filament_transport::direct::port::SETTING => validate_direct_port(raw),
        Kind::Str => {
            check_text(s.key, raw)?;
            Ok(raw.to_string())
        }
        Kind::List if s.key == "network.transports" => validate_transports(raw),
        Kind::List if s.key == "stun" => validate_stun(raw),
        Kind::List => {
            // An EMPTY list is how a list setting is cleared (`set avoid ''`),
            // not an error.
            Ok(raw.to_string())
        }
    }
}

/// The STUN list, canonical: each item a `stun:`/`stuns:` URL with a host
/// (a bare `host:port` gets `stun:`), no repeats, joined by commas. Empty or
/// `none` is the empty list, stored as `none` (an empty stored value reads as
/// unset, which would bring the default back). Pure.
pub(crate) fn validate_stun(raw: &str) -> Result<String> {
    let mut out: Vec<String> = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        if item.eq_ignore_ascii_case(filament_transport::net::STUN_NONE) {
            continue;
        }
        let lower = item.to_ascii_lowercase();
        let url = if lower.starts_with("stun:") || lower.starts_with("stuns:") { item.to_string() } else { format!("stun:{item}") };
        let rest = url.split_once(':').map(|(_, r)| r).unwrap_or_default();
        let host = rest.split('?').next().unwrap_or_default();
        if host.is_empty() || host.starts_with(['+', '-']) || host.contains('/') || host.contains(char::is_whitespace) || lower.starts_with("turn") {
            bail!("'{item}' is not a STUN server; stun takes URLs like stun:stun.example.net:3478");
        }
        if !out.contains(&url) {
            out.push(url);
        }
    }
    Ok(if out.is_empty() { filament_transport::net::STUN_NONE.to_string() } else { out.join(",") })
}

/// A `+item` or `-item` value adds to or removes from a list setting's
/// current value instead of replacing it; any other value is the whole new
/// value. Items are comma separated after the sign. A value that starts with
/// a dash comes after `--` on the command line (`set stun -- -stun:h:p`), as
/// every dash value already does; the app's argv always puts it there. `none` (the STUN list's
/// empty word) counts as no items. Pure.
pub(crate) fn list_edit(kind: Kind, current: &str, raw: &str) -> Result<String> {
    let raw = raw.trim();
    let (add, rest) = match raw.chars().next() {
        Some('+') => (true, &raw[1..]),
        Some('-') => (false, &raw[1..]),
        _ => return Ok(raw.to_string()),
    };
    if kind != Kind::List {
        bail!("'{raw}': a leading + or - adds to or removes from a list setting; this one takes a single value");
    }
    let items: Vec<&str> = rest.split(',').map(str::trim).filter(|i| !i.is_empty()).collect();
    if items.is_empty() {
        bail!("nothing to {} after the {}", if add { "add" } else { "remove" }, if add { "+" } else { "-" });
    }
    let mut list: Vec<String> = current
        .split(',')
        .map(str::trim)
        .filter(|i| !i.is_empty() && !i.eq_ignore_ascii_case(filament_transport::net::STUN_NONE))
        .map(str::to_string)
        .collect();
    for item in items {
        let at = list.iter().position(|x| x == item || x.strip_prefix("stun:") == Some(item));
        match (add, at) {
            (true, None) => list.push(item.to_string()),
            (true, Some(_)) => {}
            (false, Some(i)) => {
                list.remove(i);
            }
            (false, None) => bail!("'{item}' is not in the list (now: {})", if list.is_empty() { "empty".to_string() } else { list.join(",") }),
        }
    }
    Ok(list.join(","))
}

/// The whole value a `set` writes: a list edit applied to this scope's
/// current value, or the value as given.
fn full_value(s: &Setting, peer: Option<&str>, raw: &str) -> Result<String> {
    list_edit(s.kind, &resolve(s, peer).0, raw)
}

// ------------------------------------------------------- setup's questions --

/// Setup's telemetry question. Its default is the setting's (`default_on`),
/// so the bracket says [Y/n]; a test holds the two together.
pub(crate) const TELEMETRY_PROMPT: &str =
    "  Send connection diagnostics to help fix failures? Timings and failure reasons only, no names or contents. [Y/n] ";
/// Setup's STUN question. Default yes.
pub(crate) const STUN_PROMPT: &str = "  Use Google's public STUN server (stun.l.google.com) to find direct paths? Google sees this device's public IP when it connects. [Y/n] ";

/// Whether a bool setting is on when it was never set: its registry
/// default, read, never restated. Setup's yes/no default for a bool
/// setting comes from here.
pub(crate) fn default_on(key: &str) -> bool {
    find(key).is_some_and(|s| truthy(&effective_default(s)))
}

/// A yes/no answer: empty or anything unrecognised takes the default. Pure.
pub(crate) fn yes_no_answer(answer: &str, default_yes: bool) -> bool {
    match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => true,
        "n" | "no" => false,
        _ => default_yes,
    }
}

/// What setup writes for each answer: telemetry on or off; the Google STUN
/// list kept, or the empty list. Pure.
pub(crate) fn privacy_values(telemetry: bool, google_stun: bool) -> [(&'static str, &'static str); 2] {
    [
        ("telemetry", if telemetry { "on" } else { "off" }),
        ("stun", if google_stun { filament_transport::net::DEFAULT_STUN } else { filament_transport::net::STUN_NONE }),
    ]
}

/// Setup's two privacy questions, each asked once: a setting already in the
/// config file is the earlier answer and is not asked again. Without a
/// terminal nothing is asked and the defaults stand (telemetry on, Google
/// STUN on).
pub(crate) fn ask_privacy_once(interactive: bool) -> Result<()> {
    if !interactive {
        return Ok(());
    }
    let asked = |key: &str| global_get(find(key).map(|s| s.store).unwrap_or(key)).is_some();
    let telemetry = if asked("telemetry") {
        None
    } else {
        Some(yes_no_answer(&crate::prompt_line(TELEMETRY_PROMPT).unwrap_or_default(), default_on("telemetry")))
    };
    let stun = if asked("stun") { None } else { Some(yes_no_answer(&crate::prompt_line(STUN_PROMPT).unwrap_or_default(), true)) };
    let [t, g] = privacy_values(telemetry.unwrap_or_else(|| default_on("telemetry")), stun.unwrap_or(true));
    if telemetry.is_some() {
        set(t.0, t.1, None)?;
    }
    if stun.is_some() {
        set(g.0, g.1, None)?;
    }
    Ok(())
}

/// The accounts a machine lends (`shell-user`), canonical: each a possible
/// account name, no repeats, joined by commas. Empty clears it (the daemon's
/// own account). A name that an option parser or a path could read is refused
/// here, not only at the door. Pure.
pub(crate) fn validate_lend(raw: &str) -> Result<String> {
    let mut out: Vec<&str> = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        if !tunlion_objects::account_name_ok(item) {
            bail!("'{item}' is not a possible account name; shell-user takes account names like builder,root");
        }
        if !out.contains(&item) {
            out.push(item);
        }
    }
    Ok(out.join(","))
}

/// The direct port, canonical: `auto`, or the port as a plain number. The
/// refusal is the one `direct::port::parse_setting` gives. Pure.
pub(crate) fn validate_direct_port(raw: &str) -> Result<String> {
    match filament_transport::direct::port::parse_setting(raw) {
        Ok(Some(p)) => Ok(p.to_string()),
        Ok(None) => Ok("auto".to_string()),
        Err(e) => bail!("{e}"),
    }
}

/// `auto`, or a list of known transports that keeps `direct` and `relay`
/// (only `lan` membership is enforced so far; see the registry entry).
pub(crate) fn validate_transports(raw: &str) -> Result<String> {
    const KNOWN: &[&str] = &["lan", "direct", "relay"];
    let v = raw.trim().to_ascii_lowercase();
    if v.is_empty() || v == "auto" {
        return Ok("auto".to_string());
    }
    let items: Vec<&str> = v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    for i in &items {
        if !KNOWN.contains(i) {
            bail!("unknown transport '{i}': use auto, or a list of lan, direct, relay");
        }
    }
    for need in ["direct", "relay"] {
        if !items.contains(&need) {
            bail!("leaving out {need} is not supported yet: only lan can be turned off here (use `tunlion set relay never` to avoid the relay)");
        }
    }
    Ok(items.join(","))
}

/// The text settings whose readers only understand one shape. Each check is
/// the reader's own grammar, so `set` refuses what the reader would silently
/// replace with its default.
fn check_text(key: &str, raw: &str) -> Result<()> {
    match key {
        "server" if !(raw.starts_with("http://") || raw.starts_with("https://")) => {
            bail!("server must be an http(s) URL, e.g. https://api.example.com")
        }
        "warm-max" | "gate.settle_ms" if !raw.parse::<u64>().is_ok_and(|n| n > 0) => {
            bail!("'{key}' expects a whole number above 0")
        }
        // The words ui.rs reads; anything else silently meant `info`.
        "verbosity" if !VERBOSITY_WORDS.contains(&raw.to_ascii_lowercase().as_str()) => {
            bail!("'verbosity' expects one of: quiet, info, debug, trace")
        }
        "tun-addr" if !(raw.is_empty() || raw == "auto" || is_cidr(raw)) => {
            bail!("tun-addr expects IP/PREFIX (e.g. 10.9.0.1/24), auto, or empty for L3 off")
        }
        _ => {}
    }
    Ok(())
}

/// Every spelling `ui.rs` maps to a level. The first four are the ones to offer.
pub(crate) const VERBOSITY_WORDS: &[&str] = &["quiet", "info", "debug", "trace", "critical", "crit", "q", "v", "vv"];

fn is_cidr(raw: &str) -> bool {
    let Some((ip, prefix)) = raw.split_once('/') else { return false };
    let Ok(ip) = ip.parse::<std::net::IpAddr>() else { return false };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    prefix.parse::<u8>().is_ok_and(|p| p <= max)
}

/// Validate and canonicalize a value exactly as `tunlion set <key> <value>`
/// would, without writing it. The interactive menu checks input through this.
pub(crate) fn validate(s: &Setting, raw: &str) -> Result<String> {
    canonicalize(s, raw)
}

/// Devices that hold their own value for this setting, sorted.
pub(crate) fn overrides_of(s: &Setting) -> Vec<String> {
    let mut out: Vec<String> =
        peer_overrides(&peer_load()).into_iter().filter(|(_, ps, _)| ps.key == s.key).map(|(d, _, _)| d).collect();
    out.sort();
    out.dedup();
    out
}

fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        // #184: route through Paths::home_dir() (USERPROFILE on Windows);
        // a bare HOME read is unset on Windows and leaves the literal "~".
        let home = crate::platform::Paths::home_dir();
        if home != Path::new(".") {
            return home.join(rest);
        }
    }
    PathBuf::from(p)
}

// ------------------------------------------------------------- mutations --

pub struct Change {
    pub key: &'static str,
    pub old: String,
    pub new: String,
    pub scope: String, // "global" or "peer:<device>"
    pub daemon: bool,
}

fn require_peer_known(device: &crate::device_names::DeviceAddr) -> Result<()> {
    if crate::device_names::pairing_key_for(device.address_form()).is_some() {
        Ok(())
    } else {
        bail!("no device named '{device}' (see `tunlion devices`)", device = device.shown())
    }
}

/// The ONE encoder from a canonical value to what a key's store holds.
///
/// avoid/only share the "interfaces" store as `{"m": mode, "i": items}`, and
/// prefer is `{"o": order, "s": "soft"|"hard"}`; those JSON forms are the only
/// ones the transport's candidate filter parses (`parse_membership` in
/// filament-transport's direct.rs). Every writer goes through here. Before it
/// existed, `set` stored the raw CSV, the flag path built the JSON and then
/// threw it away (it was only ever printed by --dry-run), and the interactive
/// picker stored raw CSV too, so `set avoid wl1` was accepted, echoed, and
/// ignored by every connection.
fn encode_for_store(s: &Setting, canonical: &str, hard: bool) -> String {
    match s.store {
        "interfaces" => {
            let mode = match s.key {
                "only" => "only",
                _ => "avoid",
            };
            json!({"m": mode, "i": canonical}).to_string()
        }
        "prefer" => {
            let strength = if hard { "hard" } else { "soft" };
            json!({"o": canonical, "s": strength}).to_string()
        }
        _ => canonical.to_string(),
    }
}

/// Set one key (strictly imperative + partial: only this key changes).
pub fn set(key: &str, value: &str, peer: Option<&str>) -> Result<Change> {
    set_with(key, value, peer, false)
}

/// `explicit-only` lives in the access store's local state, where the gates
/// read it (`auto`: none, so an owner device's default decides). With no
/// store there is nothing to write: the device has no gates yet.
fn explicit_only_to_store(value: &str) -> Result<()> {
    use filament_peerloop::access_store::PersistentAccessStore;
    let dir = config_dir();
    if !PersistentAccessStore::has_files(&dir) {
        return Ok(());
    }
    let want = match value {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    };
    crate::owner_proof::set_explicit_only_in_store(&dir, want)
}

/// `set`, with the prefer strength (`--hard`) that only `prefer` stores.
pub fn set_with(key: &str, value: &str, peer: Option<&str>, hard: bool) -> Result<Change> {
    let s = lookup(key)?;
    if let Some(p) = peer {
        if s.scope == ScopeKind::GlobalOnly {
            bail!("'{}' is global-only; drop --peer", s.key);
        }
        require_peer_known(&crate::device_names::DeviceAddr::new(p))?;
    }
    let value = &full_value(s, peer, value)?;
    let new = canonicalize(s, value)?;
    if let Some(no) = lockdown_off_refusal(s.key, new == "off", in_remote_session()) {
        bail!("{no}");
    }
    if s.key == "lockdown" && new == "on" {
        // The latch keeps lockdown on whatever the file later says, until the
        // owner approves turning it off.
        filament_peerloop::access_gate::record_lockdown_on(&global_path());
    }
    if s.key == "explicit-only" {
        explicit_only_to_store(&new)?;
    }
    let stored = encode_for_store(s, &new, hard);
    let scope_str = peer.map(|p| format!("peer:{p}")).unwrap_or_else(|| "global".into());
    let old = resolve(s, peer).0;
    match peer {
        Some(p) => {
            let mut m = peer_load();
            let entry = m.entry(p.to_string()).or_insert_with(|| json!({}));
            if let Some(obj) = entry.as_object_mut() {
                obj.insert(s.store.to_string(), json!(stored));
            }
            peer_save(&m)?;
        }
        None => global_put(s.store, &stored)?,
    }
    // The inbox a person names exists from the moment it is set, as the one
    // setup records does: a send that lands before the daemon restarts
    // never finds it missing.
    if s.key == "drop-dir" {
        let dir = expand_tilde(&new);
        crate::platform::create_inbox_dir(&dir).with_context(|| format!("create the inbox {}", dir.display()))?;
    }
    Ok(Change { key: s.key, old, new, scope: scope_str, daemon: s.daemon })
}

/// Remove an override (revert to the next layer down: global, then default).
pub fn unset(key: &str, peer: Option<&str>) -> Result<Change> {
    let s = lookup(key)?;
    if peer.is_some() && s.scope == ScopeKind::GlobalOnly {
        bail!("'{}' is global-only; drop --peer", s.key);
    }
    if let Some(no) = lockdown_off_refusal(s.key, true, in_remote_session()) {
        bail!("{no}");
    }
    let before = resolve(s, peer).0;
    let scope_str = peer.map(|p| format!("peer:{p}")).unwrap_or_else(|| "global".into());
    match peer {
        Some(p) => {
            let mut m = peer_load();
            if let Some(obj) = m.get_mut(p).and_then(|e| e.as_object_mut()) {
                obj.remove(s.store);
                if obj.is_empty() {
                    m.remove(p);
                }
            }
            peer_save(&m)?;
        }
        None => {
            global_remove(s.store)?;
        }
    }
    let after = resolve(s, peer).0;
    Ok(Change { key: s.key, old: before, new: after, scope: scope_str, daemon: s.daemon })
}

fn lookup(key: &str) -> Result<&'static Setting> {
    find(key).ok_or_else(|| match did_you_mean(key) {
        Some(s) => anyhow::anyhow!("unknown key '{key}' - did you mean '{s}'? (`tunlion set` lists all)"),
        None => anyhow::anyhow!("unknown key '{key}' (`tunlion set` lists all keys)"),
    })
}

// ----------------------------------------------------------- CLI handlers --

/// Read one value: `tunlion set <key> [--json] [--peer <d>]` when not at a terminal.
pub fn run_get(
    key: &str,
    peer: Option<&str>,
    show_origin: bool,
    default: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let s = lookup(key)?;
    if peer.is_some() && s.scope == ScopeKind::GlobalOnly {
        bail!("'{}' is global-only; drop --peer", s.key);
    }
    let (mut value, origin) = resolve(s, peer);
    if value.is_empty() {
        if let Some(d) = default {
            value = d.to_string();
        } else if !json_out {
            // Empty effective value → exit 1 with nothing on stdout, like
            // `git config <key>`. JSON still answers (with an empty value).
            return Err(crate::exit_codes::exit_with(1));
        }
    }
    if json_out {
        println!(
            "{}",
            json!({ "key": s.key, "value": value, "origin": origin.label(), "default": effective_default(s), "help": s.help })
        );
    } else if show_origin {
        let color = ui::stdout_color();
        println!(
            "{}  {}",
            value,
            ui::paint_when(color, ui::Tone::Dim, &format!("({})", origin.label()))
        );
    } else {
        // Bare value: $(tunlion get drop-dir) is exactly the value.
        println!("{value}");
    }
    Ok(())
}

/// Tell a running daemon a key changed and print whether it applied live. On a
/// daemon that doesn't answer (or a non-unix host), fall back to the restart hint.
async fn announce_to_daemon(key: &str, value: &str, color: bool) {
    // Callers reach here only with a daemon running. Three outcomes, three
    // sentences: it applied the change, it answered that a restart is needed,
    // or it did not answer at all. The last used to read as the second ("takes
    // effect on next up"), which is a silent fallback over a daemon whose
    // control socket is gone: the user restarts nothing and nothing changes.
    // (A platform with no control socket answers `live: false` itself.)
    // Lockdown carries the value just set: the daemon acts on it as sent,
    // ending every served session before it answers, so this returns only
    // once none is left (never a re-read of a file a session could still edit).
    let sent = (key == "lockdown").then_some(value);
    let (tone, msg) = match crate::ctl::try_reconfigure_to(key, sent).await {
        crate::ctl::DaemonReply::Answered(v) if v["live"].as_bool() == Some(true) => {
            if let Some(line) = lockdown_left_line(sent, v["left"].as_u64().unwrap_or(0)) {
                ui::say(&format!("  {}", ui::paint_when(color, ui::Tone::Warn, &line)));
            }
            (ui::Tone::Ok, "applied to the running daemon".to_string())
        }
        crate::ctl::DaemonReply::Answered(_) => (ui::Tone::Dim, "takes effect on next `tunlion up`".to_string()),
        crate::ctl::DaemonReply::Refused(why) => (
            ui::Tone::Warn,
            format!("NOT applied: the running daemon refused it: {why}"),
        ),
        crate::ctl::DaemonReply::NoAnswer(why) => (
            ui::Tone::Warn,
            format!(
                "NOT applied: {} ({}); restart it to apply: {}",
                why.sentence(),
                crate::ctl::control_sock_path().display(),
                crate::update_cmd::restart_line(None)
            ),
        ),
    };
    eprintln!("  {}", ui::paint_when(color, tone, &msg));
}

/// `tunlion set <key> --unset [--peer a,b]`. `peers` empty = clear the global value;
/// one or more = remove each device's per-peer override.
pub async fn run_unset(key: &str, peers: &[String]) -> Result<()> {
    let s = lookup(key)?;
    if s.key == "name" {
        match crate::own_signed_name() {
            crate::SignedName::Named(n) => bail!(
                "this device's name is {n}, the name the owner signed for it, so there is nothing to reset; rename it with `tunlion set name <new-name>`"
            ),
            // The stored name may be the last signed one: never drop it unseen.
            crate::SignedName::NoAnswer => bail!("{NAME_UNKNOWN_NOW}"),
            crate::SignedName::Unnamed => {}
        }
    }
    if s.key == "lockdown" && peers.is_empty() && lockdown_on() {
        if let Some(no) = lockdown_off_refusal(s.key, true, in_remote_session()) {
            bail!("{no}");
        }
        return crate::lockdown_off::run(false).await;
    }
    let color = ui::stdout_color();
    let targets: Vec<Option<&str>> = if peers.is_empty() {
        vec![None]
    } else {
        peers.iter().map(|p| Some(p.as_str())).collect()
    };
    let mut touched_daemon = false;
    let mut last = String::new();
    for tgt in targets {
        let c = unset(key, tgt)?;
        eprintln!(
            "{} {} reset to default: {} ({})",
            ui::paint_when(color, ui::Tone::Ok, ui::glyph_ok()),
            c.key,
            c.new,
            c.scope
        );
        touched_daemon = c.daemon;
        last = c.new;
    }
    if touched_daemon && crate::daemon_running() {
        announce_to_daemon(s.key, &last, color).await;
    }
    lockdown_outside_note(s.key, &last, color);
    Ok(())
}

/// `tunlion set` with key+value, or no args (readout), or --reset/--unset.
/// `peers` empty = global; one or more = a per-peer override applied to each.
///
/// `--reset` with a key resets that key only (the same as `--unset`); bare
/// `--reset` resets every setting. It used to reset EVERYTHING even when a
/// key was named, so `tunlion set relay --reset` (the help's own example)
/// wiped the drop dir, the server and every per-device override too.
#[allow(clippy::too_many_arguments)]
/// `set name NEW`: this device's name, the one decision for every writer (the
/// setting, the desktop's settings page and rename sheet, `devices rename`
/// of this device). On one of the owner's devices the name others list is
/// the owner-signed one, so the change is the signed rename of this device
/// (`freeze_cmd::rename_self`, owner proof like every owner action); `None`:
/// no signed name yet, the setting is the name setup and join will propose.
pub(crate) async fn set_own_name(new: &str, json_out: bool, yes: bool) -> Option<Result<()>> {
    match crate::own_signed_name() {
        crate::SignedName::Unnamed => None,
        crate::SignedName::NoAnswer => Some(Err(crate::exit_codes::err(crate::exit_codes::ExitKind::Other, NAME_UNKNOWN_NOW))),
        crate::SignedName::Named(_) => Some(crate::freeze_cmd::rename_self(new.to_string(), json_out, yes).await),
    }
}

/// Why `set name` changed nothing when the access store did not answer:
/// whether the owner named this device is not known, so neither the signed
/// rename nor the plain setting is the right write.
pub(crate) const NAME_UNKNOWN_NOW: &str =
    "nothing changed: this device's access store did not answer, so it is not known whether the owner named this device; try again in a moment";

pub async fn run_set(
    key: Option<&str>,
    value: Option<&str>,
    peers: &[String],
    dry_run: bool,
    reset: bool,
    unset_key: bool,
    hard: bool,
    soft: bool,
    yes: bool,
    json_out: bool,
) -> Result<()> {
    if (hard || soft) && key.and_then(find).map(|s| s.key) != Some("prefer") {
        bail!("--hard/--soft set the strength of `prefer` only");
    }
    if reset && key.is_none() {
        return run_reset(dry_run, yes);
    }
    if reset || unset_key {
        let Some(k) = key else {
            bail!("name the setting to reset: tunlion set <setting> --unset   reset all: tunlion set --reset");
        };
        if value.is_some() {
            bail!("--unset/--reset take a key, not a value: tunlion set {k} --unset");
        }
        if dry_run {
            let s = lookup(k)?;
            let targets: Vec<Option<&str>> = if peers.is_empty() {
                vec![None]
            } else {
                peers.iter().map(|p| Some(p.as_str())).collect()
            };
            for tgt in targets {
                let scope = tgt.map(|p| format!("peer:{p}")).unwrap_or_else(|| "global".into());
                ui::say(&format!("would reset {} (currently {}, {scope})", s.key, resolve(s, tgt).0));
            }
            return Ok(());
        }
        return run_unset(k, peers).await;
    }
    match (key, value) {
        (None, _) => {
            if crate::set_menu::opens_menu(peers.is_empty(), json_out, crate::set_menu::Terminal::now()) {
                // Boxed: the menu applies changes through run_set again.
                Box::pin(crate::set_menu::run(dry_run)).await
            } else {
                readout(json_out)
            }
        }
        (Some(k), None) => {
            // `set <key>` with no value READS it, as the help says: the bare
            // value on stdout for a pipe or a command substitution, JSON with
            // --json. This used to print "needs a value" and exit 2 whenever
            // stdout was not a terminal, so the documented read only worked
            // where nobody could capture it. A terminal gets the same editor
            // the bare `set` menu opens, for this one setting.
            let s = lookup(k)?;
            let peer = match peers {
                [] => None,
                [one] => Some(one.as_str()),
                _ => bail!("read one device's value at a time: tunlion set {} --peer {}", s.key, crate::refusal::word(&peers[0])),
            };
            if crate::set_menu::opens_menu(peer.is_none(), json_out, crate::set_menu::Terminal::now()) {
                Box::pin(crate::set_menu::edit_one(s, dry_run)).await
            } else {
                run_get(s.key, peer, false, None, json_out)
            }
        }
        (Some(k), Some(v)) => {
            let s = lookup(k)?;
            if !peers.is_empty() && s.scope == ScopeKind::GlobalOnly {
                bail!("'{}' is global-only; drop --peer", s.key);
            }
            // Validate the value once (fail fast before writing anything), and
            // every target device, so a typo in peer 2 never half-applies peer 1.
            // What is STORED is decided by `encode_for_store` inside `set_with`.
            // A `+item`/`-item` list edit is checked against the first
            // target's value here; each target applies it to its own.
            let new = canonicalize(s, &full_value(s, peers.first().map(String::as_str), v)?)?;
            // Lockdown off takes the owner's approval at this device.
            if s.key == "lockdown" && new == "off" && !dry_run && lockdown_on() {
                if let Some(no) = lockdown_off_refusal(s.key, true, in_remote_session()) {
                    bail!("{no}");
                }
                return crate::lockdown_off::run(json_out).await;
            }
            // This device's name, once the owner signed one, changes by the
            // owner's signed rename: the name every other device lists.
            if s.key == "name" && !dry_run {
                if let Some(done) = set_own_name(&new, json_out, yes).await {
                    return done;
                }
            }
            let strength_note = if s.key == "prefer" && hard { " (hard)" } else { "" };
            for p in peers {
                require_peer_known(&crate::device_names::DeviceAddr::new(p.as_str()))?;
            }
            // Targets: no --peer = the single global scope; else one per device.
            let targets: Vec<Option<&str>> = if peers.is_empty() {
                vec![None]
            } else {
                peers.iter().map(|p| Some(p.as_str())).collect()
            };
            let color = ui::stdout_color();
            let mut touched_daemon = false;
            let mut last = String::new();
            for tgt in targets {
                if dry_run {
                    let old = resolve(s, tgt).0;
                    let new = canonicalize(s, &full_value(s, tgt, v)?)?;
                    let scope_str = tgt.map(|p| format!("peer:{p}")).unwrap_or_else(|| "global".into());
                    eprintln!(
                        "would set {} {} {} ({}) {}{strength_note}",
                        s.key,
                        ui::paint_when(color, ui::Tone::Dim, &old),
                        ui::paint_when(color, ui::Tone::Dim, ui::glyph_arrow()),
                        scope_str,
                        new
                    );
                    continue;
                }
                let c = set_with(k, v, tgt, hard)?;
                if c.old == c.new && s.key != "prefer" {
                    eprintln!("{} already {} ({})", c.key, c.new, c.scope);
                } else {
                    eprintln!(
                        "{} {}: {} {} {}{strength_note} ({})",
                        ui::paint_when(color, ui::Tone::Ok, ui::glyph_ok()),
                        c.key,
                        // An empty side reads as "(none)", not as a double space.
                        ui::paint_when(color, ui::Tone::Dim, crate::set_menu::shown(&c.old)),
                        ui::glyph_arrow(),
                        crate::set_menu::shown(&c.new),
                        c.scope
                    );
                }
                touched_daemon = c.daemon;
                last = c.new;
            }
            // One reconfigure ping covers all peers (it re-reads the whole key).
            if !dry_run && touched_daemon && crate::daemon_running() {
                announce_to_daemon(s.key, &last, color).await;
            }
            if !dry_run {
                lockdown_outside_note(s.key, &last, color);
            }
            // An exit node this device holds no grant for: ask the owner.
            if !dry_run && s.key == "exit-node" {
                crate::grant_cmd::exit_node_ask(&last, yes, json_out).await?;
            }
            // Enabling the L3 overlay needs the kernel-TUN right for a
            // non-root daemon; grant it now (one sudo prompt) and the resolved
            // polkit rule for names, so `up` just works, no separate step.
            // BUT the userspace backend needs no privilege, so don't prompt for
            // a grant the user explicitly opted out of (l3-mode=userspace or
            // the env).
            #[cfg(l3)]
            if !dry_run && s.key == "tun-addr" && !new.is_empty() {
                let userspace = std::env::var("TUNLION_L3_USERSPACE").as_deref() == Ok("1")
                    || get_str("l3-mode", None).as_deref() == Some("userspace");
                if !userspace && crate::tun::ensure_net_admin_for_l3() {
                    crate::platform::ensure_resolved_polkit_rule();
                }
            }
            Ok(())
        }
    }
}

fn run_reset(dry_run: bool, yes: bool) -> Result<()> {
    let color = ui::stdout_color();
    // A reset turns lockdown off too: the same refusal from a remote session.
    if let Some(no) = lockdown_off_refusal("lockdown", lockdown_on(), in_remote_session()) {
        bail!("{no}");
    }
    // Gather what would change so dry-run and the prompt are honest.
    let mut changes: Vec<String> = Vec::new();
    for s in registry() {
        let (cur, origin) = resolve(s, None);
        if !matches!(origin, Origin::Default | Origin::Signed) {
            changes.push(format!("  {} {} {} {}", s.key, cur, ui::glyph_arrow(), effective_default(s)));
        }
    }
    let peers = peer_load();
    if changes.is_empty() && peers.is_empty() {
        eprintln!("nothing to reset (all settings are at their defaults)");
        return Ok(());
    }
    if dry_run {
        eprintln!("would reset to defaults:");
        for c in &changes {
            eprintln!("{c}");
        }
        if !peers.is_empty() {
            eprintln!("  and clear per-peer overrides for: {}", peers.keys().cloned().collect::<Vec<_>>().join(", "));
        }
        return Ok(());
    }
    // Destructive: confirm at a TTY, require --yes in a pipe (never hang).
    if !yes {
        if std::io::stdin().is_terminal() {
            // Esc declines like n.
            let line = crate::prompt_line(
                "reset ALL settings to defaults? this clears global + per-peer overrides [y/N] ",
            )
            .unwrap_or_default();
            if !matches!(line.to_ascii_lowercase().as_str(), "y" | "yes") {
                eprintln!("aborted");
                return Ok(());
            }
        } else {
            bail!("refusing to reset without --yes (non-interactive)");
        }
    }
    // This device's name, once the owner signed one (or while the store
    // cannot say whether it did), is not a default to reset: the stored name
    // is the last signed one, kept.
    let keep_name = crate::own_signed_name() != crate::SignedName::Unnamed;
    for s in registry() {
        if keep_name && s.key == "name" {
            continue;
        }
        global_remove(s.store)?;
    }
    let _ = std::fs::remove_file(peer_path());
    eprintln!("{} reset all settings to defaults", ui::paint_when(color, ui::Tone::Ok, ui::glyph_ok()));
    Ok(())
}

/// When avoid and prefer overlap, the latest set wins. Remove the overlapping
/// items from the OTHER key so the two lists stay consistent.
fn fix_overlap(key: &str, value: &str, peer: Option<&str>, color: bool) {
    let parts: Vec<&str> = value.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return;
    }
    let other_key = if key == "avoid" { "prefer" } else if key == "prefer" { "avoid" } else { return };
    if let Some(other_s) = find(other_key) {
        let (other_val, _) = resolve(other_s, peer);
        if !other_val.is_empty() {
            let mut other_parts: Vec<&str> = other_val.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
            let original_len = other_parts.len();
            other_parts.retain(|p| !parts.contains(p));
            if other_parts.len() < original_len {
                if other_parts.is_empty() {
                    // All items removed: clear the key entirely. Through
                    // `unset`, which knows the key's STORE ("interfaces" for
                    // avoid) and scope; `global_remove(other_key)` named the
                    // key, not the store, and removed nothing.
                    let _ = unset(other_key, peer);
                } else {
                    let new_val = other_parts.join(",");
                    // Keep prefer's strength: re-setting it must not quietly
                    // turn a `--hard` preference soft.
                    let hard = other_key == "prefer" && prefer_strength(peer) == "hard";
                    let _ = set_with(other_key, &new_val, peer, hard);
                }
                let removed: Vec<&&str> = parts.iter().filter(|p| other_val.split(',').any(|o| o.trim() == **p)).collect();
                let removed_str: Vec<&str> = removed.iter().map(|r| **r).collect();
                let msg = format!("removed {} from {}", removed_str.join(","), other_key);
                if color {
                    eprintln!("  {}", ui::paint_when(color, ui::Tone::Dim, &msg));
                } else {
                    eprintln!("  {msg}");
                }
            }
        }
    }
}

/// Every per-device override as (device, setting, value as `resolve` shows
/// it). A store shared by two keys (avoid/only) yields a row only for the key
/// its stored mode belongs to.
fn peer_overrides(peers: &serde_json::Map<String, Value>) -> Vec<(String, &'static Setting, String)> {
    let mut out = Vec::new();
    for (dev, kv) in peers {
        let Some(obj) = kv.as_object() else { continue };
        for s in registry() {
            if let Some(raw) = obj.get(s.store).and_then(|v| v.as_str()) {
                let shown = decode_store_value(s, raw.to_string());
                if s.store == "interfaces" && shown.is_empty() {
                    continue;
                }
                out.push((dev.clone(), s, shown));
            }
        }
    }
    out
}

/// The control a setting takes, for a UI that edits it (the app's settings
/// screen): `bool`, `enum` (its values in `choices`), `path`, `list` or
/// `text`. A key with fixed values is `enum` whatever its stored kind
/// (`verbosity`), as the terminal menu offers them.
fn kind_word(s: &Setting) -> &'static str {
    if crate::set_menu::choices(s).is_some() {
        return "enum";
    }
    match s.kind {
        Kind::Bool => "bool",
        Kind::Enum(_) => "enum",
        Kind::Path => "path",
        Kind::List => "list",
        Kind::Str => "text",
    }
}

/// `set --json`: one row per key (global), then one per per-device value.
/// A global row also says how to edit the key: `kind`, `choices`,
/// `per_device` (whether `--peer` applies), the terminal menu's `group`, and
/// for `prefer` its `strength`.
fn readout_json(peers: &serde_json::Map<String, Value>) -> Value {
    let mut rows: Vec<Value> = Vec::new();
    for s in registry() {
        let (v, o) = resolve(s, None);
        let mut row = json!({
            "key": s.key, "value": v, "scope": "global",
            "origin": o.label(), "default": effective_default(s), "daemon": s.daemon, "help": s.help,
            "kind": kind_word(s),
            "choices": crate::set_menu::choices(s).unwrap_or_default(),
            "per_device": s.scope == ScopeKind::GlobalOrPeer,
            "group": crate::set_menu::group_of(s.key),
        });
        if s.key == "prefer" {
            row["strength"] = json!(prefer_strength(None));
        }
        rows.push(row);
    }
    for (dev, s, val) in peer_overrides(peers) {
        let mut row = json!({
            "key": s.key, "value": val, "scope": format!("peer:{dev}"),
            "origin": format!("peer:{dev}"), "default": effective_default(s), "daemon": s.daemon,
        });
        if s.key == "prefer" {
            row["strength"] = json!(prefer_strength(Some(&dev)));
        }
        rows.push(row);
    }
    json!(rows)
}

/// No-args readout. TTY: aligned colored table. Pipe: tab-separated rows.
/// `--json`: complete structured array (global rows + per-peer overrides).
/// Per-peer values are shown decoded (the same view `resolve` gives), not as
/// the JSON the interfaces/prefer stores hold.
fn readout(json_out: bool) -> Result<()> {
    let peers = peer_load();

    if json_out {
        println!("{}", serde_json::to_string_pretty(&readout_json(&peers))?);
        return Ok(());
    }

    // Human surface: aligned table with provenance, no borders.
    let color = ui::stdout_color();
    let tty = std::io::stdout().is_terminal();

    if !tty {
        // Non-TTY default: plain TSV (not JSON). Scripts parse this.
        for s in registry() {
            let (v, _) = resolve(s, None);
            let val = if v.is_empty() { "(none)".to_string() } else { v };
            println!("{}\t{}\tglobal\t{}", s.key, val, short_help(s));
        }
        for (dev, s, val) in peer_overrides(&peers) {
            println!("{}\t{}\tpeer:{dev}\t{}", s.key, val, short_help(s));
        }
        return Ok(());
    }

    // TTY: aligned table with WHAT IT DOES column.
    // Build rows: (key, value, where_label, help, is_default, is_peer_child, peer_name)
    let mut rows: Vec<(String, String, String, String, bool, bool, String)> = Vec::new();
    let mut peer_rows: Vec<(String, String, String, String, bool, bool, String)> = Vec::new();

    for s in registry() {
        let (v, o) = resolve(s, None);
        let is_default = v.is_empty();
        let val = if is_default { "(none)".into() } else { v };
        let where_ = o.label();
        let help = setting_help_line(s);
        rows.push((s.key.into(), val, where_, help, is_default, false, String::new()));

        // Collect per-peer overrides for this setting
        for (dev, ps, pval) in peer_overrides(&peers) {
            if ps.key == s.key {
                peer_rows.push((
                    s.key.into(),
                    pval,
                    "peer".into(),
                    String::new(),
                    false,
                    true,
                    dev,
                ));
            }
        }
    }

    let w0 = rows.iter().map(|r| r.0.len() + if r.5 { 6 } else { 0 }).max().unwrap_or(7).max(7);
    let w1 = rows.iter().chain(&peer_rows).map(|r| r.1.len()).max().unwrap_or(5).max(5);
    let w2 = rows.iter().map(|r| r.2.len()).max().unwrap_or(7).max(7);
    let header = format!(
        "{:w0$}  {:w1$}  {:w2$}  WHAT IT DOES",
        "SETTING", "VALUE", "WHERE",
        w0 = w0, w1 = w1, w2 = w2
    );
    println!("{}", ui::paint_when(color, ui::Tone::Dim, &header));

    for (k, v, wh, help, is_default, _is_child, _pn) in &rows {
        let line = format!("{k:w0$}  {v:w1$}  {wh:w2$}  {help}", w0 = w0, w1 = w1, w2 = w2);
        if *is_default {
            println!("{}", ui::paint_when(color, ui::Tone::Dim, &line));
        } else {
            println!("{line}");
        }
        // Print peer overrides grouped under this key
        let key = k;
        for (_pk, pv, _pwh, _ph, _pd, _pc, pn) in peer_rows.iter().filter(|r| r.0 == *key) {
            let indent = "   |- ";
            let label = "peer";
            let child = format!("{indent}{pn:wpad$}  {pv:w1$}  {label:w2$}",
                wpad = w0.saturating_sub(6), w1 = w1, w2 = w2);
            println!("{child}");
        }
    }
    println!();
    println!(
        "{}",
        ui::paint_when(color, ui::Tone::Dim, "edit: tunlion set <setting>   change: tunlion set <setting> <value>   another device's: add --peer and its name   reset: tunlion set <setting> --unset   reset all: tunlion set --reset")
    );
    Ok(())
}

/// First sentence of help text, truncated to ~50 chars. Enums get their
/// options appended inline.
fn short_help(s: &Setting) -> String {
    let base = s.help.split(". ").next().unwrap_or(s.help);
    let base = base.trim();
    let mut out = if base.len() > 55 {
        format!("{}…", &base[..52])
    } else {
        base.to_string()
    };
    if let Kind::Enum(vals) = s.kind {
        out.push_str(&format!(" {}", vals.join("/")));
    }
    out
}

/// Like short_help but also appends enum options when present.
fn setting_help_line(s: &Setting) -> String {
    short_help(s)
}

// --------------------------------------------------------------- extract --

/// Extract a received tar/tar.gz archive into `into`, hardened against zip-slip,
/// symlink/hardlink escapes, and tar bombs. Returns the number of files written.
/// Only ever called for recognized archive extensions, opt-in via `auto-extract`.
pub fn extract_archive(path: &Path, into: &Path) -> Result<usize> {
    let max_files: usize = std::env::var("TUNLION_MAX_EXTRACT_FILES").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000);
    let max_bytes: u64 = std::env::var("TUNLION_MAX_EXTRACT_BYTES").ok().and_then(|v| v.parse().ok()).unwrap_or(20 * 1024 * 1024 * 1024);

    let f = std::fs::File::open(path)?;
    let name = path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let gz = name.ends_with(".tar.gz") || name.ends_with(".tgz");
    let reader: Box<dyn std::io::Read> = if gz {
        Box::new(flate2::read::GzDecoder::new(f))
    } else {
        Box::new(f)
    };
    let mut ar = tar::Archive::new(reader);
    ar.set_overwrite(false); // never clobber existing files
    ar.set_preserve_permissions(false);

    std::fs::create_dir_all(into)?;
    let mut written = 0usize;
    let mut total = 0u64;
    let mut skipped = 0usize;
    for entry in ar.entries()? {
        let mut e = entry?;
        let et = e.header().entry_type();
        // Strict: an auto-unpack never creates links (a link is the classic
        // escape vector). Users who need them can extract by hand.
        if et.is_symlink() || et.is_hard_link() {
            skipped += 1;
            continue;
        }
        total = total.saturating_add(e.header().size().unwrap_or(0));
        if written > max_files || total > max_bytes {
            bail!("archive exceeds extract limits ({written} files / {total} bytes); extract it manually");
        }
        // Where unpack_in puts it, for the mode below (it strips any `..` and
        // leading `/`, and refuses what would leave `into`).
        let rel = e.path().ok().map(|p| p.into_owned());
        let executable = e.header().mode().map(|m| m & 0o111 != 0).unwrap_or(false);
        // unpack_in refuses to write outside `into` (returns Ok(false) on a
        // crafted `..`/absolute path); that is our zip-slip guard.
        match e.unpack_in(into) {
            Ok(true) => {
                written += 1;
                // An extracted entry takes the mode a received file takes
                // (0644, or 0755 for a directory or an executable, under the
                // umask), never the SENDER's: tar kept the archive's bits, so
                // a file that was 0600 on the sender landed 0600 here while
                // every plain received file was 0644.
                if let Some(rel) = rel.as_deref() {
                    let landed = into.join(rel);
                    if et.is_dir() {
                        let _ = crate::platform::publish_received_path(&landed, true);
                    } else if et.is_file() {
                        let _ = crate::platform::publish_received_path(&landed, executable);
                    }
                }
            }
            Ok(false) => skipped += 1,
            Err(_) => skipped += 1,
        }
    }
    let _ = skipped;
    Ok(written)
}

#[cfg(test)]
mod explicit_only_store_tests {
    use filament_peerloop::access_store::PersistentAccessStore;

    /// `setup` no longer copies the explicit-only setting into the access
    /// store, so `set explicit-only` writes the store's local state itself:
    /// the gates read it there, and a setting that only a migration read
    /// would do nothing.
    #[test]
    fn set_explicit_only_takes_effect_in_the_access_store() {
        let _cfg = crate::tests::scratch_config_dir("explicit_only_store");
        let dir = super::config_dir();
        PersistentAccessStore::open(&dir).unwrap().update_local_settings(|l| l.explicit_only = Some(true)).unwrap();
        let read = || PersistentAccessStore::open(&dir).unwrap().local_state().explicit_only;
        super::set_with("explicit-only", "off", None, false).unwrap();
        assert_eq!(read(), Some(false));
        super::set_with("explicit-only", "on", None, false).unwrap();
        assert_eq!(read(), Some(true));
        super::set_with("explicit-only", "auto", None, false).unwrap();
        assert_eq!(read(), None, "auto: the owner-device default decides");
    }

    #[test]
    fn set_explicit_only_without_a_store_writes_none() {
        let _cfg = crate::tests::scratch_config_dir("explicit_only_nostore");
        super::set_with("explicit-only", "off", None, false).unwrap();
        assert!(!PersistentAccessStore::has_files(&super::config_dir()), "no store is created by a setting");
    }
}

#[cfg(test)]
mod tests {

    /// Clearing a list is a change, not a failure: `set avoid ''` empties it.
    #[test]
    fn an_empty_list_clears_the_setting_rather_than_failing() {
        let spec = lookup("avoid").expect("avoid is a registered key");
        assert_eq!(canonicalize(spec, "").ok().as_deref(), Some(""));
        assert_eq!(canonicalize(spec, "eth0").ok().as_deref(), Some("eth0"));
    }
    use super::*;

    /// Turning lockdown off (a value, an unset or a reset) is refused only from
    /// a served shell or exec; turning it on, or any other key, is not.
    #[test]
    fn lockdown_is_turned_off_only_at_the_device() {
        assert_eq!(lockdown_off_refusal("lockdown", true, true), Some(LOCKDOWN_REMOTE_OFF));
        assert_eq!(lockdown_off_refusal("lockdown", true, false), None);
        assert_eq!(lockdown_off_refusal("lockdown", false, true), None);
        assert_eq!(lockdown_off_refusal("relay", true, true), None);
        assert!(crate::exit_codes::classify_text(LOCKDOWN_REMOTE_OFF) == crate::exit_codes::ExitKind::Denied);
    }

    /// A global-only key (lockdown among them) has no per-device form to
    /// remove either: `--unset --peer` is refused like `set --peer`.
    #[test]
    fn a_global_only_key_refuses_unset_per_peer() {
        let Err(e) = unset("lockdown", Some("laptop")) else { panic!("global-only, refused") };
        assert!(e.to_string().contains("global-only"), "{e}");
    }

    /// A session the daemon could not end before it answered is reported, by
    /// count, only for lockdown on.
    #[test]
    fn sessions_still_closing_are_reported() {
        assert_eq!(lockdown_left_line(Some("on"), 0), None);
        assert_eq!(lockdown_left_line(Some("off"), 2), None);
        assert_eq!(
            lockdown_left_line(Some("on"), 1).as_deref(),
            Some("1 served session had not finished closing when the daemon answered; they end within seconds.")
        );
        assert!(lockdown_left_line(Some("on"), 3).unwrap().starts_with("3 served sessions "));
    }

    // TUNLION_CONFIG_DIR is process-global, so EVERY test that points it at a
    // temp dir must serialize on ONE lock. This used to be a lock private to
    // this module, which excluded only other settings tests: the twelve tests in
    // tests.rs that set the same variable hold the shared lock_test_config()
    // instead, so a settings test and one of those could interleave. One wrote
    // to its temp dir, the other swapped the variable, and the read resolved a
    // DIFFERENT directory and returned the default. That is #349 -- "a write is
    // not visible to the very next read", Windows-only only because Windows CI
    // happened to schedule the interleaving. Two disjoint locks over one global
    // are no lock. The earlier fix (#355) changed the WRITE path, which was not
    // the cause.
    fn with_tmp_cfg<T>(f: impl FnOnce() -> T) -> T {
        let _guard = crate::tests::lock_test_config();
        let dir = std::env::temp_dir().join(format!("fil-set-test-{}-{:x}", std::process::id(), rand_tag()));
        std::fs::create_dir_all(&dir).unwrap();
        // SAFETY: the lock above makes this the only thread touching the env/dir.
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
        let r = f();
        unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
        let _ = std::fs::remove_dir_all(&dir);
        r
    }
    fn rand_tag() -> u128 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    }


    #[test]
    fn setup_answers_default_to_telemetry_and_google_stun() {
        assert!(!yes_no_answer("", false) && yes_no_answer("", true));
        assert!(yes_no_answer("Y", false) && !yes_no_answer("no", true));
        assert_eq!(privacy_values(false, true), [("telemetry", "off"), ("stun", "stun:stun.l.google.com:19302")]);
        assert_eq!(privacy_values(true, false), [("telemetry", "on"), ("stun", "none")]);
        assert!(TELEMETRY_PROMPT.ends_with("[Y/n] ") && STUN_PROMPT.ends_with("[Y/n] "));
        with_tmp_cfg(|| {
            // No terminal: nothing asked, nothing written, defaults stand.
            ask_privacy_once(false).unwrap();
            assert!(global_get("telemetry").is_none() && global_get("stun").is_none());
            assert!(get_bool("telemetry", None), "a non-interactive setup leaves diagnostics on");
            // A "no" to Google is stored as the empty list and reads as no STUN.
            for (k, v) in privacy_values(false, false) {
                set(k, v, None).unwrap();
            }
            assert!(filament_transport::net::stun_list(get_str("stun", None).as_deref()).is_empty());
        });
    }

    /// GUARD (owner decision 2027-01-01): connection diagnostics are on by
    /// default, like the Google STUN server. Fails if the registry default
    /// flips back to off, or if setup's question or an unset config stops
    /// following it. tunlion-source-guards' one_decision_guard fails if a
    /// second place names the key to decide it again.
    #[test]
    fn diagnostics_are_on_by_default() {
        assert_eq!(find("telemetry").unwrap().default, "on", "diagnostics are on unless turned off");
        assert!(default_on("telemetry"));
        assert!(TELEMETRY_PROMPT.ends_with("[Y/n] "), "setup's bracket shows the setting's default");
        assert!(yes_no_answer("", default_on("telemetry")), "Enter at setup keeps diagnostics on");
        with_tmp_cfg(|| {
            ask_privacy_once(false).unwrap();
            let (value, origin) = resolve(find("telemetry").unwrap(), None);
            assert!(value == "on" && matches!(origin, Origin::Default), "get and the desktop's Settings read on: {value}");
            assert!(crate::diag::telemetry_opted_in(), "the daemon reads on");
            set("telemetry", "off", None).unwrap();
            assert!(!crate::diag::telemetry_opted_in(), "off still turns it off");
        });
    }

    #[test]
    fn telemetry_is_on_and_stun_is_google_by_default() {
        with_tmp_cfg(|| {
            assert!(get_bool("telemetry", None), "telemetry is on unless turned off");
            assert_eq!(resolve(find("stun").unwrap(), None).0, "stun:stun.l.google.com:19302");
            assert_eq!(get_str("stun", None).as_deref(), Some(filament_transport::net::DEFAULT_STUN));
        });
    }

    #[test]
    fn a_list_takes_plus_to_add_and_minus_to_remove() {
        assert_eq!(list_edit(Kind::List, "a,b", "+c").unwrap(), "a,b,c");
        assert_eq!(list_edit(Kind::List, "a,b", "+b").unwrap(), "a,b", "adding what is there changes nothing");
        assert_eq!(list_edit(Kind::List, "a,b", "-a").unwrap(), "b");
        assert_eq!(list_edit(Kind::List, "a", "-a").unwrap(), "");
        assert_eq!(list_edit(Kind::List, "none", "+stun:x:1").unwrap(), "stun:x:1");
        assert_eq!(list_edit(Kind::List, "", "+c,d").unwrap(), "c,d");
        assert_eq!(list_edit(Kind::List, "a,b", "x,y").unwrap(), "x,y", "a plain value replaces the list");
        assert!(list_edit(Kind::List, "a,b", "-z").is_err(), "removing what is absent says so");
        assert!(list_edit(Kind::List, "a", "-").is_err());
        assert!(list_edit(Kind::Str, "x", "-v").is_err(), "a single-value setting never takes a stray flag as its value");
        assert_eq!(list_edit(Kind::Str, "x", "y").unwrap(), "y");
    }

    #[test]
    fn list_add_and_remove_parse_as_documented() {
        use clap::Parser;
        let parse = |a: &[&str]| crate::Cli::try_parse_from(std::iter::once("tunlion").chain(a.iter().copied()));
        assert!(parse(&["set", "stun", "+stun:stun.example.net:3478"]).is_ok());
        assert!(parse(&["set", "stun", "--", "-stun:stun.example.net:3478"]).is_ok());
        assert!(parse(&["set", "stun", "none"]).is_ok());
    }

    #[test]
    fn direct_port_takes_a_port_or_auto_and_needs_a_restart() {
        assert_eq!(validate_direct_port("auto").unwrap(), "auto");
        assert_eq!(validate_direct_port("AUTO").unwrap(), "auto");
        assert_eq!(validate_direct_port("").unwrap(), "auto");
        assert_eq!(validate_direct_port("41641").unwrap(), "41641");
        assert_eq!(validate_direct_port(" 041641 ").unwrap(), "41641");
        assert_eq!(validate_direct_port("1").unwrap(), "1");
        assert_eq!(validate_direct_port("65535").unwrap(), "65535");
        for bad in ["0", "65536", "-5", "udp", "47820", "47821", "4164 1"] {
            assert!(validate_direct_port(bad).is_err(), "{bad} accepted");
        }
        let s = find("direct-port").expect("direct-port is in the registry");
        assert!(s.daemon, "the daemon binds the port at start: a change needs a restart");
        assert!(s.scope == ScopeKind::GlobalOnly);
        assert_eq!(canonicalize(s, "Auto").unwrap(), "auto");
        assert!(canonicalize(s, "70000").is_err());
        assert_eq!(crate::set_menu::group_of("direct-port"), "Connections");
    }

    #[test]
    fn set_direct_port_round_trips_through_the_store() {
        with_tmp_cfg(|| {
            assert_eq!(get_str("direct-port", None).as_deref(), Some("auto"));
            set("direct-port", "41641", None).unwrap();
            assert_eq!(get_str("direct-port", None).as_deref(), Some("41641"));
            assert_eq!(filament_transport::direct::port::wanted(get_str("direct-port", None).as_deref()), 41641);
            assert!(set("direct-port", "0", None).is_err());
            assert_eq!(get_str("direct-port", None).as_deref(), Some("41641"), "a refused value leaves the stored one");
            unset("direct-port", None).unwrap();
            assert_eq!(filament_transport::direct::port::wanted(get_str("direct-port", None).as_deref()), 47822);
        });
    }

    #[test]
    fn stun_values_are_urls_and_empty_is_none() {
        assert_eq!(validate_stun("stun:a.example:3478").unwrap(), "stun:a.example:3478");
        assert_eq!(validate_stun("a.example:3478").unwrap(), "stun:a.example:3478");
        assert_eq!(validate_stun("stun:a:1,stun:a:1,stuns:b:2").unwrap(), "stun:a:1,stuns:b:2");
        assert_eq!(validate_stun("").unwrap(), "none");
        assert_eq!(validate_stun("none").unwrap(), "none");
        assert!(validate_stun("turn:relay.example:3478").is_err());
        assert!(validate_stun("stun:").is_err());
        assert!(validate_stun("+stun:a:1").is_err(), "an edit sign is never part of a URL");
    }

    #[test]
    fn set_stun_adds_removes_and_empties_through_the_store() {
        with_tmp_cfg(|| {
            let g = filament_transport::net::DEFAULT_STUN;
            set("stun", "+stun:stun.example.net:3478", None).unwrap();
            assert_eq!(get_str("stun", None).unwrap(), format!("{g},stun:stun.example.net:3478"));
            set("stun", &format!("-{g}"), None).unwrap();
            assert_eq!(get_str("stun", None).unwrap(), "stun:stun.example.net:3478");
            set("stun", "-stun:stun.example.net:3478", None).unwrap();
            assert_eq!(get_str("stun", None).unwrap(), "none", "the last one removed is the empty list, not the default");
            assert!(filament_transport::net::stun_list(get_str("stun", None).as_deref()).is_empty());
            set("stun", "+stun.example.org:19302", None).unwrap();
            assert_eq!(get_str("stun", None).unwrap(), "stun:stun.example.org:19302");
            assert!(set("stun", "-stun:absent:1", None).is_err());
            unset("stun", None).unwrap();
            assert_eq!(get_str("stun", None).unwrap(), g, "unset brings Google back");
        });
    }

    #[test]
    fn find_resolves_aliases_and_did_you_mean() {
        assert_eq!(find("dir").unwrap().key, "drop-dir");
        assert_eq!(find("unzip").unwrap().key, "auto-extract");
        assert_eq!(did_you_mean("rely"), Some("relay"));
        assert_eq!(did_you_mean("dropdir"), Some("drop-dir"));
        assert!(find("nonsense").is_none());
    }

    #[test]
    fn bool_canonicalization_is_forgiving_then_strict() {
        let s = find("auto-extract").unwrap();
        assert_eq!(canonicalize(s, "YES").unwrap(), "on");
        assert_eq!(canonicalize(s, "0").unwrap(), "off");
        assert!(canonicalize(s, "maybe").is_err());
    }

    /// BITE for #349: the defect was a value not visible to the very next read,
    /// so assert overwrite specifically, several times, with a read between each.
    /// This fails if `global_put` ever goes back to a fixed temp name or stops
    /// replacing the destination. It is deliberately not a Windows-only test:
    /// the bug only SHOWED on Windows, and a test that only runs there would not
    /// have caught the fixed-temp-name defect that caused it.
    #[test]
    fn repeated_set_is_visible_to_the_next_read() {
        with_tmp_cfg(|| {
            let s = find("gate.settle_ms").expect("registered");
            for want in ["1500", "2500", "1800", "2000", "900"] {
                set("gate.settle_ms", want, None).unwrap();
                let (got, _) = resolve(s, None);
                assert_eq!(
                    got, want,
                    "a set must be visible to the very next read (#349); \
                     wrote {want}, read back {got}"
                );
            }
        });
    }

    #[test]
    fn enum_validates_against_allowed_set() {
        let s = find("relay").unwrap();
        assert_eq!(canonicalize(s, "Always").unwrap(), "always");
        assert!(canonicalize(s, "sometimes").is_err());
    }

    #[test]
    fn precedence_env_over_peer_over_global_over_default() {
        with_tmp_cfg(|| {
            let s = find("auto-extract").unwrap();
            // default
            assert!(matches!(resolve(s, None).1, Origin::Default));
            assert_eq!(resolve(s, None).0, "off");
            // global wins over default
            global_put("auto-extract", "on").unwrap();
            assert!(matches!(resolve(s, None).1, Origin::Global));
            assert_eq!(resolve(s, None).0, "on");
        });
    }

    #[test]
    fn peer_override_beats_global_and_is_scoped() {
        with_tmp_cfg(|| {
            // a known device is required for set --peer; write devices.json
            crate::devices_store::with_devices_mut(|arr| {
                arr.push(serde_json::json!({"label": "laptop", "secret": "x", "deviceKey": "11".repeat(32), "deviceCert": {"devicePub": "11".repeat(32)}}));
                Ok(())
            })
            .unwrap();
            global_put("auto-extract", "off").unwrap();
            set("auto-extract", "on", Some("laptop")).unwrap();
            assert!(get_bool("auto-extract", Some("laptop")));
            assert!(!get_bool("auto-extract", Some("phone"))); // falls to global off
            assert!(!get_bool("auto-extract", None));
        });
    }

    #[test]
    fn global_only_rejects_peer_scope() {
        with_tmp_cfg(|| {
            crate::devices_store::with_devices_mut(|arr| {
                arr.push(serde_json::json!({"label": "laptop", "secret": "x", "deviceKey": "11".repeat(32), "deviceCert": {"devicePub": "11".repeat(32)}}));
                Ok(())
            })
            .unwrap();
            assert!(set("server", "https://x", Some("laptop")).is_err());
        });
    }

    #[test]
    fn unset_reverts_to_lower_layer() {
        with_tmp_cfg(|| {
            global_put("relay", "always").unwrap();
            assert_eq!(resolve(find("relay").unwrap(), None).0, "always");
            unset("relay", None).unwrap();
            let (v, o) = resolve(find("relay").unwrap(), None);
            assert_eq!(v, "auto");
            assert!(matches!(o, Origin::Default));
        });
    }

    // Hand-built USTAR record so the archive genuinely contains a `..` entry
    // (the tar crate's Builder refuses to write one, so it can't construct the
    // attack we must defend against).
    fn raw_entry(name: &str, data: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        let nb = name.as_bytes();
        h[..nb.len()].copy_from_slice(nb);
        h[100..107].copy_from_slice(b"0000644"); // mode
        h[108..115].copy_from_slice(b"0000000"); // uid
        h[116..123].copy_from_slice(b"0000000"); // gid
        h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes()); // size
        h[136..147].copy_from_slice(b"00000000000"); // mtime
        h[156] = b'0'; // typeflag = regular
        h[257..262].copy_from_slice(b"ustar");
        h[263..265].copy_from_slice(b"00");
        for b in h.iter_mut().take(156).skip(148) {
            *b = b' '; // checksum field is spaces while summing
        }
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        h[148..154].copy_from_slice(format!("{sum:06o}").as_bytes());
        h[154] = 0;
        h[155] = b' ';
        let mut out = h.to_vec();
        out.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        out.extend(std::iter::repeat(0u8).take(pad));
        out
    }

    #[test]
    fn extract_blocks_traversal() {
        with_tmp_cfg(|| {
            let src = config_dir().join("payload.tar");
            let mut bytes = Vec::new();
            bytes.extend(raw_entry("bundle/ok.txt", b"hello")); // the dir-send shape
            bytes.extend(raw_entry("../escape.txt", b"pwned")); // zip-slip attempt
            bytes.extend(std::iter::repeat(0u8).take(1024)); // tar EOF
            std::fs::write(&src, &bytes).unwrap();

            let into = config_dir().join("out");
            let n = extract_archive(&src, &into).unwrap();
            assert_eq!(n, 1, "only the safe entry is written");
            assert!(into.join("bundle/ok.txt").exists());
            assert!(!config_dir().join("escape.txt").exists(), "traversal blocked");
        });
    }

    /// Received files were "sometimes 644 and sometimes 600": auto-extract
    /// kept the SENDER's modes from the archive, while every plain received
    /// file got 0644 under the umask. Extracted entries now get exactly what a
    /// received file gets (0755 for a directory or an executable).
    #[test]
    fn extracted_entries_take_the_received_file_mode_not_the_senders() {
        with_tmp_cfg(|| {
            let src = config_dir().join("modes.tar");
            {
                let mut b = tar::Builder::new(std::fs::File::create(&src).unwrap());
                for (name, mode) in [("pkg/secret.txt", 0o600u32), ("pkg/run.sh", 0o750)] {
                    let mut h = tar::Header::new_gnu();
                    h.set_size(3);
                    h.set_mode(mode);
                    h.set_cksum();
                    b.append_data(&mut h, name, &b"abc"[..]).unwrap();
                }
                b.finish().unwrap();
            }
            let into = config_dir().join("x");
            assert_eq!(extract_archive(&src, &into).unwrap(), 2);
            // What this process's umask makes of a plain create, for reference.
            let probe = config_dir().join("probe");
            std::fs::File::create(&probe).unwrap();
            std::fs::create_dir(config_dir().join("probe.d")).unwrap();
            let (Some(plain), Some(dir)) = (
                crate::platform::file_mode(&probe),
                crate::platform::file_mode(&config_dir().join("probe.d")),
            ) else {
                return; // no POSIX modes on this platform
            };
            let received = plain & 0o644;
            let secret = crate::platform::file_mode(&into.join("pkg/secret.txt")).unwrap();
            let run = crate::platform::file_mode(&into.join("pkg/run.sh")).unwrap();
            assert_eq!(secret & 0o777, received, "got {secret:o}");
            assert_eq!(run & 0o777, received | (dir & 0o111), "got {run:o}");
        });
    }

    #[test]
    fn avoid_resolve_matches_what_was_set() {
        with_tmp_cfg(|| {
            crate::devices_store::with_devices_mut(|arr| {
                arr.push(serde_json::json!({"label": "laptop", "secret": "x", "deviceKey": "11".repeat(32), "deviceCert": {"devicePub": "11".repeat(32)}}));
                Ok(())
            })
            .unwrap();

            // The stored membership form, written directly so this pins the
            // DECODE half; the encode half is interactive_and_flag_paths_store_identical_values.
            global_put("interfaces", r#"{"m":"avoid","i":"tailscale0,lo"}"#).unwrap();
            let resolved = resolve(find("avoid").unwrap(), None).0;
            assert_eq!(resolved, "tailscale0,lo");
        });
    }

    #[test]
    fn fix_overlap_removes_from_other_key() {
        with_tmp_cfg(|| {
            crate::devices_store::with_devices_mut(|arr| {
                arr.push(serde_json::json!({"label": "laptop", "secret": "x", "deviceKey": "11".repeat(32), "deviceCert": {"devicePub": "11".repeat(32)}}));
                Ok(())
            })
            .unwrap();

            // Set prefer, then fix_overlap for avoid: items in avoid are removed from prefer
            set("prefer", "wl1,tailscale0", None).unwrap();
            set("avoid", "wl1", None).unwrap();
            fix_overlap("avoid", "wl1", None, false);
            assert_eq!(resolve(find("prefer").unwrap(), None).0, "tailscale0",
                "wl1 removed from prefer, tailscale0 kept");
        });
    }

    #[test]
    fn fix_overlap_clears_other_when_all_removed() {
        with_tmp_cfg(|| {
            crate::devices_store::with_devices_mut(|arr| {
                arr.push(serde_json::json!({"label": "laptop", "secret": "x", "deviceKey": "11".repeat(32), "deviceCert": {"devicePub": "11".repeat(32)}}));
                Ok(())
            })
            .unwrap();

            set("avoid", "wl1", None).unwrap();
            set("prefer", "wl1", None).unwrap();
            fix_overlap("prefer", "wl1", None, false);
            assert_eq!(resolve(find("avoid").unwrap(), None).0, "",
                "avoid cleared when prefer claims the only item");
        });
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(f)
    }

    /// The picker at a terminal and `tunlion set <key> <value>` store the same
    /// bytes, and those bytes are the JSON form the transport parses. Before
    /// one encoder existed, both stored raw CSV, which the transport's
    /// `parse_membership` reads as "no membership rule": avoid/only were
    /// accepted, echoed, and ignored, and `--hard` was never stored.
    #[test]
    fn interactive_and_flag_paths_store_identical_values() {
        for (key, value, hard) in [
            ("avoid", "wl1,tailscale0", false),
            ("only", "eth0", false),
            ("include", "eth0,wl1", false),
            ("prefer", "wl1,eth0", true),
            ("prefer", "tailscale0", false),
        ] {
            let s = find(key).unwrap();
            let via_flags = with_tmp_cfg(|| {
                block_on(run_set(Some(key), Some(value), &[], false, false, false, hard, false, false, false))
                    .unwrap();
                (global_get(s.store).unwrap(), resolve(s, None).0, prefer_strength(None))
            });
            let via_picker = with_tmp_cfg(|| {
                // What the `set` menu's checklist and order editor call on save.
                block_on(crate::set_menu::apply(s, value, None, hard, false)).unwrap();
                (global_get(s.store).unwrap(), resolve(s, None).0, prefer_strength(None))
            });
            assert_eq!(via_flags, via_picker, "{key}: the two paths stored different values");
            let (stored, shown, strength) = via_flags;
            assert_eq!(shown, value, "{key}: reads back as what was set");
            let v: Value = serde_json::from_str(&stored)
                .unwrap_or_else(|_| panic!("{key}: stored {stored:?} is not the JSON the transport parses"));
            if s.store == "interfaces" {
                assert_eq!(v["m"].as_str(), Some(s.key), "{key}: membership mode");
                assert_eq!(v["i"].as_str(), Some(value), "{key}: membership items");
            } else {
                assert_eq!(v["o"].as_str(), Some(value), "prefer order");
                assert_eq!(strength, if hard { "hard" } else { "soft" }, "prefer strength is stored");
            }
        }
    }

    #[test]
    fn hard_and_soft_are_refused_for_keys_other_than_prefer() {
        with_tmp_cfg(|| {
            let err = block_on(run_set(Some("avoid"), Some("wl1"), &[], false, false, false, true, false, false, false))
                .unwrap_err();
            assert!(err.to_string().contains("prefer"), "{err}");
            assert!(global_get("interfaces").is_none(), "a refused set writes nothing");
        });
    }

    /// `set <key> --reset` resets THAT key. It used to reset every setting,
    /// which is not what the help's `tunlion set relay --reset` example said.
    #[test]
    fn reset_with_a_key_resets_only_that_key() {
        with_tmp_cfg(|| {
            set("relay", "always", None).unwrap();
            set("auto-extract", "on", None).unwrap();
            block_on(run_set(Some("relay"), None, &[], false, true, false, false, false, false, false)).unwrap();
            let (relay, origin) = resolve(find("relay").unwrap(), None);
            assert_eq!(relay, "auto");
            assert!(matches!(origin, Origin::Default));
            assert!(get_bool("auto-extract", None), "an unnamed key was reset too");
            // --unset is the same single-key reset.
            block_on(run_set(Some("auto-extract"), None, &[], false, false, true, false, false, false, false)).unwrap();
            assert!(!get_bool("auto-extract", None));
        });
    }

    #[test]
    fn set_unset_and_reset_parse_as_documented() {
        use clap::Parser;
        let parse = |a: &[&str]| crate::Cli::try_parse_from(std::iter::once("tunlion").chain(a.iter().copied()));
        assert!(parse(&["set", "relay", "--unset"]).is_ok());
        assert!(parse(&["set", "relay", "--reset"]).is_ok());
        assert!(parse(&["set", "--reset", "--yes"]).is_ok(), "the global --yes reaches set");
        assert!(parse(&["set", "--unset"]).is_err(), "--unset needs a key");
        assert!(parse(&["set", "relay", "always", "--unset"]).is_err());
        assert!(parse(&["set", "prefer", "wl1", "--hard"]).is_ok());
        // The app window's argv: the value after `--`, so one that starts
        // with a dash is a value, not a flag.
        assert!(parse(&["set", "shell-program", "--", "-l bash"]).is_ok());
        assert!(parse(&["set", "shell-program", "-l bash"]).is_err(), "without `--` it reads as a flag");
        assert!(parse(&["set", "prefer", "--hard", "--", "eth0"]).is_ok());
        assert!(parse(&["set", "relay", "--peer", "studio", "--", "always"]).is_ok());
        let cli = parse(&["set", "--reset", "--yes", "--json"]).unwrap();
        assert!(cli.yes && cli.json, "set no longer shadows the global --yes/--json");
    }

    /// `set --json` carries what the app's settings screen needs to edit every
    /// key without a copy of this registry: its kind, its values, whether
    /// `--peer` applies, its menu group, and prefer's strength.
    #[test]
    fn the_json_readout_says_how_to_edit_every_key() {
        with_tmp_cfg(|| {
            set_with("prefer", "eth0", None, true).unwrap();
            let mut peers = serde_json::Map::new();
            peers.insert("studio".into(), json!({"relay": "never"}));
            let rows = readout_json(&peers);
            let rows = rows.as_array().unwrap();
            let global: Vec<&Value> = rows.iter().filter(|r| r["scope"] == "global").collect();
            assert_eq!(global.len(), registry().len(), "one global row per key");
            for (s, r) in registry().iter().zip(&global) {
                assert_eq!(r["key"], s.key);
                let kind = r["kind"].as_str().unwrap();
                assert!(["bool", "enum", "path", "list", "text"].contains(&kind), "{}: {kind}", s.key);
                assert_eq!(kind == "enum", !r["choices"].as_array().unwrap().is_empty(), "{}", s.key);
                assert_eq!(r["per_device"], s.scope == ScopeKind::GlobalOrPeer, "{}", s.key);
                assert_eq!(r["group"], crate::set_menu::group_of(s.key), "{}", s.key);
            }
            let by = |k: &str| global.iter().find(|r| r["key"] == k).unwrap();
            assert_eq!(by("auto-extract")["kind"], "bool");
            assert_eq!(by("relay")["choices"], json!(["auto", "always", "never"]));
            assert_eq!(by("verbosity")["kind"], "enum", "the menu's fixed words");
            assert_eq!(by("drop-dir")["kind"], "path");
            assert_eq!(by("prefer")["strength"], "hard");
            assert!(by("relay").get("strength").is_none());
            let peer: Vec<&Value> = rows.iter().filter(|r| r["scope"] == "peer:studio").collect();
            assert_eq!(peer.len(), 1);
            assert_eq!(peer[0]["key"], "relay");
            assert_eq!(peer[0]["value"], "never");
            assert_eq!(peer[0]["origin"], "peer:studio");
        });
    }
}

#[cfg(test)]
mod lend_tests {
    use super::validate_lend;

    #[test]
    fn shell_user_is_a_list_of_account_names() {
        assert_eq!(validate_lend("builder, root,builder").unwrap(), "builder,root");
        assert_eq!(validate_lend("").unwrap(), "");
        assert!(validate_lend("-p").is_err(), "an option is not a name");
        assert!(validate_lend("a/b").is_err());
        assert!(validate_lend("builder,--help").is_err());
    }
}

#[cfg(test)]
mod transports_tests {
    use super::validate_transports;

    #[test]
    fn transports_accepts_auto_and_lists_with_direct_and_relay() {
        assert_eq!(validate_transports("auto").unwrap(), "auto");
        assert_eq!(validate_transports("").unwrap(), "auto");
        assert_eq!(validate_transports(" Direct, relay ").unwrap(), "direct,relay");
        assert_eq!(validate_transports("lan,direct,relay").unwrap(), "lan,direct,relay");
        assert!(validate_transports("lan,direct").is_err(), "relay may not be dropped here");
        assert!(validate_transports("lan,relay").is_err(), "direct may not be dropped here");
        assert!(validate_transports("lan,direct,relay,bluetooth").is_err());
    }

    /// The transport keeps tunlion's overlay ranges out of signaled candidates
    /// by a copy of the prefixes; this pins the copy to the source.
    #[test]
    fn transport_overlay_prefixes_match_the_overlay_crate() {
        assert_eq!(
            filament_transport::direct::OVERLAY_PREFIXES,
            [filament_overlay::prefix_cidr().as_str(), filament_overlay::prefix_v4_cidr().as_str()]
        );
    }
}
