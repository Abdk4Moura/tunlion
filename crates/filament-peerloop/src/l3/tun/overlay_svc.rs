//! The Windows overlay service: the only part of tunlion that runs as SYSTEM.
//!
//! A Wintun adapter, its addresses, its routes and the DNS client's NRPT
//! rules need Administrator, and the daemon runs as the user. The service is
//! the Windows counterpart of the macOS network helper (`utun_helper`): it is
//! installed once, with an administrator's approval, for ONE Windows account
//! (the one that installed it), from `%ProgramFiles%\tunlion` (its own copy of
//! tunlion.exe and wintun.dll, never the per-user install). It holds no keys
//! and reads no tunlion config.
//!
//! The user's daemon connects to [`PIPE`]. The pipe's DACL admits only that
//! account's SID and SYSTEM, and the service checks the connecting process's
//! token SID again. One session at a time. The protocol is the macOS
//! helper's, word for word: the same [`utun_helper::parse`] and
//! [`utun_helper::validate`] decide every request (`open`, `addr`,
//! `route add|del`, `dns set|clear`, `exit ...`), so both helpers enforce the
//! same bounds: overlay addresses only, routes inside the overlay, private
//! space or the install-time allowlist, no default routes, nothing that
//! overlaps another interface, a mesh label the public DNS does not know.
//!
//! The difference is the packets. A utun descriptor can be handed to another
//! process; a Wintun session cannot (its rings are mapped into the process
//! that started it). So the service owns the session and the packets cross
//! the same pipe, framed (see [`frame_header`]): each frame is one kind byte,
//! a big-endian u16 length, and the body. `C` frames are request and reply
//! lines; `P` frames are IP packets, in both directions, after `open`.
//!
//! When the connection ends (daemon stop, crash, logoff), the service removes
//! the NRPT rules it set and closes the adapter, which Wintun deletes with
//! its addresses and routes: the machine keeps its normal internet.
//!
//! Parsing, framing and the access rules are pure and tested on every
//! platform; the pipe, the SCM query and Wintun are the Windows shell below.

use tunlion_access::Prefix;

/// The service name in the SCM.
pub const SERVICE: &str = "tunlion-overlay";
/// Its display name.
pub const DISPLAY: &str = "tunlion overlay";
/// Where the service listens.
pub const PIPE: &str = r"\\.\pipe\tunlion-overlay";
/// The folder under `%ProgramFiles%` the service runs from.
pub const INSTALL_DIR: &str = "tunlion";
/// The Windows account SID of LocalSystem, which the service runs as.
pub const SYSTEM_SID: &str = "S-1-5-18";

/// The service's protocol and behaviour version, recorded in its command
/// line at install. Bump it only when what the service accepts or does
/// changes. 1: the macOS helper's protocol 5 requests (exit refused), framed
/// with packets on one pipe.
pub const PROTOCOL: u32 = 1;

/// Why an `exit` request is refused on Windows even when the installer
/// allowed exit nodes: the service does not carry them out yet.
pub const EXIT_NOT_BUILT: &str = "exit nodes through the Windows overlay service are not built yet";

/// Frame kinds.
pub const FRAME_CONTROL: u8 = b'C';
pub const FRAME_PACKET: u8 = b'P';
/// Bytes before each frame's body.
pub const FRAME_HEADER: usize = 3;
/// Longest control line either side sends (a reply carries an error text).
pub const MAX_CONTROL: usize = 2048;

/// Where this daemon's kernel overlay comes from on Windows. The one
/// decision; `kernel_rights`, `l3_blocker` and `KernelTun::open` read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Elevated, from a folder only administrators can change: Wintun here.
    Own,
    /// The overlay service installed for this Windows user.
    Service,
    /// Elevated from a folder this user can change, and no service: refused.
    UserWritable,
    /// Not elevated and no service: one administrator approval adds it.
    Missing,
}

/// [`Source`] from this process's three facts: is it elevated, does its
/// tunlion.exe sit in a folder the user can change, is the overlay service
/// installed for this user. Pure.
pub fn source_from(elevated: bool, user_writable: bool, service: bool) -> Source {
    match (elevated, user_writable, service) {
        (true, false, _) => Source::Own,
        (_, _, true) => Source::Service,
        (true, true, false) => Source::UserWritable,
        (false, _, false) => Source::Missing,
    }
}

/// The header of a frame of `kind` carrying `len` bytes. Pure.
pub fn frame_header(kind: u8, len: usize) -> Result<[u8; FRAME_HEADER], String> {
    check_frame(kind, len)?;
    let l = (len as u16).to_be_bytes();
    Ok([kind, l[0], l[1]])
}

/// A received header: its kind and body length, or why the stream is not
/// this protocol (the session then ends). Pure.
pub fn parse_header(h: [u8; FRAME_HEADER]) -> Result<(u8, usize), String> {
    let len = u16::from_be_bytes([h[1], h[2]]) as usize;
    check_frame(h[0], len)?;
    Ok((h[0], len))
}

fn check_frame(kind: u8, len: usize) -> Result<(), String> {
    match kind {
        FRAME_CONTROL if len > MAX_CONTROL => Err(format!("a control line of {len} bytes")),
        FRAME_CONTROL => Ok(()),
        FRAME_PACKET if len == 0 || len > u16::MAX as usize => Err(format!("a packet of {len} bytes")),
        FRAME_PACKET => Ok(()),
        k => Err(format!("unknown frame kind {k:#04x}")),
    }
}

/// A Windows user account SID the service may serve: a local or domain
/// account (`S-1-5-21-...`) or an Entra ID one (`S-1-12-1-...`). Never a
/// well-known or service SID (SYSTEM, LOCAL SERVICE, a group). Pure.
pub fn user_sid_ok(sid: &str) -> bool {
    let rest = sid.strip_prefix("S-1-5-21-").or_else(|| sid.strip_prefix("S-1-12-1-"));
    rest.is_some_and(|r| {
        let parts: Vec<&str> = r.split('-').collect();
        (2..=8).contains(&parts.len())
            && parts.iter().all(|p| !p.is_empty() && p.len() <= 10 && p.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Only the account the service was installed for may hold a session. Pure.
pub fn sid_allowed(peer: Option<&str>, owner: &str) -> bool {
    user_sid_ok(owner) && peer == Some(owner)
}

/// The pipe's security descriptor: owned by SYSTEM, full access for SYSTEM,
/// read and write (no new pipe instances: no FILE_CREATE_PIPE_INSTANCE) for
/// the owner, nobody else; protected from inheritance. Pure.
pub fn pipe_sddl(owner: &str) -> Result<String, String> {
    if !user_sid_ok(owner) {
        return Err(format!("{owner} is not a user account SID"));
    }
    Ok(format!("O:SYG:SYD:P(A;;GA;;;SY)(A;;0x12019b;;;{owner})"))
}

/// What the service is installed with (its command line after
/// `overlay-service serve`), and what `overlay-service install` takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceOptions {
    /// The account it serves.
    pub owner: String,
    /// Public prefixes it may route (`--allow-route`).
    pub allow: Vec<Prefix>,
    /// Exit nodes allowed at install (`--allow-exit`).
    pub exits: bool,
    /// The adapter it creates.
    pub adapter: String,
    /// The protocol it was installed with, when recorded.
    pub protocol: Option<u32>,
}

/// An adapter name the service may create: 1 to 32 of `A-Z a-z 0-9 - _`. Pure.
pub fn adapter_name_ok(name: &str) -> bool {
    (1..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `--owner-sid <sid>` (required unless `owner_default` gives it),
/// `--allow-route <prefix>` (repeatable), `--allow-exit`, `--adapter <name>`,
/// `--protocol <n>`. Strict: nothing else. Pure.
pub fn parse_options(args: &[&str], owner_default: Option<&str>) -> Result<ServiceOptions, String> {
    let mut o = ServiceOptions {
        owner: owner_default.unwrap_or_default().to_string(),
        allow: Vec::new(),
        exits: false,
        adapter: crate::mesh::IFNAME.to_string(),
        protocol: None,
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if *flag == "--allow-exit" {
            o.exits = true;
            continue;
        }
        let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match *flag {
            "--owner-sid" if user_sid_ok(v) => o.owner = v.to_string(),
            "--owner-sid" => return Err(format!("--owner-sid {v}: not a user account SID")),
            "--allow-route" => o.allow.push(super::utun_helper::install_allow_route(v)?),
            "--adapter" if adapter_name_ok(v) => o.adapter = v.to_string(),
            "--adapter" => return Err(format!("--adapter {v}: 1 to 32 letters, digits, - or _")),
            "--protocol" => o.protocol = Some(v.parse().map_err(|_| "--protocol must be a number".to_string())?),
            other => return Err(format!("unknown option {other}")),
        }
    }
    if !user_sid_ok(&o.owner) {
        return Err("--owner-sid is required".into());
    }
    Ok(o)
}

/// The arguments the service runs with (after the binary), recording this
/// build's [`PROTOCOL`]. [`parse_options`] reads them back. Pure.
pub fn service_args(o: &ServiceOptions) -> Vec<String> {
    let mut a = vec!["overlay-service".into(), "serve".into(), "--owner-sid".into(), o.owner.clone()];
    a.extend(["--protocol".into(), PROTOCOL.to_string(), "--adapter".into(), o.adapter.clone()]);
    for p in &o.allow {
        a.extend(["--allow-route".into(), p.to_string()]);
    }
    if o.exits {
        a.push("--allow-exit".into());
    }
    a
}

/// The SCM command line: the quoted binary, then [`service_args`]. Every
/// argument is a validated token without spaces or quotes. Pure.
pub fn image_path(binary: &str, o: &ServiceOptions) -> String {
    format!("\"{binary}\" {}", service_args(o).join(" "))
}

/// An installed command line read back: its binary and its options. `None`
/// when it is not one [`image_path`] writes. Pure.
pub fn parse_image_path(cmd: &str) -> Option<(String, ServiceOptions)> {
    let rest = cmd.trim().strip_prefix('"')?;
    let (binary, args) = rest.split_once('"')?;
    let words: Vec<&str> = args.split_whitespace().collect();
    let ["overlay-service", "serve", opts @ ..] = words.as_slice() else { return None };
    Some((binary.to_string(), parse_options(opts, None).ok()?))
}

/// What to tell the person about an installed service, read from its
/// command line, for this account (`me`): nothing when it serves this
/// account with this protocol; else why `tunlion up --install` would
/// replace it. Pure.
pub fn image_note(cmd: Option<&str>, me: &str) -> Option<String> {
    let Some((_, o)) = cmd.and_then(parse_image_path) else {
        return Some("the overlay service is not one this tunlion installs; refresh it: tunlion up --install".into());
    };
    if o.owner != me {
        return Some("the overlay service serves another Windows account; install it for this one: tunlion up --install".into());
    }
    match o.protocol {
        Some(p) if p == PROTOCOL => None,
        Some(p) => Some(format!(
            "the overlay service speaks protocol {p}, this tunlion needs {PROTOCOL}; refresh it: tunlion up --install"
        )),
        None => Some(format!("the overlay service predates protocol {PROTOCOL}; refresh it: tunlion up --install")),
    }
}

/// Does the installed service (its command line) serve account `me`? Pure.
pub fn serves(cmd: Option<&str>, me: &str) -> bool {
    cmd.and_then(parse_image_path).is_some_and(|(_, o)| o.owner == me)
}

#[cfg(windows)]
mod shell;
#[cfg(windows)]
pub use shell::{attach, attached, current_user_sid, installed_image_path, request, serve, serves_this_user, Attached};

/// No Windows: no service.
#[cfg(not(windows))]
pub fn serves_this_user() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANN: &str = "S-1-5-21-3623811015-3361044348-30300820-1013";
    const BOB: &str = "S-1-5-21-3623811015-3361044348-30300820-1014";

    /// The one source decision, every row.
    #[test]
    fn the_overlay_source_is_decided_once() {
        use Source::*;
        let rows = [
            ((true, false, false), Own),
            ((true, false, true), Own),
            ((true, true, true), Service),
            ((false, false, true), Service),
            ((true, true, false), UserWritable),
            ((false, false, false), Missing),
            ((false, true, false), Missing),
        ];
        for ((e, u, s), want) in rows {
            assert_eq!(source_from(e, u, s), want, "elevated {e}, user-writable {u}, service {s}");
        }
    }

    #[test]
    fn frames_carry_lines_and_packets_only() {
        assert_eq!(frame_header(FRAME_CONTROL, 4).unwrap(), [b'C', 0, 4]);
        assert_eq!(frame_header(FRAME_PACKET, 1500).unwrap(), [b'P', 0x05, 0xdc]);
        assert_eq!(parse_header([b'P', 0xff, 0xff]).unwrap(), (FRAME_PACKET, 65535));
        assert_eq!(parse_header([b'C', 0, 0]).unwrap(), (FRAME_CONTROL, 0));
        assert!(parse_header([b'P', 0, 0]).is_err(), "an empty packet");
        assert!(parse_header([b'C', 0x08, 0x01]).is_err(), "a control line over the cap");
        assert!(frame_header(FRAME_PACKET, 65536).is_err());
        for k in 0..=255u8 {
            if k != FRAME_CONTROL && k != FRAME_PACKET {
                assert!(parse_header([k, 0, 1]).is_err(), "kind {k}");
            }
        }
    }

    #[test]
    fn only_user_account_sids_are_served() {
        for ok in [ANN, "S-1-12-1-1234567890-1234567890-1234567890-1234567890", "S-1-5-21-1-2-3-500"] {
            assert!(user_sid_ok(ok), "{ok}");
        }
        for bad in [
            SYSTEM_SID,
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-32-544",
            "S-1-1-0",
            "S-1-5-21-",
            "S-1-5-21-1",
            "S-1-5-21-1--2",
            "S-1-5-21-1-2 3",
            "S-1-5-21-1-2;(A;;GA;;;WD)",
            "s-1-5-21-1-2-3",
            "S-1-5-21-12345678901-2-3",
            "",
        ] {
            assert!(!user_sid_ok(bad), "{bad}");
        }
    }

    /// The installing account only: not another account, not SYSTEM, not
    /// an unidentified client.
    #[test]
    fn only_the_installing_account_may_connect() {
        assert!(sid_allowed(Some(ANN), ANN));
        assert!(!sid_allowed(Some(BOB), ANN));
        assert!(!sid_allowed(None, ANN));
        assert!(!sid_allowed(Some(SYSTEM_SID), ANN));
        assert!(!sid_allowed(Some(SYSTEM_SID), SYSTEM_SID), "never installed for SYSTEM");
    }

    #[test]
    fn the_pipe_admits_system_and_the_owner_only() {
        let sddl = pipe_sddl(ANN).unwrap();
        assert_eq!(sddl, format!("O:SYG:SYD:P(A;;GA;;;SY)(A;;0x12019b;;;{ANN})"));
        // 0x12019b is FILE_GENERIC_READ | FILE_GENERIC_WRITE without
        // FILE_APPEND_DATA, which on a pipe is FILE_CREATE_PIPE_INSTANCE.
        assert_eq!(0x12019bu32 & 0x4, 0);
        assert_eq!(0x120089u32 | 0x120116, 0x12019f);
        assert!(pipe_sddl("S-1-1-0").is_err(), "never Everyone");
        assert!(pipe_sddl("S-1-5-21-1-2)(A;;GA;;;WD").is_err(), "no SDDL injection");
    }

    #[test]
    fn options_are_strict_and_round_trip() {
        let o = parse_options(&["--owner-sid", ANN, "--allow-route", "203.0.113.0/24", "--allow-exit"], None).unwrap();
        assert_eq!(o.owner, ANN);
        assert_eq!(o.adapter, crate::mesh::IFNAME);
        assert!(o.exits);
        let cmd = image_path(r"C:\Program Files\tunlion\tunlion.exe", &o);
        assert!(cmd.starts_with("\"C:\\Program Files\\tunlion\\tunlion.exe\" overlay-service serve --owner-sid "), "{cmd}");
        let (bin, back) = parse_image_path(&cmd).unwrap();
        assert_eq!(bin, r"C:\Program Files\tunlion\tunlion.exe");
        assert_eq!(back, ServiceOptions { protocol: Some(PROTOCOL), ..o.clone() });
        assert!(!parse_options(&["--owner-sid", ANN], None).unwrap().exits, "exit nodes only when allowed");
        assert_eq!(parse_options(&["--adapter", "tlsvc0"], Some(ANN)).unwrap().adapter, "tlsvc0");
        for bad in [
            &[][..],
            &["--owner-sid", SYSTEM_SID],
            &["--owner-sid", ANN, "--allow-route", "0.0.0.0/0"],
            &["--owner-sid", ANN, "--allow-route", "1.0.0.0/7"],
            &["--owner-sid", ANN, "--allow-route"],
            &["--owner-sid", ANN, "--adapter", "a b"],
            &["--owner-sid", ANN, "--adapter", "x\"y"],
            &["--owner-sid", ANN, "--protocol", "one"],
            &["--owner-sid", ANN, "--interface", "eth0"],
        ] {
            assert!(parse_options(bad, None).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_installed_service_is_current_for_its_account_and_protocol() {
        let o = parse_options(&["--owner-sid", ANN, "--allow-exit"], None).unwrap();
        let cmd = image_path(r"C:\Program Files\tunlion\tunlion.exe", &o);
        assert_eq!(image_note(Some(&cmd), ANN), None);
        assert!(serves(Some(&cmd), ANN));
        assert!(!serves(Some(&cmd), BOB));
        assert!(!serves(None, ANN));
        assert!(image_note(Some(&cmd), BOB).unwrap().contains("another Windows account"));
        let older = cmd.replace(&format!("--protocol {PROTOCOL}"), "--protocol 0");
        assert!(image_note(Some(&older), ANN).unwrap().contains("protocol 0"));
        let unrecorded = cmd.replace(&format!("--protocol {PROTOCOL} "), "");
        assert!(image_note(Some(&unrecorded), ANN).unwrap().contains("predates"));
        assert!(image_note(Some("\"C:\\x.exe\" something else"), ANN).unwrap().contains("not one this tunlion installs"));
        assert!(image_note(None, ANN).is_some());
    }

    /// The service decides every request with the macOS helper's parser and
    /// validator: table of what a same-account client may and may not ask.
    #[test]
    fn the_service_validates_every_request_as_the_macos_helper_does() {
        use super::super::utun_helper::{parse, validate, Host};
        use std::net::IpAddr;
        let me6: IpAddr = "fdf1:1af7:c30d:1:2:3:4:5".parse().unwrap();
        let own = vec![me6];
        let lan: Vec<IpAddr> = vec!["192.168.1.20".parse().unwrap(), me6];
        let subnets: Vec<Prefix> = vec!["192.168.1.0/24".parse().unwrap()];
        let allow: Vec<Prefix> = vec!["203.0.113.0/24".parse().unwrap()];
        let host = |exits: bool| Host {
            addrs: &lan,
            subnets: &subnets,
            routes: &[],
            own: &own,
            own_pins: &[],
            own_if: Some("17"),
            allow: &allow,
            allow_exit: exits,
            resolver_domains: &[],
            upstream: [crate::l3::dns::Upstream::Absent; 2],
        };
        let check = |line: &str, opened: bool, exits: bool| parse(line).and_then(|r| validate(&r, opened, &host(exits)));
        let v4 = filament_overlay::prefix_v4_cidr();
        let v6 = filament_overlay::prefix_cidr();
        for ok in [
            format!("route add {v6}"),
            format!("route add {v4}"),
            "route add 10.20.0.0/16".into(),
            "route add 203.0.113.0/24".into(),
            "dns set lion".into(),
            "dns clear".into(),
        ] {
            assert_eq!(check(&ok, true, false), Ok(()), "{ok}");
            assert!(check(&ok, false, false).is_err(), "nothing before open: {ok}");
        }
        for refused in [
            "route add 0.0.0.0/0",
            "route add 0.0.0.0/1",
            "route add 128.0.0.0/1",
            "route add ::/0",
            "route add 8.8.8.0/24",
            "route add 192.168.1.0/24",
            "route add 127.0.0.0/8",
            "route add 10.0.0.1/8",
            "addr 192.168.1.20/32",
            "dns set com.example",
            "exit on 4",
            "exit pin 162.35.114.254/32",
            "open 2001:db8::1/128 1420",
            "netsh interface ipv4 set",
            "route add 10.0.0.0/8 interface=eth0",
        ] {
            assert!(check(refused, true, false).is_err(), "{refused}");
        }
        // Exit requests pass validation only with --allow-exit; the service
        // then refuses them itself (EXIT_NOT_BUILT).
        assert_eq!(check("exit on 46", true, true), Ok(()));
        assert!(check("exit on 46", true, false).unwrap_err().contains("not allowed when the network helper was installed"));
        // Any line at all: never a panic, and only the grammar's forms pass.
        let mut seed = 0x9e3779b97f4a7c15u64;
        let alphabet = b"opendradsutexic 0123456789abcdef.:/-_\"";
        for _ in 0..20_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let len = (seed % 48) as usize;
            let line: String = (0..len)
                .map(|i| alphabet[((seed >> (i % 56)) as usize).wrapping_add(i) % alphabet.len()] as char)
                .collect();
            if let Ok(req) = parse(&line) {
                let _ = validate(&req, true, &host(false));
            }
        }
    }
}
