//! The UDP port direct connections use: one per device, the same for every
//! peer and every attempt, so a firewalled host opens exactly one port (as
//! tailscaled does with UDP 41641). The daemon's direct listener
//! ([`super::listener`]) binds it; every direct attempt of the daemon dials
//! and accepts on that one socket and advertises its port.
//!
//! The default, 47822, sits next to local discovery's two ports and collides
//! with neither: UDP 47820 carries the discovery beacons
//! (`tunlion_lan::wire::DISCOVERY_PORT`) and UDP 47821 is the lan listener
//! (`tunlion_lan::wire::DEFAULT_LISTEN_PORT`). Kernel WireGuard, when on,
//! listens on 51820.

use std::io;

/// The port direct connections listen on unless the `direct-port` setting
/// names another.
pub const DEFAULT_DIRECT_PORT: u16 = 47822;

/// The setting that names the port (`tunlion set direct-port <port|auto>`).
pub const SETTING: &str = "direct-port";

/// Ports another part of tunlion already binds; a direct port there would
/// always find itself taken.
const RESERVED: &[(u16, &str)] = &[
    (tunlion_lan::wire::DISCOVERY_PORT, "local discovery's beacon port"),
    (tunlion_lan::wire::DEFAULT_LISTEN_PORT, "local discovery's listener port"),
];

/// A `direct-port` value: `Ok(None)` for `auto` (or empty, the default),
/// `Ok(Some(port))` for a port of 1 to 65535 that tunlion does not already
/// use, else why not. The setting's validator and [`wanted`] both read it
/// through here. Pure.
pub fn parse_setting(raw: &str) -> Result<Option<u16>, String> {
    let v = raw.trim();
    if v.is_empty() || v.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    let port = match v.parse::<u32>() {
        Ok(n) if (1..=65535).contains(&n) => n as u16,
        _ => return Err(format!("'{SETTING}' expects a UDP port from 1 to 65535, or auto ({DEFAULT_DIRECT_PORT})")),
    };
    if let Some((_, what)) = RESERVED.iter().find(|(p, _)| *p == port) {
        return Err(format!("UDP {port} is {what}; pick another port for '{SETTING}'"));
    }
    Ok(Some(port))
}

/// The port the setting asks for: its port, or the default for `auto`, for
/// no value, and for a value [`parse_setting`] refuses. Pure.
pub fn wanted(setting: Option<&str>) -> u16 {
    setting.and_then(|s| parse_setting(s).ok().flatten()).unwrap_or(DEFAULT_DIRECT_PORT)
}

/// The port the direct listener asked for and the one it holds. They differ
/// only when the wanted port was taken (another program, or a second tunlion
/// under another config dir) and the listener fell back to an ephemeral port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectPort {
    pub port: u16,
    pub wanted: u16,
}

impl DirectPort {
    pub fn fell_back(&self) -> bool {
        self.port != self.wanted
    }
}

/// THE port decision: bind `wanted`; if that fails (taken, or not permitted),
/// bind an ephemeral port instead, so the daemon always starts. `bind` binds
/// the given port (0 = any) and returns what it made and the port it got.
/// Fails only when even an ephemeral port cannot be bound.
pub fn choose<T>(wanted: u16, mut bind: impl FnMut(u16) -> io::Result<(T, u16)>) -> io::Result<(T, DirectPort)> {
    match bind(wanted) {
        Ok((t, port)) => Ok((t, DirectPort { port, wanted })),
        Err(_) => {
            let (t, port) = bind(0)?;
            Ok((t, DirectPort { port, wanted }))
        }
    }
}

/// What the daemon's log and `tunlion doctor` say about the port when it is
/// not the one asked for, else nothing. One wording for both. Pure.
pub fn fallback_note(p: &DirectPort) -> Option<String> {
    p.fell_back().then(|| {
        format!(
            "UDP {} is in use by another program, so direct connections use UDP {} until the daemon restarts; a firewall rule for {} does not cover them",
            p.wanted, p.port, p.wanted
        )
    })
}

/// The daemon's direct port as its `cap-status` reply carries it: `null`
/// when it runs no direct listener.
pub fn report(context: &crate::TransportContext) -> serde_json::Value {
    match context.direct_listener() {
        Some(l) => serde_json::json!({ "port": l.port().port, "wanted": l.port().wanted }),
        None => serde_json::Value::Null,
    }
}

/// [`report`] read back (`tunlion doctor`). Pure.
pub fn from_report(v: &serde_json::Value) -> Option<DirectPort> {
    Some(DirectPort {
        port: u16::try_from(v["port"].as_u64()?).ok()?,
        wanted: u16::try_from(v["wanted"].as_u64()?).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_and_nothing_mean_the_default() {
        assert_eq!(wanted(None), DEFAULT_DIRECT_PORT);
        assert_eq!(wanted(Some("auto")), DEFAULT_DIRECT_PORT);
        assert_eq!(wanted(Some("AUTO")), DEFAULT_DIRECT_PORT);
        assert_eq!(wanted(Some("")), DEFAULT_DIRECT_PORT);
        assert_eq!(DEFAULT_DIRECT_PORT, 47822);
    }

    #[test]
    fn the_setting_names_the_port() {
        assert_eq!(wanted(Some("41641")), 41641);
        assert_eq!(wanted(Some(" 1 ")), 1);
        assert_eq!(wanted(Some("65535")), 65535);
        // A value the validator refuses never reaches a bind: the default does.
        assert_eq!(wanted(Some("0")), DEFAULT_DIRECT_PORT);
        assert_eq!(wanted(Some("65536")), DEFAULT_DIRECT_PORT);
        assert_eq!(wanted(Some("47821")), DEFAULT_DIRECT_PORT);
    }

    #[test]
    fn the_setting_takes_a_port_or_auto_and_nothing_else() {
        assert_eq!(parse_setting("auto"), Ok(None));
        assert_eq!(parse_setting("41641"), Ok(Some(41641)));
        for bad in ["0", "65536", "-1", "udp", "4164x", "1.5", "99999999999"] {
            assert!(parse_setting(bad).is_err(), "{bad} accepted");
        }
        for taken in [47820, 47821] {
            let e = parse_setting(&taken.to_string()).unwrap_err();
            assert!(e.contains("local discovery"), "{e}");
        }
    }

    #[test]
    fn the_default_collides_with_no_port_tunlion_binds() {
        assert!(parse_setting(&DEFAULT_DIRECT_PORT.to_string()).is_ok());
        assert_ne!(DEFAULT_DIRECT_PORT, tunlion_lan::wire::DISCOVERY_PORT);
        assert_ne!(DEFAULT_DIRECT_PORT, tunlion_lan::wire::DEFAULT_LISTEN_PORT);
    }

    #[test]
    fn a_free_port_is_held_as_asked() {
        let (_, p) = choose(47822, |port| Ok(((), port))).unwrap();
        assert_eq!(p, DirectPort { port: 47822, wanted: 47822 });
        assert!(!p.fell_back());
        assert_eq!(fallback_note(&p), None);
    }

    #[test]
    fn a_taken_port_falls_back_to_an_ephemeral_one_and_says_so() {
        let mut asked = Vec::new();
        let (_, p) = choose(47822, |port| {
            asked.push(port);
            if port == 0 { Ok(((), 51234)) } else { Err(io::Error::from(io::ErrorKind::AddrInUse)) }
        })
        .unwrap();
        assert_eq!(asked, vec![47822, 0]);
        assert_eq!(p, DirectPort { port: 51234, wanted: 47822 });
        let note = fallback_note(&p).unwrap();
        assert!(note.contains("UDP 47822") && note.contains("UDP 51234"), "{note}");
        assert!(!note.contains('\u{2014}'), "no em dash in user text: {note}");
    }

    #[test]
    fn a_real_taken_port_falls_back() {
        let holder = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let taken = holder.local_addr().unwrap().port();
        let (sock, p) = choose(taken, |port| {
            let s = std::net::UdpSocket::bind(("0.0.0.0", port))?;
            let got = s.local_addr()?.port();
            Ok((s, got))
        })
        .unwrap();
        assert!(p.fell_back());
        assert_eq!(p.wanted, taken);
        assert_eq!(sock.local_addr().unwrap().port(), p.port);
        assert_ne!(p.port, 0);
    }

    #[test]
    fn the_report_reads_back() {
        let p = DirectPort { port: 40000, wanted: 47822 };
        let v = serde_json::json!({ "port": p.port, "wanted": p.wanted });
        assert_eq!(from_report(&v), Some(p));
        assert_eq!(from_report(&serde_json::Value::Null), None);
    }
}
