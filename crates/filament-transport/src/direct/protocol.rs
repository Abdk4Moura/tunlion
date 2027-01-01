//! THE direct link protocol version: one number, [`LINK_PROTOCOL`], that
//! names everything two builds must agree on to link directly. The ALPN both
//! ends offer ([`ALPN`]), the version a transport-offer carries ([`offer`]),
//! and the sentence a peer of another version is refused with
//! ([`VERSION_REFUSAL_LINE`]) are all derived from it, never written apart.
//!
//! Every change to what crosses the wire bumps it: the auth-tag input
//! (`handshake::auth_tag_bound`), the transport key and exporter labels, the
//! offer's fields ([`OFFER_FIELDS`]). A guard test freezes a digest of that
//! format per protocol number (`tests::the_link_format_is_frozen_per_protocol`),
//! so a change of format under an unchanged number fails until the number is
//! bumped. Two builds of different numbers then refuse each other at the
//! handshake (`no_application_protocol`) and at the offer, with one sentence,
//! instead of failing authentication unexplained (0.9.10 pre-releases changed
//! the tag input twice under one ALPN and failed to link).

/// The number itself, as a literal the derived strings are built from (and
/// the version stamp `update` reads from a build it has not run).
#[macro_export]
macro_rules! link_protocol {
    () => {
        5
    };
}

/// The direct link protocol this build speaks.
pub const LINK_PROTOCOL: u32 = crate::link_protocol!();

/// The ALPN of [`LINK_PROTOCOL`]: both ends offer and accept this one alone.
pub(crate) const ALPN: &[u8] = concat!("filament-direct/", crate::link_protocol!()).as_bytes();

/// The handshake's record of a version refusal (`handshake_refusal`), held
/// in a race's refusal slot. It knows neither device nor the other version,
/// so it is never said to a person as it is: the daemon, which knows both,
/// says [`version_refusal_line`] in its place.
pub const VERSION_REFUSAL_LINE: &str = concat!(
    "the other device runs another version of the direct link protocol (this one runs filament-direct/",
    crate::link_protocol!(),
    "); update both devices"
);

/// THE sentence a person is told when a device is refused for speaking
/// another direct link protocol: it names the device and both versions,
/// this build's and the other's (`theirs`, from its transport-offer; None
/// when its offer stated none, a build from before the number). Pure.
pub fn version_refusal_line(device: &str, theirs: Option<u64>) -> String {
    let ours = LINK_PROTOCOL;
    let theirs = match theirs.filter(|v| *v >= u64::from(FIRST_NUMBERED)) {
        Some(v) => format!("direct link protocol {v} (filament-direct/{v})"),
        None => "a direct link protocol from before the versions were numbered".to_string(),
    };
    format!(
        "'{device}' runs {theirs} and this device runs protocol {ours} (filament-direct/{ours}), so they cannot link \
         directly; update both devices to the same tunlion"
    )
}

/// Every field a transport-offer may carry. A new one is a format change:
/// the frozen digest includes this list.
pub const OFFER_FIELDS: &[&str] =
    &["type", "v", "addrs", "ch", "srflx", "server_public", "probe", "relay_only", "port_fixed", "nonce"];

/// The head of every transport-offer this build sends: its type, its
/// protocol version and its candidates. The one constructor (a source guard
/// holds every sender to it), so no sender can state another version.
pub fn offer(addrs: Vec<String>) -> serde_json::Value {
    serde_json::json!({ "type": "transport-offer", "v": LINK_PROTOCOL, "addrs": addrs })
}

/// The first numbered protocol. 0.9.10 pre-releases stated `"v": 1` in
/// their offers under `filament-direct/4` (and earlier): a number below this
/// one names no protocol, it is a build from before the numbering.
pub const FIRST_NUMBERED: u32 = 5;

/// THE check of an offer's stated version (`"v"`, as read where offers are
/// read, `Conn::wire_offer`): whether it is this build's protocol. Another
/// number, or none, is a build this one cannot link directly with. Pure.
pub fn version_is_ours(stated: Option<u64>) -> bool {
    stated == Some(u64::from(LINK_PROTOCOL))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// The format each protocol number stood for, as the digest
    /// [`format_digest`] gives. Append a line when the number is bumped;
    /// never edit one.
    const FORMATS: &[(u32, &str)] = &[(5, "1edaa9a00cfae1c43c3eefec34beb4e101ecb96dff6445dc51f269b8317c7d3f")];

    /// A digest of everything two builds must agree on: the ALPN, the key
    /// and exporter labels, tags for fixed inputs (bound and unbound, with
    /// and without nonces) and the offer's fields.
    fn format_digest() -> String {
        let mut h = Sha256::new();
        h.update(ALPN);
        h.update(super::super::TRANSPORT_KEY_INFO);
        h.update(super::super::KEYING_MATERIAL_LABEL);
        let key = super::super::transport_key("frozen-secret");
        h.update(key);
        let km = [0x5au8; 32];
        for who in ["dialer", "acceptor"] {
            h.update(super::super::auth_tag(&key, &km, who));
            for nonces in [None, Some(("dn", "an"))] {
                let ids = super::super::LinkIds { dialer: "uid-d", acceptor: "uid-a", nonces };
                h.update(super::super::auth_tag_bound(&key, &km, who, ids));
            }
        }
        for f in OFFER_FIELDS {
            h.update(f.as_bytes());
            h.update([0]);
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// THE guard: the wire format may change only with a new protocol
    /// number. A change under the same number fails here.
    #[test]
    fn the_link_format_is_frozen_per_protocol() {
        let got = format_digest();
        let frozen = FORMATS.iter().find(|(n, _)| *n == LINK_PROTOCOL).map(|(_, d)| *d);
        assert_eq!(
            frozen,
            Some(got.as_str()),
            "the direct link format changed (digest {got}) under LINK_PROTOCOL {LINK_PROTOCOL}: bump LINK_PROTOCOL \
             and append ({}, \"{got}\") to FORMATS; two builds that disagree then refuse each other by version",
            LINK_PROTOCOL + 1
        );
        for (i, (n, d)) in FORMATS.iter().enumerate() {
            assert!(FORMATS[..i].iter().all(|(m, e)| m < n && e != d), "FORMATS grows: a new number and a new format each time");
        }
    }

    #[test]
    fn everything_named_after_the_protocol_is_derived_from_it() {
        assert_eq!(ALPN, format!("filament-direct/{LINK_PROTOCOL}").as_bytes());
        assert!(VERSION_REFUSAL_LINE.contains(&format!("filament-direct/{LINK_PROTOCOL})")));
        let o = offer(vec!["1.2.3.4:5".into()]);
        assert_eq!(o["v"], LINK_PROTOCOL);
        assert!(version_is_ours(o["v"].as_u64()));
        for k in o.as_object().unwrap().keys() {
            assert!(OFFER_FIELDS.contains(&k.as_str()), "{k} is not an offer field");
        }
    }

    /// A version refusal names the device and both versions.
    #[test]
    fn a_version_refusal_names_the_device_and_both_versions() {
        // A numbered protocol other than this build's (a later one).
        let other = u64::from(LINK_PROTOCOL) + 1;
        let line = version_refusal_line("studio-mac", Some(other));
        assert!(line.contains("'studio-mac'"), "{line}");
        assert!(line.contains(&format!("protocol {other} (filament-direct/{other})")), "{line}");
        assert!(line.contains(&format!("protocol {LINK_PROTOCOL} (filament-direct/{LINK_PROTOCOL})")), "{line}");
        let unnumbered = version_refusal_line("old-box", None);
        assert!(unnumbered.contains("'old-box'") && unnumbered.contains("before the versions were numbered"), "{unnumbered}");
        // A 0.9.10 pre-release stated "v": 1 under filament-direct/4: it is
        // named as unnumbered, never as "protocol 1 (filament-direct/1)".
        for below in 0..u64::from(FIRST_NUMBERED) {
            let l = version_refusal_line("pre-box", Some(below));
            assert!(l.contains("before the versions were numbered") && !l.contains("filament-direct/1)"), "{l}");
        }
        for l in [line, unnumbered] {
            assert!(!l.contains('\u{2014}'), "{l}");
        }
    }

    #[test]
    fn an_offer_of_another_version_is_not_ours() {
        assert!(!version_is_ours(Some(1)));
        assert!(!version_is_ours(None));
        assert!(!version_is_ours(Some(u64::from(LINK_PROTOCOL) + 1)));
    }
}
