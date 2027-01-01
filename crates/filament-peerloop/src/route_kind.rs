//! What kind of path a link rides. The daemon names a link's route with a
//! free label (`lan`, `direct-quic`, `holepunched`, `direct over eth0`,
//! `relay`, `relayed`, `unknown`); this is the one place that reads it. Every
//! reader (the devices row, `reach`, the core's link probe, the tray) asks
//! here and gets `lan`, `direct` or `relay`, or nothing for a label it does
//! not know: it says less rather than guess.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    /// Met by local discovery, no server.
    Lan,
    /// A direct path (QUIC, a hole-punched pair, a direct ICE pair).
    Direct,
    /// Carried by a relay (TURN).
    Relay,
}

impl RouteKind {
    /// The kind a route label names.
    pub fn parse(label: &str) -> Option<RouteKind> {
        match label {
            "lan" => Some(RouteKind::Lan),
            "relay" | "relayed" => Some(RouteKind::Relay),
            // A relayed QUIC link (`relay::servers::route_label`).
            l if l.starts_with("relay via ") => Some(RouteKind::Relay),
            "holepunched" => Some(RouteKind::Direct),
            l if l.starts_with("lan (") => Some(RouteKind::Lan),
            l if l.starts_with("direct") => Some(RouteKind::Direct),
            _ => None,
        }
    }

    /// The word the wire carries.
    pub fn word(self) -> &'static str {
        match self {
            RouteKind::Lan => "lan",
            RouteKind::Direct => "direct",
            RouteKind::Relay => "relay",
        }
    }

    /// The kind as people read it ("local network", "direct", "relayed"):
    /// what the phone shows. The desktop's `api_types::route_shown` says the
    /// same words for the wire's kind word (that file may depend on nothing
    /// else, so it cannot call this); `route_words_guard` holds the two equal.
    pub fn shown(self) -> &'static str {
        match self {
            RouteKind::Lan => "local network",
            RouteKind::Direct => "direct",
            RouteKind::Relay => "relayed",
        }
    }

    /// The words `reach` prints for a link's route. The direct links carry
    /// internal labels (`direct-quic`, `holepunched`) that a person should not
    /// read raw; any other label is shown as the daemon said it.
    pub fn reach_words(label: &str) -> String {
        match label {
            "direct-quic" => "direct".to_string(),
            "holepunched" => "direct, hole-punched".to_string(),
            // Local discovery: the link met with no server.
            "lan" => "lan, direct".to_string(),
            // A relayed QUIC link: `relay via <relay>[ over <leg>]`.
            other => match other.strip_prefix("relay via ") {
                Some(rest) => match rest.split_once(" over ") {
                    Some((relay, leg)) => format!("relay ({relay}, over {leg})"),
                    None => format!("relay ({rest})"),
                },
                None => other.to_string(),
            },
        }
    }

    /// Is `label` a relayed path?
    pub fn is_relay(label: &str) -> bool {
        RouteKind::parse(label) == Some(RouteKind::Relay)
    }

    /// Is `label` a direct path between the two devices (`direct-quic`,
    /// `holepunched`, `direct over ...`)? Never a relay (`relay via ...`) and
    /// never a LAN route.
    pub fn is_direct(label: &str) -> bool {
        RouteKind::parse(label) == Some(RouteKind::Direct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_label_the_daemon_makes_has_one_kind() {
        for (label, want) in [
            ("lan", Some("lan")),
            ("lan (direct over wlan0)", Some("lan")),
            ("direct-quic", Some("direct")),
            ("direct over eth0", Some("direct")),
            ("holepunched", Some("direct")),
            ("relay", Some("relay")),
            ("relayed", Some("relay")),
            ("relay via tunlion", Some("relay")),
            ("relay via cloudflare over tls", Some("relay")),
            ("unknown", None),
            ("", None),
        ] {
            assert_eq!(RouteKind::parse(label).map(RouteKind::word), want, "{label:?}");
        }
        assert!(RouteKind::is_relay("relayed") && !RouteKind::is_relay("direct over lo"));
        assert!(!RouteKind::is_relay("relayed-ish"));
        for direct in ["direct-quic", "holepunched", "direct over eth0"] {
            assert!(RouteKind::is_direct(direct), "{direct:?}");
        }
        for not in ["relay via tunlion", "relay via cloudflare over tls", "relay", "lan", "lan (direct over wlan0)", "webrtc", ""] {
            assert!(!RouteKind::is_direct(not), "{not:?}");
        }
    }

    /// Every label a relayed QUIC link can carry reads as relay here, the
    /// one reader of route labels.
    #[test]
    fn every_relayed_quic_label_is_a_relay_route() {
        use filament_transport::relay::servers::{route_label, Leg, RelayName};
        for name in [RelayName::Tunlion, RelayName::Cloudflare] {
            for leg in [Leg::Udp, Leg::Tcp, Leg::Tls] {
                assert!(RouteKind::is_relay(route_label(name, leg)), "{}", route_label(name, leg));
            }
        }
        assert!(RouteKind::is_relay(filament_transport::net::ROUTE_RELAY));
    }

    /// A relayed QUIC link reads like any other route: the kind is relay, and
    /// `reach` names the relay, and the leg when it is a stream.
    #[test]
    fn a_relayed_quic_link_names_its_relay_and_leg() {
        assert_eq!(RouteKind::reach_words("relay via tunlion"), "relay (tunlion)");
        assert_eq!(RouteKind::reach_words("relay via cloudflare over tcp"), "relay (cloudflare, over tcp)");
        assert_eq!(RouteKind::reach_words("relay via tunlion over tls"), "relay (tunlion, over tls)");
        assert_eq!(RouteKind::reach_words("relay"), "relay");
        for leg in ["", " over tcp", " over tls"] {
            let label = format!("relay via tunlion{leg}");
            assert_eq!(RouteKind::parse(&label).map(RouteKind::shown), Some("relayed"));
        }
    }
}
