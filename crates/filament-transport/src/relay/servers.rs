//! Which TURN servers a relayed link uses, in what order, over which leg, and
//! what each is known to do (docs/design/quic-over-turn.md, 4.1 and 4.6). The
//! one place these are decided.
//!
//! - Order: the config's order. `/api/config` lists our coturn before
//!   Cloudflare (`edge/signal/src/config.ts`, `backend/config.py`), which is
//!   the owner's decision 8.2.
//! - Legs: UDP first, then TCP, then TLS, each server's own URLs.
//! - Relay to relay: our coturn forwards a sustained flow between two of its
//!   own allocations; Cloudflare cuts one off after about a second (step 0,
//!   section 10). Only a capable server carries a relay-to-relay pair.

use std::net::SocketAddr;

use webrtc::ice::url::{ProtoType, SchemeType, Url};
use webrtc::ice_transport::ice_server::RTCIceServer;

use super::turn_client::Credentials;

/// How we reach a TURN server. The allocation is a UDP relay either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Leg {
    Udp,
    Tcp,
    Tls,
}

impl Leg {
    pub fn label(self) -> &'static str {
        match self {
            Leg::Udp => "udp",
            Leg::Tcp => "tcp",
            Leg::Tls => "tls",
        }
    }
}

/// Who runs a TURN server, as far as a person needs to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayName {
    /// Our own coturn.
    Tunlion,
    Cloudflare,
}

impl RelayName {
    /// The name `reach`, `doctor` and `devices` show.
    pub fn shown(self) -> &'static str {
        match self {
            RelayName::Tunlion => "tunlion",
            RelayName::Cloudflare => "cloudflare",
        }
    }

    /// The relay's name from its host. We configure two kinds of TURN server,
    /// so anything not Cloudflare's is ours.
    pub fn of_host(host: &str) -> RelayName {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if h == "cloudflare.com" || h.ends_with(".cloudflare.com") {
            RelayName::Cloudflare
        } else {
            RelayName::Tunlion
        }
    }

    /// Does this relay forward a sustained flow between two of its own
    /// allocations? Measured in step 0 (design section 10).
    pub fn relays_to_itself(self) -> bool {
        match self {
            RelayName::Tunlion => true,
            RelayName::Cloudflare => false,
        }
    }
}

/// One way to reach one TURN server.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayServer {
    pub name: RelayName,
    pub host: String,
    pub port: u16,
    pub leg: Leg,
    /// The config's original URL (the stream bridge is handed this).
    pub url: String,
    pub creds: Credentials,
}

impl PartialEq for Credentials {
    fn eq(&self, other: &Self) -> bool {
        self.username == other.username && self.password == other.password
    }
}
impl Eq for Credentials {}

impl std::fmt::Debug for RelayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {}:{} over {}",
            self.name.shown(),
            self.host,
            self.port,
            self.leg.label()
        )
    }
}

impl RelayServer {
    /// The route label a link over this server carries. A static set, one per
    /// relay and leg, because route labels are `&'static str`.
    pub fn route_label(&self) -> &'static str {
        route_label(self.name, self.leg)
    }

    /// The server's UDP address, when this is the UDP leg and the host is an
    /// address or resolves to one.
    pub async fn udp_addr(&self) -> Option<SocketAddr> {
        if self.leg != Leg::Udp {
            return None;
        }
        tokio::net::lookup_host((self.host.as_str(), self.port))
            .await
            .ok()?
            .find(|a| a.is_ipv4())
    }
}

/// THE route label of a relayed QUIC link (`RouteKind` in peerloop reads it
/// and turns it into words).
pub fn route_label(name: RelayName, leg: Leg) -> &'static str {
    match (name, leg) {
        (RelayName::Tunlion, Leg::Udp) => "relay via tunlion",
        (RelayName::Tunlion, Leg::Tcp) => "relay via tunlion over tcp",
        (RelayName::Tunlion, Leg::Tls) => "relay via tunlion over tls",
        (RelayName::Cloudflare, Leg::Udp) => "relay via cloudflare",
        (RelayName::Cloudflare, Leg::Tcp) => "relay via cloudflare over tcp",
        (RelayName::Cloudflare, Leg::Tls) => "relay via cloudflare over tls",
    }
}

/// Every TURN URL in the config as a [`RelayServer`], in the config's server
/// order and, within a server, UDP then TCP then TLS. Port-53 and DTLS URLs and
/// anything unparsable are left out.
pub fn relay_servers(ice: &[RTCIceServer]) -> Vec<RelayServer> {
    let mut out = Vec::new();
    for s in ice {
        if s.username.is_empty() {
            continue;
        }
        let mut legs: Vec<RelayServer> = s
            .urls
            .iter()
            .filter_map(|u| {
                let p = Url::parse_url(u.trim()).ok()?;
                let leg = match (p.scheme, p.proto) {
                    (SchemeType::Turn, ProtoType::Udp) => Leg::Udp,
                    (SchemeType::Turn, ProtoType::Tcp) => Leg::Tcp,
                    (SchemeType::Turns, ProtoType::Tcp) => Leg::Tls,
                    _ => return None,
                };
                if p.port == 53 {
                    return None;
                }
                Some(RelayServer {
                    name: RelayName::of_host(&p.host),
                    host: p.host,
                    port: p.port,
                    leg,
                    url: u.trim().to_string(),
                    creds: Credentials {
                        username: s.username.clone(),
                        password: s.credential.clone(),
                    },
                })
            })
            .collect();
        legs.sort_by_key(|r| r.leg as u8);
        legs.dedup_by(|a, b| a.leg == b.leg && a.host == b.host && a.port == b.port);
        out.extend(legs);
    }
    out
}

/// The relays to allocate on, in the order to try them (decision 8.2: our
/// coturn, then Cloudflare): `all` split into one group per relay (same name
/// and credentials), each with all its legs, in the config's order. The
/// daemon tries the next group only when the one before allocated nothing.
pub fn relay_groups(all: &[RelayServer]) -> Vec<Vec<RelayServer>> {
    let mut groups: Vec<Vec<RelayServer>> = Vec::new();
    for r in all {
        match groups
            .iter_mut()
            .find(|g| g[0].name == r.name && g[0].creds == r.creds)
        {
            Some(g) => g.push(r.clone()),
            None => groups.push(vec![r.clone()]),
        }
    }
    groups
}

/// The static route label a peer's relay candidate names (`via`), if it is
/// one of ours ([`route_label`]).
pub fn parse_route_label(via: &str) -> Option<&'static str> {
    [RelayName::Tunlion, RelayName::Cloudflare]
        .into_iter()
        .flat_map(|n| [Leg::Udp, Leg::Tcp, Leg::Tls].map(|l| route_label(n, l)))
        .find(|l| *l == via)
}

/// The servers a relay-to-relay pair may use: the first relay in the config
/// that forwards to itself, all its legs. Empty when no such relay is
/// configured.
pub fn relay_to_relay_servers(all: &[RelayServer]) -> Vec<RelayServer> {
    let Some(first) = all.iter().find(|r| r.name.relays_to_itself()) else {
        return Vec::new();
    };
    let name = first.name;
    let creds = first.creds.clone();
    all.iter()
        .filter(|r| r.name == name && r.creds == creds)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ice(urls: &[&str], user: &str) -> RTCIceServer {
        RTCIceServer {
            urls: urls.iter().map(|s| s.to_string()).collect(),
            username: user.into(),
            credential: "pw".into(),
        }
    }

    #[test]
    fn config_order_then_udp_tcp_tls_and_only_our_relay_for_relay_to_relay() {
        let cfg = vec![
            RTCIceServer {
                urls: vec!["stun:stun.l.google.com:19302".into()],
                ..Default::default()
            },
            ice(
                &[
                    "turns:turn.tunlion.autumated.com:443",
                    "turn:162.35.114.254:3478",
                    "turns:turn.tunlion.autumated.com:443?transport=tcp",
                ],
                "1797644451",
            ),
            ice(
                &[
                    "turn:turn.cloudflare.com:3478?transport=udp",
                    "turn:turn.cloudflare.com:3478?transport=tcp",
                    "turns:turn.cloudflare.com:5349?transport=tcp",
                    "turn:turn.cloudflare.com:53?transport=udp",
                ],
                "cf",
            ),
        ];
        let all = relay_servers(&cfg);
        let seen: Vec<(RelayName, Leg, u16)> =
            all.iter().map(|r| (r.name, r.leg, r.port)).collect();
        assert_eq!(
            seen,
            vec![
                (RelayName::Tunlion, Leg::Udp, 3478),
                (RelayName::Tunlion, Leg::Tls, 443),
                (RelayName::Cloudflare, Leg::Udp, 3478),
                (RelayName::Cloudflare, Leg::Tcp, 3478),
                (RelayName::Cloudflare, Leg::Tls, 5349),
            ],
            "STUN, port 53 and the duplicate turns: URL add nothing; UDP leads each server"
        );
        let r2r = relay_to_relay_servers(&all);
        assert!(r2r.iter().all(|r| r.name == RelayName::Tunlion), "{r2r:?}");
        assert_eq!(r2r.len(), 2);
        assert_eq!(r2r[0].route_label(), "relay via tunlion");
        assert_eq!(r2r[1].route_label(), "relay via tunlion over tls");
    }

    #[test]
    fn cloudflare_alone_carries_no_relay_to_relay_pair() {
        let all = relay_servers(&[ice(&["turn:turn.cloudflare.com:3478?transport=udp"], "cf")]);
        assert_eq!(all.len(), 1);
        assert!(relay_to_relay_servers(&all).is_empty());
    }

    #[test]
    fn relays_are_tried_ours_first_each_with_all_its_legs() {
        let all = relay_servers(&[
            ice(&["turn:162.35.114.254:3478", "turns:162.35.114.254:443?transport=tcp"], "u"),
            ice(&["turn:turn.cloudflare.com:3478", "turn:turn.cloudflare.com:80?transport=tcp"], "cf"),
        ]);
        let groups = relay_groups(&all);
        assert_eq!(groups.len(), 2);
        assert!(groups[0].iter().all(|r| r.name == RelayName::Tunlion));
        assert_eq!(groups[0].len(), 2);
        assert!(groups[1].iter().all(|r| r.name == RelayName::Cloudflare));
        assert_eq!(groups[1].len(), 2);
        assert!(relay_groups(&[]).is_empty());
    }

    #[test]
    fn a_relay_candidate_names_one_of_our_labels() {
        assert_eq!(parse_route_label("relay via cloudflare"), Some("relay via cloudflare"));
        assert_eq!(parse_route_label("relay via tunlion over tls"), Some("relay via tunlion over tls"));
        assert_eq!(parse_route_label("relay via elsewhere"), None);
    }
}
