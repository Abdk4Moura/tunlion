//! The relay as legs of rung 1's race (docs/design/quic-over-turn.md 4.1,
//! 4.4): raced beside the direct candidates from the start, not after their
//! budget, and ranked below them by `direct::race_rank`, so a direct path
//! still wins whenever it works and a relayed one is up a grace after it
//! authenticates.
//!
//! Each end holds one allocation and advertises its relayed address. Two
//! shapes of pair are raced, the one place that decides which is
//! [`race_legs`]:
//!
//! - **Half relay**: a peer's plain socket to the other's relayed address,
//!   one TURN hop. Our shared endpoint dials the peer's relayed address, and
//!   our allocation accepts from the peer's plain socket (a permission for
//!   the peer's IPs; its first packets arrive as Data indications, and the
//!   socket binds a channel back to the exact address they came from). Every
//!   relay carries it, Cloudflare included.
//! - **Relay to relay**: our relayed address to the peer's, two hops, which
//!   works whatever either side's NAT does, but only on a relay that forwards
//!   a sustained flow between two of its own allocations
//!   (`RelayName::relays_to_itself`: our coturn, not Cloudflare). Dialed only
//!   when both allocations are on such a relay.
//!
//! Each end dials ONE of the two (relay to relay when both relays carry it,
//! else the half relay) and accepts one, so there is at most one relay
//! connection per direction and both ends rank them alike (`RacePath::Relay`,
//! by direction).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{watch, OnceCell};

use super::path::RelayPath;
use super::pool::RelayPool;
use super::socket::RelayView;
use crate::direct::{LegReady, RaceLeg, RacePath};

/// A peer's relay candidate, as its transport-offer announces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerRelayCand {
    /// The peer's relayed address.
    pub addr: SocketAddr,
    /// The route label of a link through the peer's relay.
    pub label: &'static str,
    /// The peer's relay forwards between two of its own allocations.
    pub to_relay: bool,
}

/// The peer's relay candidate as its offers announce it. A re-emitted offer
/// can carry it after the first one did not (trickle), so a leg reads it
/// when it gets it, not at the race's start. Cloning shares it.
#[derive(Clone)]
pub struct PeerRelay(watch::Sender<Option<PeerRelayCand>>);

impl Default for PeerRelay {
    fn default() -> Self {
        PeerRelay(watch::channel(None).0)
    }
}

impl PeerRelay {
    /// Record the candidate an offer carried; an offer without one changes
    /// nothing.
    pub fn note(&self, cand: Option<PeerRelayCand>) {
        if cand.is_some() {
            self.0.send_replace(cand);
        }
    }

    /// The candidate now, if one came.
    pub fn current(&self) -> Option<PeerRelayCand> {
        *self.0.borrow()
    }

    /// The peer's candidate, waiting up to `bound` for a trickled one.
    pub async fn within(&self, bound: Duration) -> Option<PeerRelayCand> {
        let mut rx = self.0.subscribe();
        let got = match tokio::time::timeout(bound, rx.wait_for(Option::is_some)).await {
            Ok(Ok(v)) => *v,
            _ => None,
        };
        got
    }
}

/// How long one control transaction of a leg (ChannelBind, CreatePermission)
/// may take before the leg goes on without it.
const CONTROL_BOUND: Duration = Duration::from_secs(6);

/// Our allocation's side of one race: an endpoint over a view of it that
/// receives from the peer's IPs, and from its relayed address once known.
#[derive(Clone)]
struct Ours {
    path: RelayPath,
    ep: quinn::Endpoint,
    view: Arc<RelayView>,
}

/// The relay legs of one race (see the module docs). `pool` is this
/// process's allocation, `peer` the peer's relay candidate, `peer_ips` the
/// addresses its plain socket may reach our relay from (its offer's
/// server-reflexive, server-asserted and host addresses); each is waited for
/// up to `bound`.
pub fn race_legs(
    pool: RelayPool,
    peer: PeerRelay,
    peer_ips: Vec<IpAddr>,
    bound: Duration,
) -> Vec<RaceLeg> {
    let ours: Arc<OnceCell<Option<Ours>>> = Arc::new(OnceCell::new());
    let setup = {
        let ours = ours.clone();
        move || {
            let (ours, pool, ips) = (ours.clone(), pool.clone(), peer_ips.clone());
            async move {
                ours.get_or_init(|| async move {
                    let path = pool.ready_within(bound).await?;
                    let family = path.relayed().is_ipv4();
                    let mut ips: Vec<IpAddr> =
                        ips.into_iter().filter(|ip| ip.is_ipv4() == family && !ip.is_unspecified()).collect();
                    ips.sort();
                    ips.dedup();
                    let view = path.socket.view_from(&ips);
                    let ep = match path.endpoint_on(view.clone()) {
                        Ok(ep) => ep,
                        Err(e) => {
                            crate::hooks::debug(&format!("tunlion: relay endpoint: {e}"));
                            return None;
                        }
                    };
                    // One permission per IP: a relay refuses a whole request
                    // for one address it will not relay to (a private one).
                    for ip in ips {
                        let socket = path.socket.clone();
                        tokio::spawn(async move {
                            if let Ok(Err(e)) = tokio::time::timeout(CONTROL_BOUND, socket.permit(vec![ip])).await {
                                crate::hooks::debug(&format!("tunlion: relay permission for {ip}: {e}"));
                            }
                        });
                    }
                    Some(Ours { path, ep, view })
                })
                .await
                .clone()
            }
        }
    };

    // Our allocation accepts the peer's one relay connection, whichever shape
    // it dialed.
    let accept = {
        let setup = setup.clone();
        RaceLeg {
            ready: Box::pin(async move {
                let o = setup().await?;
                let label = o.path.route_label();
                Some(LegReady {
                    relay: Some(o.path.socket.clone()),
                    endpoint: Some(o.ep),
                    dials: Vec::new(),
                    accepts: 1,
                    inbound: Arc::new(move |_| (RacePath::Relay, label)),
                })
            }),
        }
    };

    // Our one relay connection: relay to relay when both relays forward
    // between their own allocations (it works whatever either side's NAT
    // does), else our plain socket to the peer's relayed address (half
    // relay, which every relay carries). One per end, so one per direction.
    let dial = RaceLeg {
        ready: Box::pin(async move {
            let cand = peer.within(bound).await?;
            let ours = setup().await;
            if let Some(o) = ours.filter(|o| cand.to_relay && o.path.server.name.relays_to_itself()) {
                o.view.receive_from(cand.addr);
                match tokio::time::timeout(CONTROL_BOUND, o.path.socket.bind(cand.addr)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        crate::hooks::debug(&format!("tunlion: relay channel to {}: {e}", cand.addr));
                        return None;
                    }
                    Err(_) => {
                        crate::hooks::debug(&format!("tunlion: relay channel to {}: no answer", cand.addr));
                        return None;
                    }
                }
                let label = o.path.route_label();
                crate::hooks::trace(&format!("tunlion: racing over {label} to {} beside the direct candidates", cand.addr));
                return Some(LegReady {
                    relay: Some(o.path.socket.clone()),
                    endpoint: Some(o.ep),
                    dials: vec![(cand.addr, RacePath::Relay, label)],
                    accepts: 0,
                    inbound: Arc::new(move |_| (RacePath::Relay, label)),
                });
            }
            crate::hooks::trace(&format!(
                "tunlion: racing over {} to {} from our socket beside the direct candidates",
                cand.label, cand.addr
            ));
            Some(LegReady {
                // The link rides the peer's allocation, not ours.
                relay: None,
                endpoint: None,
                dials: vec![(cand.addr, RacePath::Relay, cand.label)],
                accepts: 0,
                inbound: Arc::new(move |_| (RacePath::Relay, cand.label)),
            })
        }),
    };

    vec![accept, dial]
}
