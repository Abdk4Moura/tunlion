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

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use super::path::RelayPath;
use super::pool::RelayPool;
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

/// How long the relay leg's ChannelBind may take before the leg gives up.
const CONTROL_BOUND: Duration = Duration::from_secs(6);

/// The relay legs of one race: relay to relay only, as rung 1's relay leg
/// raced it (`peer_ips` unused).
pub fn race_legs(
    pool: RelayPool,
    peer: PeerRelay,
    _peer_ips: Vec<IpAddr>,
    bound: Duration,
) -> Vec<RaceLeg> {
    vec![RaceLeg {
        ready: Box::pin(async move {
            let path: RelayPath = pool.ready_within(bound).await?;
            let cand = peer.within(bound).await?;
            let label = path.route_label();
            let ep = path.endpoint(Some(cand.addr)).ok()?;
            tokio::time::timeout(CONTROL_BOUND, path.socket.bind(cand.addr)).await.ok()?.ok()?;
            Some(LegReady {
                endpoint: Some(ep),
                dials: vec![(cand.addr, RacePath::RelayToRelay, label)],
                accepts: 1,
                inbound: Arc::new(move |_| (RacePath::RelayToRelay, label)),
            })
        }),
    }]
}
