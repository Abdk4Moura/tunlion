//! The relay as a leg of rung 1's race (docs/design/quic-over-turn.md 4.4):
//! raced beside the direct candidates from the start, not after their budget,
//! and ranked below them by `direct::race_rank`, so a direct path still wins
//! whenever it works and a relayed one is up a grace after it authenticates.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::sync::watch;

use super::pool::RelayPool;
use crate::direct::{LegReady, RaceLeg, RacePath};

/// The peer's relayed address as its offers announce it. A re-emitted offer
/// can carry it after the first one did not (trickle), so the leg reads it
/// when it gets it, not at the race's start. Cloning shares it.
#[derive(Clone)]
pub struct PeerRelay(watch::Sender<Option<SocketAddr>>);

impl Default for PeerRelay {
    fn default() -> Self {
        PeerRelay(watch::channel(None).0)
    }
}

impl PeerRelay {
    /// Record the relayed address an offer carried; an offer without one
    /// changes nothing.
    pub fn note(&self, addr: Option<SocketAddr>) {
        if addr.is_some() {
            self.0.send_replace(addr);
        }
    }

    /// The peer's relayed address, waiting up to `bound` for a trickled one.
    pub async fn within(&self, bound: Duration) -> Option<SocketAddr> {
        let mut rx = self.0.subscribe();
        let got = match tokio::time::timeout(bound, rx.wait_for(Option::is_some)).await {
            Ok(Ok(v)) => *v,
            _ => None,
        };
        got
    }
}

/// How long the relay leg's ChannelBind may take before the leg gives up.
const BIND_BOUND: Duration = Duration::from_secs(6);

/// The relay leg of one race: once this process's allocation (`pool`) and
/// the peer's relayed address (`peer`) are both known, each within `bound`,
/// bind a channel to the peer (which also installs its permission, so
/// neither end's first packets wait) and race relay to relay from a view of
/// the allocation: dial the peer's relayed address and accept from it.
pub fn race_leg(pool: RelayPool, peer: PeerRelay, bound: Duration) -> RaceLeg {
    RaceLeg {
        ready: Box::pin(async move {
            let path = pool.ready_within(bound).await?;
            let peer = peer.within(bound).await?;
            let label = path.route_label();
            let ep = match path.endpoint(Some(peer)) {
                Ok(ep) => ep,
                Err(e) => {
                    crate::hooks::debug(&format!("tunlion: relay endpoint: {e}"));
                    return None;
                }
            };
            match tokio::time::timeout(BIND_BOUND, path.socket.bind(peer)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    crate::hooks::debug(&format!("tunlion: relay channel to {peer}: {e}"));
                    return None;
                }
                Err(_) => {
                    crate::hooks::debug(&format!("tunlion: relay channel to {peer}: no answer"));
                    return None;
                }
            }
            crate::hooks::trace(&format!("tunlion: racing over {label} to {peer} beside the direct candidates"));
            Some(LegReady {
                endpoint: ep,
                dials: vec![(peer, RacePath::RelayToRelay, label)],
                accepts: 1,
                inbound: std::sync::Arc::new(move |_| (RacePath::RelayToRelay, label)),
            })
        }),
    }
}
