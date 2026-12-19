//! A relayed path: one allocation on the first server and leg that answers,
//! wrapped as a quinn endpoint for the direct race (design 4.1, 4.4).
//!
//! The legs of a server are tried in the bridge's order, UDP, then TCP after
//! [`TCP_AFTER`], then TLS after [`TLS_AFTER_TCP`] more. The first allocation wins; one that completes after it is
//! released. TCP and TLS ride `turn_bridge`, which carries TURN over a stream
//! as a loopback UDP endpoint, so the relay socket is the same on every leg.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use webrtc::ice_transport::ice_server::RTCIceServer;

use super::servers::{Leg, RelayServer};
use super::socket::RelaySocket;
use super::turn_client::TurnError;
use crate::turn_bridge::{self, TCP_AFTER, TLS_AFTER_TCP};

/// A whole allocation attempt is bounded by this.
pub const ALLOCATE_BUDGET: Duration = Duration::from_secs(8);

/// An allocation ready to carry relayed QUIC links: many at once, each over
/// its own view (`RelaySocket::view`). The daemon holds one (`RelayPool`).
#[derive(Clone)]
pub struct RelayPath {
    pub socket: Arc<RelaySocket>,
    pub server: RelayServer,
}

impl std::fmt::Debug for RelayPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RelayPath({:?}, relayed {})",
            self.server,
            self.socket.relayed()
        )
    }
}

impl RelayPath {
    pub fn relayed(&self) -> SocketAddr {
        self.socket.relayed()
    }

    pub fn route_label(&self) -> &'static str {
        self.server.route_label()
    }

    /// A quinn endpoint over a view of this allocation (`peer` as in
    /// `RelaySocket::view`), configured as the direct race's endpoints are
    /// (`direct::bind_endpoint`).
    pub fn endpoint(&self, peer: Option<SocketAddr>) -> anyhow::Result<quinn::Endpoint> {
        self.endpoint_on(self.socket.view(peer))
    }

    /// A quinn endpoint over `view`, a view of this allocation.
    pub fn endpoint_on(
        &self,
        view: Arc<super::socket::RelayView>,
    ) -> anyhow::Result<quinn::Endpoint> {
        let runtime =
            quinn::default_runtime().ok_or_else(|| anyhow::anyhow!("no async runtime found"))?;
        let mut ep = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(crate::direct::server_config()?),
            view,
            runtime,
        )?;
        ep.set_default_client_config(crate::direct::client_config()?);
        Ok(ep)
    }

    /// Race the direct handshake over this allocation to the peer's relayed
    /// address (a relay-to-relay pair). The channel to the peer is bound first,
    /// which also installs its permission, so neither end's first packets wait.
    /// The race and its authentication are the direct ones, verbatim; the link
    /// carries this path's route label and its endpoint holds a view of the
    /// allocation for as long as it lives. Other links share the allocation.
    #[allow(clippy::too_many_arguments)]
    pub async fn race(
        &self,
        context: &crate::TransportContext,
        peer_relayed: SocketAddr,
        secret: &str,
        peer_id: String,
        attempt: crate::net::AttemptId,
        my_uid: String,
        peer_uid: String,
        my_id: String,
        tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
        exchange: bool,
        server_public_dialed: Arc<std::sync::atomic::AtomicBool>,
        answered: Arc<std::sync::atomic::AtomicBool>,
    ) -> Option<crate::direct::UnreadTransport> {
        let ep = match self.endpoint(Some(peer_relayed)) {
            Ok(ep) => ep,
            Err(e) => {
                crate::hooks::debug(&format!("tunlion: relay endpoint: {e}"));
                return None;
            }
        };
        if let Err(e) = tokio::time::timeout(Duration::from_secs(6), self.socket.bind(peer_relayed))
            .await
            .unwrap_or(Err(TurnError::Timeout {
                method: "ChannelBind",
            }))
        {
            crate::hooks::debug(&format!("tunlion: relay channel to {peer_relayed}: {e}"));
            return None;
        }
        #[cfg(feature = "sim")]
        let ep = crate::direct::BoundEndpoint::Real(ep);
        crate::direct::race_connect_answered(
            context,
            ep,
            vec![peer_relayed.to_string()],
            secret,
            peer_id,
            attempt,
            my_uid,
            peer_uid,
            my_id,
            tx,
            self.route_label(),
            exchange,
            None,
            server_public_dialed,
            answered,
        )
        .await
        .inspect(|t| t.mark_relayed())
    }
}

/// When the leg may start, counted from the first attempt.
fn leg_delay(leg: Leg) -> Duration {
    match leg {
        Leg::Udp => Duration::ZERO,
        Leg::Tcp => TCP_AFTER,
        Leg::Tls => TCP_AFTER + TLS_AFTER_TCP,
    }
}

async fn allocate_on(server: RelayServer) -> Result<RelayPath, TurnError> {
    match server.leg {
        Leg::Udp => {
            let addr = server
                .udp_addr()
                .await
                .ok_or_else(|| TurnError::Io(format!("{server:?}: no address")))?;
            let socket = RelaySocket::allocate(addr, server.creds.clone()).await?;
            Ok(RelayPath { socket, server })
        }
        Leg::Tcp | Leg::Tls => {
            let ice = vec![RTCIceServer {
                urls: vec![server.url.clone()],
                username: server.creds.username.clone(),
                credential: server.creds.password.clone(),
            }];
            let (mapped, bridges) = turn_bridge::install(ice).await;
            let bridges =
                bridges.ok_or_else(|| TurnError::Io(format!("{server:?}: no stream bridge")))?;
            bridges.caller_orders();
            let loopback = mapped
                .first()
                .and_then(|s| s.urls.first())
                .and_then(|u| u.strip_prefix("turn:"))
                .and_then(|u| u.split('?').next())
                .and_then(|a| a.parse::<SocketAddr>().ok())
                .ok_or_else(|| TurnError::Io(format!("{server:?}: no loopback bridge")))?;
            let socket = RelaySocket::allocate(loopback, server.creds.clone()).await?;
            socket.hold(bridges);
            Ok(RelayPath { socket, server })
        }
    }
}

/// Allocate on the first of `servers` that answers (see the module docs).
/// `None` when none did within [`ALLOCATE_BUDGET`].
pub async fn allocate_first(servers: Vec<RelayServer>) -> Option<RelayPath> {
    if servers.is_empty() {
        return None;
    }
    let mut attempts = FuturesUnordered::new();
    for s in servers {
        let delay = leg_delay(s.leg);
        let leg = s.leg;
        attempts.push(async move {
            tokio::time::sleep(delay).await;
            (leg, allocate_on(s).await)
        });
    }
    let mut won: Option<RelayPath> = None;
    let deadline = tokio::time::Instant::now() + ALLOCATE_BUDGET;
    while won.is_none() {
        let next = match tokio::time::timeout_at(deadline, attempts.next()).await {
            Ok(Some(r)) => r,
            Ok(None) | Err(_) => break,
        };
        match next {
            (_, Ok(path)) => won = Some(path),
            (leg, Err(e)) => {
                crate::hooks::debug(&format!(
                    "tunlion: relay allocation over {}: {e}",
                    leg.label()
                ));
            }
        }
    }
    if won.is_none() {
        crate::hooks::debug("tunlion: relay allocation: no leg allocated within the budget");
    }
    // A slower leg that allocates after the winner is released, off this task.
    tokio::spawn(async move {
        while let Some((_, r)) = attempts.next().await {
            if let Ok(late) = r {
                let _ = tokio::time::timeout(Duration::from_secs(3), late.socket.release()).await;
            }
        }
    });
    won
}
