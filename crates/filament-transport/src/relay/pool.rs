//! The daemon's one TURN allocation (docs/design/quic-over-turn.md 4.1), made
//! ahead of time so a direct attempt's offer never waits for it.
//!
//! [`RelayPool::start`] spawns a keeper: it reads the relays from
//! `/api/config`, allocates on the first that answers, in the relays' order
//! (`servers::relay_groups`: our coturn, then Cloudflare; `path::allocate_first`
//! within one), keeps the allocation (its socket refreshes it),
//! and when it is lost reads the config again (fresh credentials) and
//! allocates anew. Every relayed link of the process rides the current
//! allocation through its own view. [`RelayPool::current`] never waits: an
//! offer sent before the allocation is ready goes without a relay candidate
//! and a later re-emit carries it (trickle).

use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::watch;

use super::path::{allocate_first, RelayPath};
use super::servers::{relay_groups, relay_servers, RelayServer};

/// After a round that found no server or no allocation, the next try.
pub const RETRY_AFTER: Duration = Duration::from_secs(20);

struct Inner {
    current: watch::Sender<Option<RelayPath>>,
    started: std::sync::atomic::AtomicBool,
}

/// See the module docs. Cloning shares the pool.
#[derive(Clone)]
pub struct RelayPool(Arc<Inner>);

impl Default for RelayPool {
    fn default() -> Self {
        RelayPool(Arc::new(Inner {
            current: watch::channel(None).0,
            started: std::sync::atomic::AtomicBool::new(false),
        }))
    }
}

impl RelayPool {
    /// The allocation now, if one is ready and not lost. Never waits.
    pub fn current(&self) -> Option<RelayPath> {
        self.0.current.borrow().clone().filter(|p| !p.socket.lost())
    }

    /// Wait up to `bound` for an allocation.
    pub async fn ready_within(&self, bound: Duration) -> Option<RelayPath> {
        let mut rx = self.0.current.subscribe();
        let wait = async {
            loop {
                if let Some(p) = rx.borrow_and_update().clone().filter(|p| !p.socket.lost()) {
                    return Some(p);
                }
                if rx.changed().await.is_err() {
                    return None;
                }
            }
        };
        tokio::time::timeout(bound, wait).await.ok().flatten()
    }

    /// Whether a keeper was started (a relay is configured to be tried).
    pub fn started(&self) -> bool {
        self.0.started.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Start the keeper once. `first` is the server list the caller already
    /// has (a cached config), `None` to read `/api/config`. The keeper ends
    /// when the last clone of the pool is dropped.
    pub fn start(
        &self,
        context: crate::TransportContext,
        server: String,
        first: Option<Vec<RelayServer>>,
    ) {
        if self
            .0
            .started
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        tokio::spawn(keeper(Arc::downgrade(&self.0), context, server, first));
    }

    /// Install an allocation (tests, and a caller that made one itself).
    pub fn set(&self, path: Option<RelayPath>) {
        self.0.current.send_replace(path);
    }
}

async fn servers_from_config(context: &crate::TransportContext, server: &str) -> Vec<RelayServer> {
    match crate::net::fetch_config(context, server).await {
        Ok(cfg) => relay_servers(&cfg.ice_servers),
        Err(_) => Vec::new(),
    }
}

async fn keeper(
    pool: Weak<Inner>,
    context: crate::TransportContext,
    server: String,
    mut first: Option<Vec<RelayServer>>,
) {
    loop {
        let servers = match first.take() {
            Some(s) => s,
            None => servers_from_config(&context, &server).await,
        };
        // Our relay first, the next one only when it allocated nothing
        // (decision 8.2, `relay_groups`).
        let mut got = None;
        for group in relay_groups(&servers) {
            got = allocate_first(group).await;
            if got.is_some() {
                break;
            }
        }
        let Some(inner) = pool.upgrade() else {
            if let Some(p) = got {
                let _ = p.socket.release().await;
            }
            return;
        };
        match got {
            Some(path) => {
                let socket = path.socket.clone();
                inner.current.send_replace(Some(path));
                drop(inner);
                // Until it is lost, or the pool is gone (then give it back).
                loop {
                    tokio::select! {
                        _ = socket.until_lost() => break,
                        // allowance: time (a dropped pool is noticed on this schedule)
                        _ = tokio::time::sleep(Duration::from_secs(30)) => {
                            if pool.strong_count() == 0 {
                                let _ = socket.release().await;
                                return;
                            }
                        }
                    }
                }
                crate::hooks::debug(&format!(
                    "tunlion: relay allocation lost ({}), allocating anew",
                    socket.lost_reason().unwrap_or_default()
                ));
                let Some(inner) = pool.upgrade() else { return };
                inner.current.send_replace(None);
            }
            None => {
                drop(inner);
                // allowance: time (the next attempt at a relay is a schedule, not an event)
                tokio::time::sleep(RETRY_AFTER).await;
            }
        }
    }
}
