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

/// After a round that found no server or no allocation, the next try waits
/// `RETRY_FIRST`, doubling up to `RETRY_AFTER`: a relay that was away for a
/// moment (a restart; the loss of our allocation with it) is allocated on
/// again about a second after it is back, not a whole `RETRY_AFTER` later.
pub const RETRY_AFTER: Duration = Duration::from_secs(20);
const RETRY_FIRST: Duration = Duration::from_secs(1);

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

/// How long after an allocation is made it is rotated: at 80 % of its
/// credential's remaining life (design 8.3, 4.6). A REST credential's
/// username is its expiry (`<unix seconds>[:<user>]`, coturn's
/// `use-auth-secret` rule); any other is taken to live `DEFAULT_CREDENTIAL_LIFE`
/// from now. Rotation is the same make-before-break as a loss, so running it
/// every credential life keeps that path in use. Pure.
pub fn rotation_after(username: &str, now_unix: u64) -> Duration {
    let life = username
        .split(':')
        .next()
        .and_then(|e| e.parse::<u64>().ok())
        .filter(|&expiry| expiry > now_unix)
        .map(|expiry| Duration::from_secs(expiry - now_unix))
        .unwrap_or(DEFAULT_CREDENTIAL_LIFE);
    (life * 4 / 5).max(MIN_ROTATION)
}

/// A credential with no readable expiry (Cloudflare's) is taken to live this
/// long: what `/api/config` mints (`FIL_TURN_TTL`, 1 h).
pub const DEFAULT_CREDENTIAL_LIFE: Duration = Duration::from_secs(3600);
/// Never rotate sooner than this after an allocation.
const MIN_ROTATION: Duration = Duration::from_secs(5);
/// An old allocation is released once nothing rides it, or at this bound.
const RELEASE_BOUND: Duration = Duration::from_secs(120);

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Allocate on the relays of a fresh config, in order.
async fn allocate_fresh(
    context: &crate::TransportContext,
    server: &str,
    first: Option<Vec<RelayServer>>,
) -> Option<RelayPath> {
    let servers = match first {
        Some(s) => s,
        None => servers_from_config(context, server).await,
    };
    // Our relay first, the next one only when it allocated nothing
    // (decision 8.2, `relay_groups`).
    for group in relay_groups(&servers) {
        if let Some(p) = allocate_first(group).await {
            crate::hooks::debug(&format!("tunlion: relay allocated {} on {:?}", p.relayed(), p.server));
            return Some(p);
        }
    }
    crate::hooks::debug(&format!("tunlion: relay allocation: none of {} relay legs allocated", servers.len()));
    None
}

/// Release a rotated-out allocation once no link rides it any more (its
/// views and links hold the socket), or at `RELEASE_BOUND`.
async fn release_when_unused(old: RelayPath) {
    let until = tokio::time::Instant::now() + RELEASE_BOUND;
    while Arc::strong_count(&old.socket) > 1 && tokio::time::Instant::now() < until && !old.socket.lost() {
        // allowance: time (links let go of the old allocation as they move; nothing signals the last)
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(3), old.socket.release()).await;
    crate::hooks::debug(&format!("tunlion: relay allocation {} released", old.relayed()));
}

async fn keeper(
    pool: Weak<Inner>,
    context: crate::TransportContext,
    server: String,
    mut first: Option<Vec<RelayServer>>,
) {
    // An allocation made by a rotation, to publish next.
    let mut next: Option<RelayPath> = None;
    let mut retry = RETRY_FIRST;
    loop {
        let got = match next.take() {
            Some(p) => Some(p),
            None => allocate_fresh(&context, &server, first.take()).await,
        };
        let Some(inner) = pool.upgrade() else {
            if let Some(p) = got {
                let _ = p.socket.release().await;
            }
            return;
        };
        match got {
            Some(path) => {
                retry = RETRY_FIRST;
                let socket = path.socket.clone();
                inner.current.send_replace(Some(path.clone()));
                drop(inner);
                let mut rotate_at =
                    tokio::time::Instant::now() + rotation_after(&path.server.creds.username, now_unix());
                // Until it is lost, rotated, or the pool is gone (then give
                // it back).
                loop {
                    tokio::select! {
                        _ = socket.until_lost() => break,
                        // allowance: time (rotation is due at a time, the credential's 80 %)
                        _ = tokio::time::sleep_until(rotate_at) => {
                            // Make before break: the next allocation is made and
                            // published while this one still carries; the links
                            // on this one move to it (each a relay-only re-race,
                            // `Conn::tick_upgrade_prober`), and this one is
                            // released once none rides it.
                            match allocate_fresh(&context, &server, None).await {
                                Some(fresh) => {
                                    crate::hooks::debug(&format!(
                                        "tunlion: relay allocation rotated: {} -> {}",
                                        path.relayed(),
                                        fresh.relayed()
                                    ));
                                    tokio::spawn(release_when_unused(path));
                                    next = Some(fresh);
                                    break;
                                }
                                None => rotate_at = tokio::time::Instant::now() + RETRY_FIRST.max(retry),
                            }
                        }
                        // allowance: time (a dropped pool is noticed on this schedule)
                        _ = tokio::time::sleep(Duration::from_secs(30)) => {
                            if pool.strong_count() == 0 {
                                let _ = socket.release().await;
                                return;
                            }
                        }
                    }
                }
                if next.is_some() {
                    continue;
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
                tokio::time::sleep(retry).await;
                retry = (retry * 2).min(RETRY_AFTER);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A REST credential rotates at 80 % of its remaining life; one with no
    /// readable expiry (or already past it) is taken to live an hour; never
    /// sooner than the floor.
    #[test]
    fn an_allocation_rotates_at_four_fifths_of_its_credential() {
        let now = 1_700_000_000;
        assert_eq!(rotation_after("1700000100", now), Duration::from_secs(80));
        assert_eq!(rotation_after("1700003600:tunlion", now), Duration::from_secs(2880));
        assert_eq!(rotation_after("cloudflare-opaque", now), DEFAULT_CREDENTIAL_LIFE * 4 / 5);
        assert_eq!(rotation_after("1699999000", now), DEFAULT_CREDENTIAL_LIFE * 4 / 5);
        assert_eq!(rotation_after("1700000002", now), MIN_ROTATION);
    }
}
