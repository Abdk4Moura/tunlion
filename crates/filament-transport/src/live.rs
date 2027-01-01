//! A census of what ended links still hold, for tests.
//!
//! [`ice_agents`] counts the WebRTC peer connections still allocated. Each one
//! owns an ICE agent, and through its DTLS transport the agent's selected pair
//! and the UDP sockets of its candidates, so a peer connection that outlives
//! its link keeps all of them. The count goes up when `Peer::connect` builds a
//! peer connection and down when the peer connection is freed, not when it is
//! closed: a closed peer connection that something still references is
//! exactly the leak this exists to see.
//!
//! [`udp_sockets`] counts this process's open UDP sockets as the kernel sees
//! them (Linux). webrtc-ice binds its sockets itself (one per interface and
//! address family, one per STUN and TURN URL), so no counter in this crate
//! could wrap those binds; the kernel's own table counts every socket,
//! whoever bound it, from bind until its last descriptor closes.
//!
//! Built only for tests and the `test-hooks` feature. Elsewhere
//! [`AgentToken`] is a zero-sized value and nothing is counted.

#[cfg(any(test, feature = "test-hooks"))]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(any(test, feature = "test-hooks"))]
static AGENTS: AtomicUsize = AtomicUsize::new(0);

/// Held by a peer connection for its whole life (see [`ice_agents`]), named
/// by the sid it connects to, so a gate can tell which connection is still
/// held.
pub(crate) struct AgentToken {
    peer: String,
}

impl AgentToken {
    pub(crate) fn new(peer: &str) -> Self {
        crate::hooks::debug(&format!("tunlion: peer connection built peer={peer}"));
        #[cfg(any(test, feature = "test-hooks"))]
        AGENTS.fetch_add(1, Ordering::SeqCst);
        AgentToken { peer: peer.to_string() }
    }
}

impl Drop for AgentToken {
    fn drop(&mut self) {
        // The line a gate waits on: the peer connection, with its ICE agent
        // and sockets, is freed (the token drops with the connection's internals).
        crate::hooks::debug(&format!("tunlion: peer connection freed peer={}", self.peer));
        #[cfg(any(test, feature = "test-hooks"))]
        {
            AGENTS.fetch_sub(1, Ordering::SeqCst);
            agents_changed().notify_waiters();
        }
    }
}

/// The census token of a direct QUIC endpoint's UDP socket, held by the
/// socket for exactly its life (`direct::counted_endpoint`, the one way such a
/// socket reaches quinn). The socket is closed when its last holder lets go:
/// the endpoint and every connection made on it. A gate reads the two lines,
/// with the link-ended line of `direct::keep_endpoint_alive`, to know when the
/// sockets of the links that ended have been given back and how long it took.
#[derive(Debug)]
pub(crate) struct SocketToken {
    port: u16,
}

/// The census clock: microseconds since this process first read it. The
/// bound and freed lines and the link-ended line share it, so a gate compares
/// their times at microsecond resolution.
pub(crate) fn census_us() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(std::time::Instant::now).elapsed().as_micros() as u64
}

impl SocketToken {
    pub(crate) fn new(port: u16) -> Self {
        crate::hooks::debug(&format!("tunlion: direct socket bound port={port} at_us={}", census_us()));
        SocketToken { port }
    }
}

impl Drop for SocketToken {
    fn drop(&mut self) {
        crate::hooks::debug(&format!("tunlion: direct socket freed port={} at_us={}", self.port, census_us()));
    }
}

/// Held by each UDP socket webrtc binds for an ICE agent (host,
/// server-reflexive and relay candidates) for exactly the socket's life:
/// webrtc-util calls [`ice_socket_token`] at the bind and the socket keeps
/// what it returns until its last holder lets go. A peer connection's
/// "freed" line says its gatherer went; these say its sockets did.
#[derive(Debug)]
struct IceSocketToken {
    port: u16,
}

#[cfg(any(test, feature = "test-hooks"))]
static ICE_SOCKETS: AtomicUsize = AtomicUsize::new(0);

/// The census hook installed into webrtc-util (`install_ice_census`).
fn ice_socket_token(port: u16) -> Box<dyn std::any::Any + Send + Sync> {
    crate::hooks::debug(&format!("tunlion: ice socket bound port={port}"));
    #[cfg(any(test, feature = "test-hooks"))]
    ICE_SOCKETS.fetch_add(1, Ordering::SeqCst);
    Box::new(IceSocketToken { port })
}

impl Drop for IceSocketToken {
    fn drop(&mut self) {
        crate::hooks::debug(&format!("tunlion: ice socket freed port={}", self.port));
        #[cfg(any(test, feature = "test-hooks"))]
        {
            ICE_SOCKETS.fetch_sub(1, Ordering::SeqCst);
            agents_changed().notify_waiters();
        }
    }
}

/// Install the ICE socket census into webrtc-util, once per process, before
/// the first peer connection binds anything.
pub(crate) fn install_ice_census() {
    webrtc::util::conn::census::set_socket_census(ice_socket_token);
    // And every ICE, STUN and TURN socket webrtc-util binds is an underlay
    // socket (`underlay::bind_underlay`), held for its life.
    webrtc::util::conn::census::set_socket_setup(|s| Box::new(crate::underlay::bind_underlay(s)));
}

/// ICE sockets (see [`IceSocketToken`]) not yet closed.
#[cfg(any(test, feature = "test-hooks"))]
pub fn ice_sockets() -> usize {
    ICE_SOCKETS.load(Ordering::SeqCst)
}

/// WebRTC peer connections (each with its ICE agent) not yet freed.
#[cfg(any(test, feature = "test-hooks"))]
pub fn ice_agents() -> usize {
    AGENTS.load(Ordering::SeqCst)
}

/// Notified each time a peer connection is freed, so a test waits on the
/// event instead of polling [`ice_agents`]. Enable the `Notified` before
/// reading the count, or a free between the two is missed.
#[cfg(any(test, feature = "test-hooks"))]
pub fn agents_changed() -> &'static tokio::sync::Notify {
    static CHANGED: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    CHANGED.get_or_init(tokio::sync::Notify::new)
}

/// Open UDP sockets of this process: the descriptors in `/proc/self/fd`
/// whose socket inode is in the kernel's UDP tables.
#[cfg(all(target_os = "linux", any(test, feature = "test-hooks")))]
pub fn udp_sockets() -> usize {
    let mut udp = std::collections::HashSet::new();
    for table in ["/proc/self/net/udp", "/proc/self/net/udp6"] {
        let Ok(text) = std::fs::read_to_string(table) else { continue };
        // The tenth column is the socket's inode.
        udp.extend(text.lines().skip(1).filter_map(|l| l.split_whitespace().nth(9)?.parse::<u64>().ok()));
    }
    let Ok(fds) = std::fs::read_dir("/proc/self/fd") else { return 0 };
    fds.flatten()
        .filter_map(|fd| std::fs::read_link(fd.path()).ok())
        .filter_map(|target| {
            let target = target.to_string_lossy().into_owned();
            target.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok()
        })
        .filter(|inode| udp.contains(inode))
        .count()
}
