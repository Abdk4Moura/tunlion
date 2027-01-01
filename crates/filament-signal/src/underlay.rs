//! Tunnel bypass by socket. Every socket tunlion itself opens to reach the
//! underlay (the direct QUIC endpoints, TURN allocations and bridges, the
//! punch socket, WebRTC's ICE and TURN sockets through webrtc-util's setup
//! hook, the signaling connection) is marked here, in [`bind_underlay`],
//! where it is made, so an exit route on this device cannot capture
//! tunlion's own traffic whatever address it talks to. Nothing lists
//! addresses to keep off the route.
//!
//! - Linux: `SO_MARK` [`MARK`] on every such socket, for its life. The exit
//!   policy table's rule (`l3::exit_route::install_plan`, `fwmark .. lookup
//!   main`, IPv4 and IPv6) sends marked traffic to the main table ahead of the
//!   exit table. Needs CAP_NET_ADMIN, which installing exit routes needs
//!   anyway; [`can_mark`] says whether it is held.
//! - macOS: `IP_BOUND_IF` / `IPV6_BOUND_IF` to the physical interface while an
//!   exit route is installed. Every live socket is registered for its life
//!   (the [`UnderlayToken`] its owner holds), so [`set_physical_interface`]
//!   binds all of them when an exit comes on, moves them when the physical
//!   interface changes (a new network, sleep and wake), and unbinds them when
//!   the exit goes. While bound, tunlion's underlay leaves by the physical
//!   interface even to a peer another VPN's more specific route would carry.
//! - Windows: there is no exit client; it would need `IP_UNICAST_IF` on the
//!   physical interface the same way.

/// The Linux fwmark of tunlion's underlay sockets.
pub const MARK: u32 = 0x5182;

/// Is `ip` a peer no exit route captures and no physical interface reaches
/// (loopback)? A socket connected to one is left unbound on macOS. Pure.
pub fn stays_local(ip: std::net::IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// Held by an underlay socket's owner for the socket's life, dropped BEFORE
/// the socket closes (so no registered descriptor is ever another socket's).
#[must_use = "the socket is unregistered when this drops"]
#[derive(Debug)]
pub struct UnderlayToken(#[allow(dead_code)] Option<u64>);

impl Drop for UnderlayToken {
    fn drop(&mut self) {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        if let Some(id) = self.0 {
            apple::sockets().remove(&id);
        }
    }
}

/// A stream with its [`UnderlayToken`], the token first so it drops before
/// the stream closes its socket.
#[derive(Debug)]
pub struct Marked<S> {
    _underlay: UnderlayToken,
    inner: S,
}

impl<S> Marked<S> {
    pub fn new(token: UnderlayToken, inner: S) -> Self {
        Marked { _underlay: token, inner }
    }

    /// A stream that is not an underlay socket (a loopback test pair).
    pub fn unmarked(inner: S) -> Self {
        Marked { _underlay: UnderlayToken(None), inner }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

/// A socket with its token reads as the socket; the token goes wherever the
/// socket goes (into an `Arc` shared with a reader task, say).
impl<S> std::ops::Deref for Marked<S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.inner
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Marked<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Marked<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Dial `addr` over TCP on an underlay socket: marked before it connects.
pub async fn connect_tcp(addr: std::net::SocketAddr, sndbuf: Option<u32>) -> std::io::Result<Marked<tokio::net::TcpStream>> {
    let sock = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    if let Some(b) = sndbuf {
        let _ = sock.set_send_buffer_size(b);
    }
    let token = bind_underlay(&sock);
    let stream = sock.connect(addr).await?;
    Ok(Marked::new(token, stream))
}

/// Mark one socket of tunlion's own as underlay (see the module). Best
/// effort per socket; the exit reconcile refuses to capture traffic where
/// marking cannot work ([`can_mark`], a known physical interface).
#[cfg(unix)]
pub fn bind_underlay(sock: &impl std::os::fd::AsFd) -> UnderlayToken {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = socket2::SockRef::from(sock).set_mark(MARK);
        UnderlayToken(None)
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::os::fd::AsRawFd;
        UnderlayToken(Some(apple::register(sock.as_fd().as_raw_fd())))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
    {
        let _ = sock;
        UnderlayToken(None)
    }
}

/// No exit client on this platform (see the module).
#[cfg(windows)]
pub fn bind_underlay(_sock: &impl std::os::windows::io::AsSocket) -> UnderlayToken {
    UnderlayToken(None)
}

/// Can this process mark its sockets (Linux: CAP_NET_ADMIN for `SO_MARK`)?
/// Elsewhere, true: macOS binds by interface, which needs no privilege.
pub fn can_mark() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::net::UdpSocket::bind("127.0.0.1:0").is_ok_and(|s| socket2::SockRef::from(&s).set_mark(MARK).is_ok())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        true
    }
}

/// The physical interface underlay sockets leave by while an exit route is
/// installed (macOS), or none: binds, moves or unbinds every live one.
pub fn set_physical_interface(index: Option<u32>) {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    apple::set(index);
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let _ = index;
}

/// How many live underlay sockets are registered, and how many the last
/// interface change bound (macOS; none elsewhere), for diagnostics.
pub fn registered() -> (usize, usize) {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        (apple::sockets().len(), apple::APPLIED.load(std::sync::atomic::Ordering::Relaxed) as usize)
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        (0, 0)
    }
}

/// The interface underlay sockets are bound to now, if any.
pub fn physical_interface() -> Option<u32> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        apple::current()
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        None
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple {
    use std::collections::BTreeMap;
    use std::os::fd::{BorrowedFd, RawFd};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, MutexGuard};

    /// Live underlay sockets by token, and the interface they are bound to.
    /// One lock for both, so a socket registered while the interface moves
    /// is bound to the new one.
    struct Registry {
        fds: BTreeMap<u64, RawFd>,
        bound: Option<u32>,
    }

    static REGISTRY: Mutex<Registry> = Mutex::new(Registry { fds: BTreeMap::new(), bound: None });
    static NEXT: AtomicU64 = AtomicU64::new(1);

    fn registry() -> MutexGuard<'static, Registry> {
        REGISTRY.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) struct Fds(MutexGuard<'static, Registry>);

    impl Fds {
        pub(super) fn remove(&mut self, id: &u64) {
            self.0.fds.remove(id);
        }

        pub(super) fn len(&self) -> usize {
            self.0.fds.len()
        }

        #[cfg(test)]
        pub(super) fn has(&self, fd: RawFd) -> bool {
            self.0.fds.values().any(|f| *f == fd)
        }
    }

    pub(super) fn sockets() -> Fds {
        Fds(registry())
    }

    /// Bind (or unbind, `None`) one descriptor; the family the socket is not
    /// refuses its option, harmlessly.
    /// True when either family took it. A socket connected to a loopback
    /// address (the TURN bridge's local end, `turn_bridge`) is never bound:
    /// bound to the physical interface it could not reach loopback at all,
    /// and loopback is never captured by an exit route anyway.
    fn apply(fd: RawFd, index: Option<u32>) -> bool {
        // The descriptor is live: its token is registered, and a token drops
        // before its socket closes.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let s = socket2::SockRef::from(&fd);
        let local_peer = s.peer_addr().ok().and_then(|a| a.as_socket()).is_some_and(|a| super::stays_local(a.ip()));
        let i = if local_peer { None } else { index.and_then(std::num::NonZeroU32::new) };
        let v4 = s.bind_device_by_index_v4(i).is_ok();
        let v6 = s.bind_device_by_index_v6(i).is_ok();
        v4 || v6
    }

    /// Sockets the last [`set`] bound (for the daemon's diagnostics).
    pub(super) static APPLIED: AtomicU64 = AtomicU64::new(0);

    pub(super) fn register(fd: RawFd) -> u64 {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let mut r = registry();
        if r.bound.is_some() {
            apply(fd, r.bound);
        }
        r.fds.insert(id, fd);
        id
    }

    pub(super) fn set(index: Option<u32>) {
        let mut r = registry();
        if r.bound == index {
            return;
        }
        r.bound = index;
        let ok = r.fds.values().filter(|fd| apply(**fd, index)).count();
        APPLIED.store(ok as u64, Ordering::Relaxed);
    }

    pub(super) fn current() -> Option<u32> {
        registry().bound
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_loopback_peer_stays_local() {
        assert!(stays_local("127.0.0.1".parse().unwrap()));
        assert!(stays_local("::1".parse().unwrap()));
        assert!(stays_local("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!stays_local("162.35.114.254".parse().unwrap()));
    }

    /// A socket marked before an exit comes on is bound when it does, moved
    /// when the interface changes, unbound when it goes; one dropped is
    /// forgotten.
    #[test]
    fn live_sockets_follow_the_physical_interface() {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let t = bind_underlay(&s);
        set_physical_interface(Some(1));
        #[cfg(target_os = "macos")]
        assert_eq!(physical_interface(), Some(1));
        set_physical_interface(None);
        assert_eq!(physical_interface(), None);
        drop(t);
        #[cfg(target_os = "macos")]
        assert!(!apple::sockets().has(std::os::fd::AsRawFd::as_raw_fd(&s)), "a dropped token is forgotten");
    }
}
