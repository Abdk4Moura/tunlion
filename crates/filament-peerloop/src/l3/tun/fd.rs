//! A kernel TUN reached through an already-open file descriptor.
//!
//! Android's `VpnService` is the process that may create a TUN; it hands the
//! descriptor to the app (`Builder.establish()`), and the app passes that
//! descriptor to the core. This backend wraps the descriptor in tokio's
//! `AsyncFd` and moves bare IP packets exactly as the Linux, macOS and Windows
//! backends do. Framing, addresses and routes belong to the platform owner
//! (`VpnService.Builder` on Android).

use anyhow::{Context, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use tokio::io::unix::AsyncFd;

/// An fd-backed TUN endpoint. Dropping it closes the descriptor.
pub struct FdTun {
    fd: AsyncFd<OwnedFd>,
    name: String,
}

impl FdTun {
    /// Adopt `raw` as a non-blocking kernel TUN endpoint. The caller transfers
    /// ownership of the descriptor; an error closes it.
    pub fn from_raw_fd(raw: RawFd, name: &str) -> Result<FdTun> {
        if raw < 0 {
            anyhow::bail!("invalid tun fd {raw}");
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            anyhow::bail!("fcntl(F_GETFL) on tun fd: {}", std::io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0 {
            let rc = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
            if rc < 0 {
                anyhow::bail!("fcntl(F_SETFL) on tun fd: {}", std::io::Error::last_os_error());
            }
        }
        let fd = AsyncFd::new(owned).context("register tun fd with the reactor")?;
        Ok(FdTun { fd, name: name.to_string() })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Read one bare IP packet. A non-blocking EWOULDBLOCK waits for readiness.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(inner.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => return res.map_err(Into::into),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write one bare IP packet.
    pub async fn send(&self, packet: &[u8]) -> Result<usize> {
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::write(inner.as_raw_fd(), packet.as_ptr() as *const libc::c_void, packet.len())
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => return res.map_err(Into::into),
                Err(_would_block) => continue,
            }
        }
    }
}

#[async_trait::async_trait]
impl super::TunDevice for FdTun {
    fn name(&self) -> &str {
        FdTun::name(self)
    }
    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        FdTun::recv(self, buf).await
    }
    async fn send(&self, packet: &[u8]) -> Result<usize> {
        FdTun::send(self, packet).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn datagram_pair() -> (FdTun, OwnedFd) {
        let mut fds = [-1; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        let tun = FdTun::from_raw_fd(fds[0], "tunlion0").unwrap();
        let peer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        (tun, peer)
    }

    #[tokio::test]
    async fn the_endpoint_reports_its_name() {
        let (tun, _peer) = datagram_pair();
        assert_eq!(tun.name(), "tunlion0");
    }

    #[tokio::test]
    async fn packets_cross_the_adopted_descriptor_both_ways() {
        let (tun, peer) = datagram_pair();
        let out = [0x45, 0, 0, 20, 1, 2, 3, 4];
        let n = unsafe { libc::write(peer.as_raw_fd(), out.as_ptr() as *const libc::c_void, out.len()) };
        assert_eq!(n, out.len() as isize);
        let mut buf = [0u8; 64];
        let n = tun.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &out);

        let reply = [0x60, 0, 0, 0, 0, 8, 17, 64];
        tun.send(&reply).await.unwrap();
        let mut back = [0u8; 64];
        let n = unsafe { libc::read(peer.as_raw_fd(), back.as_mut_ptr() as *mut libc::c_void, back.len()) };
        assert_eq!(n, reply.len() as isize);
        assert_eq!(&back[..n as usize], &reply);
    }

    #[tokio::test]
    async fn a_closed_peer_reads_as_zero_length_packet() {
        let (tun, peer) = datagram_pair();
        drop(peer);
        let mut buf = [0u8; 64];
        let n = tun.recv(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "a closed tun descriptor ends the packet reader");
    }
}
