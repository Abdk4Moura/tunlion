//! The CONNECT-IP listener: its own UDP socket, apart from the direct link's listener
//! (`filament-direct/3` and `filament-pair/1` are not touched). Started only while the `connect-ip`
//! setting is on; dropping the [`Listener`] closes the socket and ends every session.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::task::JoinHandle;

use super::server::{serve, Host, Sessions};

/// The default UDP port. Not a registered one; 4437 follows the direct link's own unregistered range.
pub const DEFAULT_PORT: u16 = 4437;

/// Connections at once, enrolled or not. A handshake costs a client one certificate and this
/// device a TLS handshake and an HTTP/3 setup; past this an incoming connection is refused.
pub const MAX_CONNECTIONS: usize = 128;

/// What one connection may hold. The defaults suit a general server: a megabyte of datagram buffer
/// and a hundred streams per connection, for peers that have not yet shown a key.
fn transport() -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.datagram_receive_buffer_size(Some(256 * 1024));
    t.max_concurrent_bidi_streams(8u8.into());
    t.max_concurrent_uni_streams(8u8.into());
    t.max_idle_timeout(Some(std::time::Duration::from_secs(30).try_into().expect("a small timeout")));
    t
}

/// Counts a connection while it lives.
struct Counted(Arc<AtomicUsize>);
impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// THE admission decision: a connection is counted in while it lives, or refused at `cap`.
fn admit(open: &Arc<AtomicUsize>, cap: usize) -> Option<Counted> {
    if open.fetch_add(1, Ordering::Relaxed) >= cap {
        open.fetch_sub(1, Ordering::Relaxed);
        return None;
    }
    Some(Counted(open.clone()))
}

pub struct Listener {
    task: JoinHandle<()>,
    endpoint: quinn::Endpoint,
    pin: [u8; 32],
}

impl Listener {
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// What a client needs to find and trust this listener, for `status --json`: the port and the
    /// SHA-256 of the server key (SPKI) it must pin. The owner reads it on the device that serves.
    pub fn info(&self) -> serde_json::Value {
        let pin: String = self.pin.iter().map(|b| format!("{b:02x}")).collect();
        serde_json::json!({ "port": self.endpoint.local_addr().map(|a| a.port()).unwrap_or(0), "server_pin_sha256": pin })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
        self.endpoint.close(0u32.into(), b"");
    }
}

/// Bind `port` (dual-stack when the host has IPv6) and serve every incoming connection with `host`.
pub fn start(host: Arc<dyn Host>, mut tls: quinn::ServerConfig, pin: [u8; 32], port: u16) -> Result<Listener> {
    tls.transport_config(Arc::new(transport()));
    let v6: SocketAddr = (std::net::Ipv6Addr::UNSPECIFIED, port).into();
    let v4: SocketAddr = (std::net::Ipv4Addr::UNSPECIFIED, port).into();
    let endpoint = quinn::Endpoint::server(tls.clone(), v6)
        .or_else(|_| quinn::Endpoint::server(tls, v4))
        .with_context(|| format!("bind UDP {port}"))?;
    let ep = endpoint.clone();
    let sessions = Arc::new(Sessions::default());
    let open = Arc::new(AtomicUsize::new(0));
    let task = tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let Some(counted) = admit(&open, MAX_CONNECTIONS) else {
                incoming.refuse();
                continue;
            };
            let (host, sessions) = (host.clone(), sessions.clone());
            tokio::spawn(async move {
                let _counted = counted;
                let _ = serve(incoming, host, sessions).await;
            });
        }
    });
    Ok(Listener { task, endpoint, pin })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l3::connect_ip::{server::ClientKey, tls};
    use async_trait::async_trait;
    use filament_transport::net::Transport;
    use std::net::IpAddr;
    use tokio::sync::watch;
    use tunlion_access::Prefix;

    struct Nobody(watch::Sender<u64>);

    #[async_trait]
    impl Host for Nobody {
        fn reach(&self, _: &ClientKey) -> Option<Vec<Prefix>> {
            None
        }
        fn own_addr(&self) -> IpAddr {
            "fd00::1".parse().unwrap()
        }
        fn name(&self, _: &ClientKey) -> String {
            String::new()
        }
        fn assigned(&self, _: &ClientKey) -> IpAddr {
            "fd00::2".parse().unwrap()
        }
        fn changes(&self) -> watch::Receiver<u64> {
            self.0.subscribe()
        }
        async fn attach(&self, _: &str, _: &ClientKey, _: &str, _: IpAddr, _: Arc<dyn Transport>) {}
        async fn detach(&self, _: &str) {}
    }

    /// At the cap a connection is refused; one that ends frees its place.
    #[test]
    fn a_connection_past_the_cap_is_refused_and_a_closed_one_frees_its_place() {
        let open = Arc::new(AtomicUsize::new(0));
        let a = admit(&open, 2).expect("first");
        let _b = admit(&open, 2).expect("second");
        assert!(admit(&open, 2).is_none(), "third is past the cap");
        assert_eq!(open.load(Ordering::Relaxed), 2, "a refusal leaves the count as it was");
        drop(a);
        assert!(admit(&open, 2).is_some(), "a place is free again");
        assert!(MAX_CONNECTIONS >= 16, "the cap must leave room for real clients");
    }

    /// The listener holds its socket exactly as long as it lives, and the key file it needs is made
    /// once and read back the same (so a client's pin survives a restart).
    #[tokio::test]
    async fn the_listener_owns_its_port_until_dropped_and_its_key_is_stable() {
        let dir = std::env::temp_dir().join(format!("cip-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let k1 = tls::load_or_create_key_blocking(&dir).unwrap();
        assert_eq!(k1, tls::load_or_create_key_blocking(&dir).unwrap(), "the same key the second time");
        let (cfg, pin1) = tls::server_config(&k1).unwrap();
        assert_eq!(pin1, tls::server_config(&k1).unwrap().1, "the pin follows the key");
        let l = start(Arc::new(Nobody(watch::channel(0).0)), cfg, pin1, 0).unwrap();
        let pin_hex: String = pin1.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(l.info()["server_pin_sha256"], pin_hex.as_str(), "the status shows the pin a client must trust");
        let port = l.local_addr().unwrap().port();
        assert!(std::net::UdpSocket::bind(("0.0.0.0", port)).is_err(), "the port is held");
        drop(l);
        // The runtime drops the socket when the endpoint's driver sees the close: soon, not at `drop`.
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while std::net::UdpSocket::bind(("0.0.0.0", port)).is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the port was not released after the listener was dropped");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
