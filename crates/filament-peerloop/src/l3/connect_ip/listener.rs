//! The CONNECT-IP listener: its own UDP socket, apart from the direct link's listener
//! (`filament-direct/3` and `filament-pair/1` are not touched). Started only while the `connect-ip`
//! setting is on; dropping the [`Listener`] closes the socket and ends every session.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::task::JoinHandle;

use super::server::{serve, Host};

/// The default UDP port. Not a registered one; 4437 follows the direct link's own unregistered range.
pub const DEFAULT_PORT: u16 = 4437;

pub struct Listener {
    task: JoinHandle<()>,
    endpoint: quinn::Endpoint,
}

impl Listener {
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
        self.endpoint.close(0u32.into(), b"");
    }
}

/// Bind `port` (dual-stack when the host has IPv6) and serve every incoming connection with `host`.
pub fn start(host: Arc<dyn Host>, tls: quinn::ServerConfig, port: u16) -> Result<Listener> {
    let v6: SocketAddr = (std::net::Ipv6Addr::UNSPECIFIED, port).into();
    let v4: SocketAddr = (std::net::Ipv4Addr::UNSPECIFIED, port).into();
    let endpoint = quinn::Endpoint::server(tls.clone(), v6)
        .or_else(|_| quinn::Endpoint::server(tls, v4))
        .with_context(|| format!("bind UDP {port}"))?;
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let host = host.clone();
            tokio::spawn(async move {
                let _ = serve(incoming, host).await;
            });
        }
    });
    Ok(Listener { task, endpoint })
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
        let l = start(Arc::new(Nobody(watch::channel(0).0)), cfg, 0).unwrap();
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
