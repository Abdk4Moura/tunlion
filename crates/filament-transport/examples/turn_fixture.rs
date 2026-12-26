//! A TURN server for gates: `turn::server` on 127.0.0.1, with coturn's REST
//! credential rule (`use-auth-secret`). The relayed-QUIC gates point the
//! fixture backend's `FIL_TURN_HOST`/`FIL_TURN_SECRET` at it.
//!
//! `TURN_FIXTURE_SECRET=s cargo run --example turn_fixture -- <port>`

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use webrtc::turn::auth::LongTermAuthHandler;
use webrtc::turn::relay::relay_static::RelayAddressGeneratorStatic;
use webrtc::turn::server::config::{ConnConfig, ServerConfig};
use webrtc::turn::server::Server;
use webrtc::util::vnet::net::Net;

#[tokio::main]
async fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|p| p.parse().ok())
        .unwrap_or(3478);
    let secret = std::env::var("TURN_FIXTURE_SECRET").expect("TURN_FIXTURE_SECRET");
    let conn = Arc::new(
        tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect("bind"),
    );
    let server = Server::new(ServerConfig {
        conn_configs: vec![ConnConfig {
            conn,
            relay_addr_generator: Box::new(RelayAddressGeneratorStatic {
                relay_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                address: "127.0.0.1".to_owned(),
                net: Arc::new(Net::new(None)),
            }),
        }],
        realm: "tunlion.fixture".to_owned(),
        auth_handler: Arc::new(LongTermAuthHandler::new(secret)),
        channel_bind_timeout: Duration::ZERO,
        alloc_close_notify: None,
    })
    .await
    .expect("turn server");
    println!("turn fixture on 127.0.0.1:{port}");
    tokio::signal::ctrl_c().await.ok();
    let _ = server.close().await;
}
