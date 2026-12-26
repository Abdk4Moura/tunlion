//! The step-0 gate: every probe row against the in-process `turn::server`,
//! and the live probe of our coturn and Cloudflare (ignored; run by hand with
//! a credentials file, see [`live_probe`]).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use webrtc::turn::auth::{generate_long_term_credentials, LongTermAuthHandler};
use webrtc::turn::relay::relay_static::RelayAddressGeneratorStatic;
use webrtc::turn::server::config::{ConnConfig, ServerConfig};
use webrtc::turn::server::Server;
use webrtc::util::vnet::net::Net;

use super::probe::{self, Outcome};
use super::turn_client::{decode_channel_data, encode_channel_data, Credentials, TurnClient};

const SECRET: &str = "step-0-test-secret";

/// An in-process TURN server on loopback with coturn's REST-API credential
/// rule (`LongTermAuthHandler`: the username is the expiry, checked on every
/// authenticated request).
pub(crate) async fn server() -> (Server, SocketAddr) {
    let conn = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind"),
    );
    let addr = conn.local_addr().expect("addr");
    let server = Server::new(ServerConfig {
        conn_configs: vec![ConnConfig {
            conn,
            relay_addr_generator: Box::new(RelayAddressGeneratorStatic {
                relay_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                address: "127.0.0.1".to_owned(),
                net: Arc::new(Net::new(None)),
            }),
        }],
        realm: "tunlion.test".to_owned(),
        auth_handler: Arc::new(LongTermAuthHandler::new(SECRET.to_owned())),
        channel_bind_timeout: Duration::ZERO,
        alloc_close_notify: None,
    })
    .await
    .expect("turn server");
    (server, addr)
}

pub(crate) fn creds(valid_for: Duration) -> Credentials {
    let (username, password) = generate_long_term_credentials(SECRET, valid_for).expect("creds");
    Credentials { username, password }
}

#[test]
fn channel_data_has_a_four_byte_header_and_no_padding_over_udp() {
    let mut out = Vec::new();
    encode_channel_data(0x4001, b"abcde", &mut out);
    assert_eq!(out, [0x40, 0x01, 0x00, 0x05, b'a', b'b', b'c', b'd', b'e']);
    assert_eq!(decode_channel_data(&out), Some((0x4001, &b"abcde"[..])));
    // A STUN message (first two bits zero) is never read as ChannelData.
    assert_eq!(
        decode_channel_data(&[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42]),
        None
    );
    // A length past the buffer is not ChannelData either.
    assert_eq!(decode_channel_data(&[0x40, 0x00, 0x00, 0x09, 1, 2]), None);
}

/// Every row of the probe on the in-process server: the answers the design
/// relies on, and the 420 and expiry paths it must handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_answers_every_row_against_the_in_process_server() {
    let (srv, addr) = server().await;
    let expires = SystemTime::now() + Duration::from_secs(2);
    let cfg = probe::Config {
        server: addr,
        creds: creds(Duration::from_secs(3600)),
        short: Some((creds(Duration::from_secs(2)), expires)),
        rate: 4_000_000,
        flood: Duration::from_millis(500),
        packet: 1200,
        pings: 20,
        acks: true,
    };
    let report = tokio::time::timeout(Duration::from_secs(30), probe::run(&cfg))
        .await
        .expect("probe bounded")
        .expect("probe ran");
    println!("{report}");

    // turn::server does not send with DF set, so it refuses DONT-FRAGMENT as
    // an unknown comprehension-required attribute, and the probe allocates
    // without it.
    assert_eq!(report.dont_fragment, Outcome::Refused(420));
    let (a, b) = report.relayed.expect("both allocations");
    assert_ne!(a, b);
    assert!(report.channel_bind.ok(), "{}", report.channel_bind);
    for row in [&report.relay_to_relay.0, &report.relay_to_relay.1] {
        assert_eq!(
            row,
            &Outcome::Ok("20 of 20 arrived, 20 as ChannelData, 0 as Data indications".into())
        );
    }
    let rate = report.rate.expect("rate measured");
    assert!(rate.received > 0, "{rate:?}");
    // The credential expired under a live allocation: the server refuses the
    // same username on Refresh and on ChannelBind.
    assert!(
        matches!(report.refresh_after_expiry, Some(Outcome::Refused(_))),
        "{:?}",
        report.refresh_after_expiry
    );
    assert!(
        matches!(report.bind_after_expiry, Some(Outcome::Refused(_))),
        "{:?}",
        report.bind_after_expiry
    );
    assert!(report.release.ok(), "{}", report.release);
    srv.close().await.expect("close");
}

/// A wrong password is a refusal, not a hang or a retry loop.
#[tokio::test]
async fn a_wrong_password_is_refused() {
    let (srv, addr) = server().await;
    let mut bad = creds(Duration::from_secs(3600));
    bad.password.push('x');
    let mut c = TurnClient::connect(addr, bad).await.expect("connect");
    let r = tokio::time::timeout(Duration::from_secs(10), c.allocate(false, None))
        .await
        .expect("bounded");
    assert!(r.as_ref().err().and_then(|e| e.code()).is_some(), "{r:?}");
    srv.close().await.expect("close");
}

/// A server that never answers is a timeout within the RTO schedule.
#[tokio::test]
async fn a_silent_server_times_out_within_the_schedule() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let mut c = TurnClient::connect(silent.local_addr().unwrap(), creds(Duration::from_secs(60)))
        .await
        .expect("connect");
    let started = std::time::Instant::now();
    let r = c.allocate(false, None).await;
    assert!(
        matches!(r, Err(super::turn_client::TurnError::Timeout { .. })),
        "{r:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(7),
        "{:?}",
        started.elapsed()
    );
}

/// The live probe of real TURN servers. Ignored: it needs credentials and the
/// network. `TUNLION_TURN_PROBE_FILE` names a JSON file (mode 600; never in
/// argv) holding an array of
/// `{"name", "server": "host:port", "username", "password",
///   "short": {"username", "password", "expires": unix_secs}?,
///   "rate": bytes_per_s?, "flood_ms": ms?}`.
/// Prints one table per server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live: needs TURN credentials and the network"]
async fn live_probe() {
    let path = std::env::var("TUNLION_TURN_PROBE_FILE").expect("TUNLION_TURN_PROBE_FILE");
    let raw = std::fs::read_to_string(path).expect("read probe file");
    let servers: Vec<serde_json::Value> =
        serde_json::from_str(&raw).expect("probe file is a JSON array");
    for s in servers {
        let name = s["name"].as_str().unwrap_or("server").to_owned();
        let host = s["server"].as_str().expect("server");
        let addr = tokio::net::lookup_host(host)
            .await
            .expect("resolve")
            .find(|a| a.is_ipv4())
            .expect("an IPv4 address");
        let c = |v: &serde_json::Value| Credentials {
            username: v["username"].as_str().expect("username").to_owned(),
            password: v["password"].as_str().expect("password").to_owned(),
        };
        let short = s.get("short").filter(|v| !v.is_null()).map(|v| {
            (
                c(v),
                SystemTime::UNIX_EPOCH
                    + Duration::from_secs(v["expires"].as_u64().expect("expires")),
            )
        });
        let cfg = probe::Config {
            server: addr,
            creds: c(&s),
            short,
            rate: s["rate"].as_u64().unwrap_or(10_000_000),
            flood: Duration::from_millis(s["flood_ms"].as_u64().unwrap_or(5000)),
            packet: 1200,
            pings: 20,
            acks: s["acks"].as_bool().unwrap_or(true),
        };
        match tokio::time::timeout(Duration::from_secs(180), probe::run(&cfg)).await {
            Ok(Ok(report)) => println!("\n### {name} ({host})\n\n{report}"),
            Ok(Err(e)) => println!("\n### {name} ({host})\n\nprobe failed: {e}"),
            Err(_) => println!("\n### {name} ({host})\n\nprobe timed out"),
        }
    }
}
