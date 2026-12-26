//! The step-1 gate: quinn over [`RelaySocket`] through the in-process
//! `turn::server`, with the direct link's own handshake (the hybrid key
//! exchange and the pair-secret MAC), in both pair shapes the design dials,
//! and the allocation-lost latch. Every await is bounded: a hang must fail.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::socket::RelaySocket;
use super::tests::{creds, server};

const BOUND: Duration = Duration::from_secs(20);
const TKEY: [u8; 32] = [7u8; 32];

async fn bounded<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(BOUND, f)
        .await
        .unwrap_or_else(|_| panic!("{what}: no answer within {BOUND:?}"))
}

fn endpoint_on(sock: Arc<RelaySocket>) -> quinn::Endpoint {
    let mut ep = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(crate::direct::server_config().expect("server config")),
        sock.view(None),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("endpoint over the relay socket");
    ep.set_default_client_config(crate::direct::client_config().expect("client config"));
    ep
}

fn payload(len: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Dial `to` from `dialer`, accept on `acceptor`, run the direct handshake's
/// MAC both ways, move `len` bytes and a datagram each way. Returns the
/// transfer's rate in MB/s.
async fn link_and_move(
    dialer: &quinn::Endpoint,
    acceptor: &quinn::Endpoint,
    to: SocketAddr,
    len: usize,
) -> f64 {
    let dial = async {
        let conn = dialer
            .connect(to, "filament-direct")
            .expect("connect")
            .await
            .expect("dial handshake");
        crate::direct::authenticate(&conn, &TKEY, true)
            .await
            .expect("dialer MAC");
        conn
    };
    let accept = async {
        let inc = acceptor.accept().await.expect("an incoming connection");
        let conn = inc.await.expect("accept handshake");
        crate::direct::authenticate(&conn, &TKEY, false)
            .await
            .expect("acceptor MAC");
        conn
    };
    let (a, b) = bounded("handshake and MAC", async { tokio::join!(dial, accept) }).await;
    assert_eq!(
        crate::direct::negotiated_group(&a),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "the relayed link negotiates the same hybrid group as a direct one"
    );

    let data = payload(len);
    let want = Sha256::digest(&data);
    let started = Instant::now();
    let send = async {
        let mut s = a.open_uni().await.expect("open");
        s.write_all(&data).await.expect("write");
        s.finish().expect("finish");
        s.stopped().await.ok();
    };
    let recv = async {
        let mut r = b.accept_uni().await.expect("accept stream");
        r.read_to_end(len + 1).await.expect("read")
    };
    let (_, got) = bounded("transfer", async { tokio::join!(send, recv) }).await;
    let secs = started.elapsed().as_secs_f64();
    assert_eq!(got.len(), len);
    assert_eq!(Sha256::digest(&got), want, "bytes arrive intact");

    a.send_datagram(b"a-to-b".to_vec().into())
        .expect("datagram");
    b.send_datagram(b"b-to-a".to_vec().into())
        .expect("datagram");
    assert_eq!(
        &bounded("datagram at b", b.read_datagram())
            .await
            .expect("read")[..],
        b"a-to-b"
    );
    assert_eq!(
        &bounded("datagram at a", a.read_datagram())
            .await
            .expect("read")[..],
        b"b-to-a"
    );
    a.close(0u32.into(), b"done");
    len as f64 / secs / 1e6
}

/// Relay to relay. Neither side binds ahead: A's first packets wait for the
/// channel its first send asks for; B (which only permitted A's IP) gets them
/// as Data indications, binds a channel back, and its answers wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_runs_relay_to_relay_with_the_direct_handshake() {
    let (srv, addr) = server().await;
    let a = bounded(
        "allocate a",
        RelaySocket::allocate(addr, creds(Duration::from_secs(3600))),
    )
    .await
    .expect("a");
    let b = bounded(
        "allocate b",
        RelaySocket::allocate(addr, creds(Duration::from_secs(3600))),
    )
    .await
    .expect("b");
    // turn::server refuses DONT-FRAGMENT, so quinn is told packets may fragment.
    assert!(!a.dont_fragment());
    let (ea, eb) = (endpoint_on(a.clone()), endpoint_on(b.clone()));
    bounded("permit", b.permit(vec![a.relayed().ip()]))
        .await
        .expect("permission");

    let rate = link_and_move(&ea, &eb, b.relayed(), 8 << 20).await;
    println!("relay to relay: 8 MiB at {rate:.1} MB/s");
    assert!(
        a.channel(b.relayed()).is_some(),
        "a bound a channel on its first send"
    );
    assert!(
        b.channel(a.relayed()).is_some(),
        "b bound a channel on the first indication"
    );
    assert!(!a.lost() && !b.lost());

    bounded("release a", a.release()).await.expect("release");
    assert!(a.lost(), "a released allocation is lost");
    srv.close().await.expect("close");
}

/// Half relay: a plain quinn endpoint dials our relayed address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_runs_from_a_plain_peer_to_our_relayed_address() {
    let (srv, addr) = server().await;
    let a = bounded(
        "allocate",
        RelaySocket::allocate(addr, creds(Duration::from_secs(3600))),
    )
    .await
    .expect("a");
    let ea = endpoint_on(a.clone());
    let mut plain = quinn::Endpoint::server(
        crate::direct::server_config().expect("server config"),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .expect("plain endpoint");
    plain.set_default_client_config(crate::direct::client_config().expect("client config"));
    bounded("permit", a.permit(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]))
        .await
        .expect("permission");

    link_and_move(&plain, &ea, a.relayed(), 1 << 20).await;
    // And the other way on the same allocation: we dial the plain peer.
    let plain_addr = plain.local_addr().expect("plain addr");
    link_and_move(&ea, &plain, plain_addr, 1 << 20).await;
    srv.close().await.expect("close");
}

/// The server drops the allocation without a word: the next check is refused
/// (437 allocation mismatch) and the socket is latched lost, and quinn's sends
/// on it fail instead of vanishing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_allocation_latches_lost_on_the_next_check() {
    let (srv, addr) = server().await;
    let c = creds(Duration::from_secs(3600));
    let username = c.username.clone();
    let a = bounded("allocate", RelaySocket::allocate(addr, c))
        .await
        .expect("a");
    let _ea = endpoint_on(a.clone());
    bounded("check while alive", a.check())
        .await
        .expect("a live allocation refreshes");
    assert!(!a.lost());

    bounded("delete", srv.delete_allocations_by_username(username))
        .await
        .expect("delete");
    let r = bounded("check after delete", a.check()).await;
    assert!(r.is_err(), "{r:?}");
    assert!(a.lost(), "a refused check latches the socket lost");
    assert!(
        a.lost_reason().is_some_and(|w| w.contains("refresh")),
        "{:?}",
        a.lost_reason()
    );
    srv.close().await.expect("close");
}

/// A full-size overlay packet (1280 bytes, the TUN MTU) crosses a relayed
/// link from its first datagram. `turn::server` refuses DONT-FRAGMENT, as
/// Cloudflare does, so quinn never runs path MTU discovery here: the link
/// keeps the size it started at for its whole life.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_size_overlay_packet_crosses_a_relay_that_refuses_dont_fragment() {
    let (srv, addr) = server().await;
    let a = bounded("allocate a", RelaySocket::allocate(addr, creds(Duration::from_secs(3600))))
        .await
        .expect("a");
    let b = bounded("allocate b", RelaySocket::allocate(addr, creds(Duration::from_secs(3600))))
        .await
        .expect("b");
    assert!(!a.dont_fragment() && !b.dont_fragment(), "the server refuses DONT-FRAGMENT");
    let (ea, eb) = (endpoint_on(a.clone()), endpoint_on(b.clone()));
    bounded("permit", b.permit(vec![a.relayed().ip()])).await.expect("permission");
    let dial = async { ea.connect(b.relayed(), "filament-direct").expect("connect").await.expect("dial") };
    let accept = async { eb.accept().await.expect("incoming").await.expect("accept") };
    let (ca, cb) = bounded("handshake", async { tokio::join!(dial, accept) }).await;
    for (end, c) in [("dialer", &ca), ("acceptor", &cb)] {
        let max = c.max_datagram_size().expect("datagrams negotiated");
        assert!(max >= 1280, "{end}: a relayed link carries {max}-byte datagrams, under the 1280-byte TUN MTU");
    }
    let packet = payload(1280);
    ca.send_datagram(packet.clone().into()).expect("a 1280-byte datagram is accepted");
    let got = bounded("the full-size datagram", cb.read_datagram()).await.expect("read");
    assert_eq!(&got[..], &packet[..]);
    ca.close(0u32.into(), b"done");
    bounded("release a", a.release()).await.expect("release");
    bounded("release b", b.release()).await.expect("release");
    srv.close().await.expect("close");
}

/// The slow-link gate's relayed S2 in one process: the accepting end's
/// allocation moves under a live link (the host lost the address its TURN
/// socket sent from, so the socket allocates anew; `RelaySocket::moved` is
/// what a refused send calls), while a stream carries data from it. The
/// link carries on over the new allocation: the stream opened before the
/// move delivers after it in both directions, no allocation is latched lost,
/// and the dialing end's link names the new relayed address once validated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_survives_its_accepting_end_moving_to_a_new_allocation() {
    use crate::direct::path_socket::PathSocket;
    let (srv, addr) = server().await;
    let a = bounded("allocate a", RelaySocket::allocate(addr, creds(Duration::from_secs(3600))))
        .await
        .expect("a");
    let b = bounded("allocate b", RelaySocket::allocate(addr, creds(Duration::from_secs(3600))))
        .await
        .expect("b");
    let ea = crate::direct::endpoint_over(PathSocket::over_view(a.view(Some(b.relayed()))).expect("a path socket"))
        .expect("a endpoint");
    let eb = crate::direct::endpoint_over(PathSocket::over_view(b.view(Some(a.relayed()))).expect("b path socket"))
        .expect("b endpoint");
    bounded("permit", b.permit(vec![a.relayed().ip()])).await.expect("permission");
    let to = b.relayed();
    let dial = async {
        let conn = ea.connect(to, "filament-direct").expect("connect").await.expect("dial handshake");
        let (s, r) = crate::direct::authenticate(&conn, &TKEY, true).await.expect("dialer MAC");
        (conn, s, r)
    };
    let accept = async {
        let conn = eb.accept().await.expect("incoming").await.expect("accept handshake");
        let (s, r) = crate::direct::authenticate(&conn, &TKEY, false).await.expect("acceptor MAC");
        (conn, s, r)
    };
    let ((a_conn, a_s, a_r), (b_conn, b_s, b_r)) = bounded("handshake", async { tokio::join!(dial, accept) }).await;
    let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
    let link = crate::direct::make_transport("b".into(), a_conn.clone(), a_s, a_r, a_tx, false, Some(ea.clone()), true, None);
    let _b_link = crate::direct::make_transport("a".into(), b_conn.clone(), b_s, b_r, b_tx, true, Some(eb.clone()), true, None);

    let (mut a_send, mut a_recv) = bounded("open", a_conn.open_bi()).await.expect("open stream");
    bounded("hello", a_send.write_all(b"hello")).await.expect("write hello");
    let (mut b_send, mut b_recv) = bounded("accept stream", b_conn.accept_bi()).await.expect("accept stream");
    let mut hello = [0u8; 5];
    bounded("read hello", b_recv.read_exact(&mut hello)).await.expect("read hello");
    let chunk = payload(256 * 1024);
    let mut got = vec![0u8; chunk.len()];
    bounded("write before", b_send.write_all(&chunk)).await.expect("write before");
    bounded("read before", a_recv.read_exact(&mut got)).await.expect("read before");

    let before = b.relayed();
    bounded("the move", b.move_now()).await.expect("a new allocation");
    let moved = b.relayed();
    assert_ne!(moved, before, "the accepting end has a new relayed address");

    let (wrote, read) = tokio::join!(
        bounded("write after the move", b_send.write_all(&chunk)),
        bounded("the stream after the move", a_recv.read_exact(&mut got)),
    );
    wrote.expect("write after");
    read.expect("read after");
    assert_eq!(got, chunk);
    bounded("write back", a_send.write_all(b"after")).await.expect("write back");
    let mut back = [0u8; 5];
    bounded("read back", b_recv.read_exact(&mut back)).await.expect("read back");
    assert_eq!(&back, b"after");
    assert!(a_conn.close_reason().is_none() && b_conn.close_reason().is_none());
    assert!(!a.lost() && !b.lost(), "a move is not a loss");
    // The validation rides the link's own traffic: each exchange is a chance
    // for the challenge and its answer to cross.
    for _ in 0..50 {
        if link.remote_addr() == Some(moved) {
            break;
        }
        bounded("ping", a_send.write_all(b"p")).await.expect("ping");
        bounded("pong", b_recv.read_exact(&mut back[..1])).await.expect("pong");
    }
    assert_eq!(link.remote_addr(), Some(moved), "the dialing end validated the new relayed address");
    srv.close().await.expect("close");
}

/// Two links between the same two allocations at once (a session with its
/// warm relay path, and a second build between the same pair): each end's
/// allocation has two views for the same peer relayed address. Each link
/// keeps its own datagrams: the second claimant of an address is reached by
/// its connection IDs, never by the address alone, and the first keeps the
/// address. Before, the second view took the address over, and every
/// datagram of the first link went to the second link's endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_links_between_one_pair_of_allocations_keep_their_own_datagrams() {
    use crate::direct::path_socket::PathSocket;
    let (srv, addr) = server().await;
    let a = bounded("allocate a", RelaySocket::allocate(addr, creds(Duration::from_secs(3600))))
        .await
        .expect("a");
    let b = bounded("allocate b", RelaySocket::allocate(addr, creds(Duration::from_secs(3600))))
        .await
        .expect("b");
    let endpoint = |sock: &Arc<RelaySocket>, peer: SocketAddr| {
        crate::direct::endpoint_over(PathSocket::over_view(sock.view(Some(peer))).expect("a path socket"))
            .expect("an endpoint")
    };
    bounded("permit b", b.permit(vec![a.relayed().ip()])).await.expect("permission");
    bounded("permit a", a.permit(vec![b.relayed().ip()])).await.expect("permission");
    let link = |ea: quinn::Endpoint, eb: quinn::Endpoint, to: SocketAddr| async move {
        let dial = async { ea.connect(to, "filament-direct").expect("connect").await.expect("dial handshake") };
        let accept = async { eb.accept().await.expect("incoming").await.expect("accept handshake") };
        bounded("handshake", async { tokio::join!(dial, accept) }).await
    };
    // Each link moves bytes both ways on a stream of its own.
    async fn exchange(what: &str, x: &quinn::Connection, y: &quinn::Connection) {
        let data = payload(64 * 1024);
        let (mut s, mut r) = bounded(what, x.open_bi()).await.expect("open");
        bounded(what, s.write_all(&data)).await.expect("write");
        let (mut ys, mut yr) = bounded(what, y.accept_bi()).await.expect("accept");
        let mut got = vec![0u8; data.len()];
        bounded(what, yr.read_exact(&mut got)).await.expect("read");
        assert_eq!(got, data, "{what}: the bytes arrived intact");
        bounded(what, ys.write_all(&data)).await.expect("write back");
        bounded(what, r.read_exact(&mut got)).await.expect("read back");
        assert_eq!(got, data, "{what}: the bytes came back intact");
    }
    let (ea1, eb1) = (endpoint(&a, b.relayed()), endpoint(&b, a.relayed()));
    let (a1, b1) = link(ea1.clone(), eb1.clone(), b.relayed()).await;
    exchange("the first link", &a1, &b1).await;

    let (ea2, eb2) = (endpoint(&a, b.relayed()), endpoint(&b, a.relayed()));
    let (a2, b2) = link(ea2.clone(), eb2.clone(), b.relayed()).await;
    exchange("the second link", &a2, &b2).await;
    exchange("the first link beside the second", &a1, &b1).await;
    assert_eq!((ea1.open_connections(), eb1.open_connections()), (1, 1), "the first link's endpoints hold its one connection");

    // The second link ends; the first keeps its address and its datagrams.
    a2.close(0u32.into(), b"done");
    drop((a2, b2, ea2, eb2));
    exchange("the first link after the second ended", &a1, &b1).await;
    assert!(a1.close_reason().is_none() && b1.close_reason().is_none());
    srv.close().await.expect("close");
}

/// A UDP proxy in front of the TURN server that counts handshake rounds: a
/// round is the client's requests sent before the server's next answer, so
/// requests sent together (pipelined) are one round and a request sent only
/// after an answer starts the next. Each client address gets its own
/// upstream socket, so the server sees a moved client as a new 5-tuple.
struct RoundProxy {
    addr: SocketAddr,
    rounds: Arc<std::sync::atomic::AtomicU64>,
    answered: Arc<std::sync::atomic::AtomicBool>,
}

impl RoundProxy {
    fn reset(&self) {
        use std::sync::atomic::Ordering;
        self.rounds.store(0, Ordering::SeqCst);
        self.answered.store(true, Ordering::SeqCst);
    }
    fn rounds(&self) -> u64 {
        self.rounds.load(std::sync::atomic::Ordering::SeqCst)
    }
}

async fn round_proxy(server: SocketAddr) -> RoundProxy {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("front"));
    let addr = front.local_addr().expect("front addr");
    let rounds = Arc::new(AtomicU64::new(0));
    let answered = Arc::new(AtomicBool::new(true));
    let (r, a) = (rounds.clone(), answered.clone());
    tokio::spawn(async move {
        let mut ups: std::collections::HashMap<SocketAddr, Arc<tokio::net::UdpSocket>> = Default::default();
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, from)) = front.recv_from(&mut buf).await {
            let stun = buf[0] & 0xC0 == 0;
            if stun && a.swap(false, Ordering::SeqCst) {
                r.fetch_add(1, Ordering::SeqCst);
            }
            let up = match ups.get(&from) {
                Some(u) => u.clone(),
                None => {
                    let u = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("upstream"));
                    u.connect(server).await.expect("connect upstream");
                    let (front, u2, a2) = (front.clone(), u.clone(), a.clone());
                    tokio::spawn(async move {
                        let mut b = vec![0u8; 65_536];
                        while let Ok(n) = u2.recv(&mut b).await {
                            if b[0] & 0xC0 == 0 {
                                a2.store(true, Ordering::SeqCst);
                            }
                            let _ = front.send_to(&b[..n], from).await;
                        }
                    });
                    ups.insert(from, u.clone());
                    u
                }
            };
            let _ = up.send(&buf[..n]).await;
        }
    });
    RoundProxy { addr, rounds, answered }
}

/// When the local address an allocation was made from goes, the socket
/// allocates anew and the peer hears from it only once the new allocation
/// can carry data to it: the allocation, the peer's permission and its
/// channel. Those were four rounds in a row (an Allocate refused 401 for
/// want of the nonce the old session held, the Allocate again, then
/// CreatePermission, then the channel bound only when the first datagram
/// was held for it): about 1.6 s of dark data path on the relayed slow-link
/// gate's 400 ms round trip (S2, run 19: the shell echoed after 3.1-4.4 s).
/// Now the Allocate carries the old session's realm and nonce (one round),
/// and the peer's channel and permission are installed in one pipelined
/// round as soon as it answers: two rounds before the first data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_allocation_carries_data_again_after_two_rounds() {
    let (srv, addr) = server().await;
    let proxy = round_proxy(addr).await;
    let a = bounded("allocate a", RelaySocket::allocate(proxy.addr, creds(Duration::from_secs(3600))))
        .await
        .expect("a");
    let b = bounded("allocate b", RelaySocket::allocate(addr, creds(Duration::from_secs(3600))))
        .await
        .expect("b");
    bounded("permit a", a.permit(vec![b.relayed().ip()])).await.expect("a's permission");
    bounded("permit b", b.permit(vec![a.relayed().ip()])).await.expect("b's permission");
    let (ea, eb) = (endpoint_on(a.clone()), endpoint_on(b.clone()));
    let to = b.relayed();
    let dial = async { ea.connect(to, "filament-direct").expect("connect").await.expect("dial") };
    let accept = async { eb.accept().await.expect("incoming").await.expect("accept") };
    let (a_conn, b_conn) = bounded("handshake", async { tokio::join!(dial, accept) }).await;
    let mut s = bounded("open", a_conn.open_uni()).await.expect("open");
    bounded("before", s.write_all(b"before")).await.expect("write before");
    let mut r = bounded("accept stream", b_conn.accept_uni()).await.expect("accept stream");
    let mut got = [0u8; 6];
    bounded("read before", r.read_exact(&mut got)).await.expect("read before");

    proxy.reset();
    bounded("the move", a.move_now()).await.expect("a new allocation");
    bounded("after", s.write_all(b"after!")).await.expect("write after");
    bounded("read after", r.read_exact(&mut got)).await.expect("read after");
    assert_eq!(&got, b"after!");
    assert!(
        proxy.rounds() <= 2,
        "{} handshake rounds between losing the address and the first data from the new allocation",
        proxy.rounds()
    );
    srv.close().await.expect("close");
}

/// A relay path for `socket` on the in-process server at `addr`, as the
/// pool holds one.
fn relay_path(addr: SocketAddr, socket: Arc<RelaySocket>, creds: super::turn_client::Credentials) -> super::path::RelayPath {
    use super::servers::{Leg, RelayName, RelayServer};
    super::path::RelayPath {
        socket,
        server: RelayServer {
            name: RelayName::of_host("127.0.0.1"),
            host: "127.0.0.1".into(),
            port: addr.port(),
            leg: Leg::Udp,
            url: format!("turn:{addr}?transport=udp"),
            creds,
        },
    }
}

/// A TURN allocation rotation is a path change, never a session end
/// (docs/design/durable-peer-session.md 6.3, owner decision 3). A session
/// born over the relay rides each end's warm allocation. The dialing end's
/// allocation, made with a credential that expires in seconds, is rotated
/// as the pool's keeper rotates it: a fresh allocation is published and
/// the old one released once nothing rides it. The session moves to the
/// new allocation and lets go of the old one, which is released, and a
/// stream opened before the rotation carries data both ways after the old
/// credential expired and its allocation is gone, on the same connection.
///
/// Before, the session's endpoint held the allocation it was born on for
/// its whole life: the old allocation could be released only at the
/// keeper's bound (two minutes), and the session's one path with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_born_session_rides_its_allocation_rotating() {
    let (srv, addr) = server().await;
    let short = creds(Duration::from_secs(4));
    let long = creds(Duration::from_secs(3600));
    let a = bounded("allocate a", RelaySocket::allocate(addr, short.clone())).await.expect("a");
    let b = bounded("allocate b", RelaySocket::allocate(addr, long.clone())).await.expect("b");
    let (pool_a, pool_b) = (super::pool::RelayPool::default(), super::pool::RelayPool::default());
    pool_a.set(Some(relay_path(addr, a.clone(), short.clone())));
    pool_b.set(Some(relay_path(addr, b.clone(), long.clone())));
    let (a_relayed, b_relayed) = (a.relayed(), b.relayed());
    let ea = pool_a.current().expect("a's allocation").endpoint(Some(b_relayed)).expect("a endpoint");
    let eb = pool_b.current().expect("b's allocation").endpoint(Some(a_relayed)).expect("b endpoint");
    bounded("permit", b.permit(vec![a_relayed.ip()])).await.expect("permission");
    let dial = async {
        let conn = ea.connect(b_relayed, "filament-direct").expect("connect").await.expect("dial handshake");
        let (s, r) = crate::direct::authenticate(&conn, &TKEY, true).await.expect("dialer MAC");
        (conn, s, r)
    };
    let accept = async {
        let conn = eb.accept().await.expect("incoming").await.expect("accept handshake");
        let (s, r) = crate::direct::authenticate(&conn, &TKEY, false).await.expect("acceptor MAC");
        (conn, s, r)
    };
    let ((a_conn, a_s, a_r), (b_conn, b_s, b_r)) = bounded("handshake", async { tokio::join!(dial, accept) }).await;
    let ids = (a_conn.stable_id(), b_conn.stable_id());
    let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
    let _a_link = crate::direct::make_transport("b".into(), a_conn.clone(), a_s, a_r, a_tx, false, Some(ea.clone()), true, None);
    let _b_link = crate::direct::make_transport("a".into(), b_conn.clone(), b_s, b_r, b_tx, true, Some(eb.clone()), true, None);
    crate::direct::path_socket::of(&ea, a_conn.remote_address()).expect("a's path socket").warm_relay(pool_a.clone());
    crate::direct::path_socket::of(&eb, b_conn.remote_address()).expect("b's path socket").warm_relay(pool_b.clone());

    let (mut a_send, mut a_recv) = bounded("open", a_conn.open_bi()).await.expect("open stream");
    bounded("hello", a_send.write_all(b"hello")).await.expect("write hello");
    let (mut b_send, mut b_recv) = bounded("accept stream", b_conn.accept_bi()).await.expect("accept stream");
    let mut hello = [0u8; 5];
    bounded("read hello", b_recv.read_exact(&mut hello)).await.expect("read hello");
    let chunk = payload(256 * 1024);
    let mut got = vec![0u8; chunk.len()];
    bounded("write before", b_send.write_all(&chunk)).await.expect("write before");
    bounded("read before", a_recv.read_exact(&mut got)).await.expect("read before");

    // The rotation, as the keeper makes it: a fresh allocation published,
    // the old one released once nothing rides it.
    let fresh = bounded("allocate a anew", RelaySocket::allocate(addr, long.clone())).await.expect("a anew");
    let old = pool_a.current().expect("a's allocation");
    pool_a.set(Some(relay_path(addr, fresh.clone(), long.clone())));
    drop(a);
    let release = tokio::spawn(super::pool::release_when_unused(old));
    bounded("the old allocation let go of and released", release).await.expect("release task");

    let (wrote, read) = tokio::join!(
        bounded("write after the rotation", b_send.write_all(&chunk)),
        bounded("the stream after the rotation", a_recv.read_exact(&mut got)),
    );
    wrote.expect("write after");
    read.expect("read after");
    assert_eq!(got, chunk);
    bounded("write back", a_send.write_all(b"after")).await.expect("write back");
    let mut back = [0u8; 5];
    bounded("read back", b_recv.read_exact(&mut back)).await.expect("read back");
    assert_eq!(&back, b"after");
    assert!(a_conn.close_reason().is_none() && b_conn.close_reason().is_none(), "the session ended at the rotation");
    assert_eq!((a_conn.stable_id(), b_conn.stable_id()), ids, "a new connection replaced the session");
    assert_eq!((ea.open_connections(), eb.open_connections()), (1, 1), "a new link was built beside the session");
    assert!(!fresh.lost() && !b.lost());
    srv.close().await.expect("close");
}

/// Both ends' allocations rotate at once, as they do when both were made
/// from the same server with credentials of the same life (relay-quic gate
/// R4: both rotated in the same second). Each end's session moves to its
/// fresh allocation while the peer still sends to the old one, and neither
/// knows the other's new relayed address yet: what tells it is an announce
/// that rides the session's relay path. So an end keeps receiving on its
/// old allocation until the peer is heard on the new one (make before
/// break, on the receiving side too), and the session carries on, both
/// ways, on the same connection.
///
/// Before, each end let go of its old allocation at once and it was
/// released two seconds later: each end sent to an address the other no
/// longer read, the announce of the new address went the same way, and the
/// session went silent (R4: Unreachable 9 s after the rotation, send rc 6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_ends_rotating_at_once_keep_the_session() {
    let (srv, addr) = server().await;
    let short = creds(Duration::from_secs(4));
    let long = creds(Duration::from_secs(3600));
    let a = bounded("allocate a", RelaySocket::allocate(addr, short.clone())).await.expect("a");
    let b = bounded("allocate b", RelaySocket::allocate(addr, short.clone())).await.expect("b");
    let (pool_a, pool_b) = (super::pool::RelayPool::default(), super::pool::RelayPool::default());
    pool_a.set(Some(relay_path(addr, a.clone(), short.clone())));
    pool_b.set(Some(relay_path(addr, b.clone(), short.clone())));
    let (a_relayed, b_relayed) = (a.relayed(), b.relayed());
    let ea = pool_a.current().expect("a's allocation").endpoint(Some(b_relayed)).expect("a endpoint");
    let eb = pool_b.current().expect("b's allocation").endpoint(Some(a_relayed)).expect("b endpoint");
    bounded("permit", b.permit(vec![a_relayed.ip()])).await.expect("permission");
    let dial = async {
        let conn = ea.connect(b_relayed, "filament-direct").expect("connect").await.expect("dial handshake");
        let (s, r) = crate::direct::authenticate(&conn, &TKEY, true).await.expect("dialer MAC");
        (conn, s, r)
    };
    let accept = async {
        let conn = eb.accept().await.expect("incoming").await.expect("accept handshake");
        let (s, r) = crate::direct::authenticate(&conn, &TKEY, false).await.expect("acceptor MAC");
        (conn, s, r)
    };
    let ((a_conn, a_s, a_r), (b_conn, b_s, b_r)) = bounded("handshake", async { tokio::join!(dial, accept) }).await;
    let ids = (a_conn.stable_id(), b_conn.stable_id());
    let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
    let _a_link = crate::direct::make_transport("b".into(), a_conn.clone(), a_s, a_r, a_tx, false, Some(ea.clone()), true, None);
    let _b_link = crate::direct::make_transport("a".into(), b_conn.clone(), b_s, b_r, b_tx, true, Some(eb.clone()), true, None);
    let a_paths = crate::direct::path_socket::of(&ea, a_conn.remote_address()).expect("a's path socket");
    let b_paths = crate::direct::path_socket::of(&eb, b_conn.remote_address()).expect("b's path socket");
    a_paths.warm_relay(pool_a.clone());
    b_paths.warm_relay(pool_b.clone());

    let (mut a_send, mut a_recv) = bounded("open", a_conn.open_bi()).await.expect("open stream");
    bounded("hello", a_send.write_all(b"hello")).await.expect("write hello");
    let (mut b_send, mut b_recv) = bounded("accept stream", b_conn.accept_bi()).await.expect("accept stream");
    let mut hello = [0u8; 5];
    bounded("read hello", b_recv.read_exact(&mut hello)).await.expect("read hello");
    let chunk = payload(256 * 1024);
    let mut got = vec![0u8; chunk.len()];
    bounded("write before", b_send.write_all(&chunk)).await.expect("write before");
    bounded("read before", a_recv.read_exact(&mut got)).await.expect("read before");

    // Both keepers rotate in the same instant: fresh allocations published,
    // each old one released once nothing rides it.
    let fresh_a = bounded("allocate a anew", RelaySocket::allocate(addr, long.clone())).await.expect("a anew");
    let fresh_b = bounded("allocate b anew", RelaySocket::allocate(addr, long.clone())).await.expect("b anew");
    let (old_a, old_b) = (pool_a.current().expect("a's allocation"), pool_b.current().expect("b's allocation"));
    pool_a.set(Some(relay_path(addr, fresh_a.clone(), long.clone())));
    pool_b.set(Some(relay_path(addr, fresh_b.clone(), long.clone())));
    drop((a, b));
    let releases = (tokio::spawn(super::pool::release_when_unused(old_a)), tokio::spawn(super::pool::release_when_unused(old_b)));

    let (wrote, read) = tokio::join!(
        bounded("write after the rotation", b_send.write_all(&chunk)),
        bounded("the stream after the rotation", a_recv.read_exact(&mut got)),
    );
    wrote.expect("write after");
    read.expect("read after");
    assert_eq!(got, chunk);
    bounded("write back", a_send.write_all(&chunk)).await.expect("write back");
    let mut back = vec![0u8; chunk.len()];
    bounded("read back", b_recv.read_exact(&mut back)).await.expect("read back");
    assert_eq!(back, chunk);
    // Each old allocation is let go of once the peer is heard on the new.
    bounded("a's old allocation let go of and released", releases.0).await.expect("release a");
    bounded("b's old allocation let go of and released", releases.1).await.expect("release b");
    bounded("write after the old ones went", b_send.write_all(b"later")).await.expect("write later");
    let mut later = [0u8; 5];
    bounded("read after the old ones went", a_recv.read_exact(&mut later)).await.expect("read later");
    assert_eq!(&later, b"later");
    assert!(a_conn.close_reason().is_none() && b_conn.close_reason().is_none(), "the session ended at the rotation");
    assert_eq!((a_conn.stable_id(), b_conn.stable_id()), ids, "a new connection replaced the session");
    assert_eq!((ea.open_connections(), eb.open_connections()), (1, 1), "a new link was built beside the session");
    assert!(!fresh_a.lost() && !fresh_b.lost());
    srv.close().await.expect("close");
}

/// Relay-quic gate R5 with both ends: the TURN server goes away and comes
/// back, so both ends' allocations are lost and remade with new relayed
/// addresses, and the session (born over the relay, no direct path) has
/// no path left to tell either end the other's new address. The announce
/// then goes through signaling (`announce_through_signaling`), as the
/// daemons carry it (here a task hands each end's owed announces to the
/// other, as the signaling server would), and the session carries on: a
/// stream written across the loss delivers byte-exact on the same
/// connection. Before, each end's announce rode only the dead relay path
/// and the session stayed silent for good (R5: send rc 6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_allocations_remade_at_once_the_announce_goes_through_signaling() {
    let (srv, addr) = server().await;
    let long = creds(Duration::from_secs(3600));
    let a = bounded("allocate a", RelaySocket::allocate(addr, long.clone())).await.expect("a");
    let b = bounded("allocate b", RelaySocket::allocate(addr, long.clone())).await.expect("b");
    let (pool_a, pool_b) = (super::pool::RelayPool::default(), super::pool::RelayPool::default());
    pool_a.set(Some(relay_path(addr, a.clone(), long.clone())));
    pool_b.set(Some(relay_path(addr, b.clone(), long.clone())));
    let (a_relayed, b_relayed) = (a.relayed(), b.relayed());
    let ea = pool_a.current().expect("a's allocation").endpoint(Some(b_relayed)).expect("a endpoint");
    let eb = pool_b.current().expect("b's allocation").endpoint(Some(a_relayed)).expect("b endpoint");
    bounded("permit", b.permit(vec![a_relayed.ip()])).await.expect("permission");
    let dial = async {
        let conn = ea.connect(b_relayed, "filament-direct").expect("connect").await.expect("dial handshake");
        let (s, r) = crate::direct::authenticate(&conn, &TKEY, true).await.expect("dialer MAC");
        (conn, s, r)
    };
    let accept = async {
        let conn = eb.accept().await.expect("incoming").await.expect("accept handshake");
        let (s, r) = crate::direct::authenticate(&conn, &TKEY, false).await.expect("acceptor MAC");
        (conn, s, r)
    };
    let ((a_conn, a_s, a_r), (b_conn, b_s, b_r)) = bounded("handshake", async { tokio::join!(dial, accept) }).await;
    let ids = (a_conn.stable_id(), b_conn.stable_id());
    let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
    let a_link: Arc<dyn crate::net::Transport> =
        crate::direct::make_transport("b".into(), a_conn.clone(), a_s, a_r, a_tx, false, Some(ea.clone()), true, None);
    let b_link: Arc<dyn crate::net::Transport> =
        crate::direct::make_transport("a".into(), b_conn.clone(), b_s, b_r, b_tx, true, Some(eb.clone()), true, None);
    crate::direct::path_socket::of(&ea, a_conn.remote_address()).expect("a's path socket").warm_relay(pool_a.clone());
    crate::direct::path_socket::of(&eb, b_conn.remote_address()).expect("b's path socket").warm_relay(pool_b.clone());
    // The daemons' carry: each end's owed announces to the other's sid.
    let carry = tokio::spawn({
        let (a_link, b_link) = (a_link.clone(), b_link.clone());
        async move {
            // allowance: time (the daemon loop's passes, which carry the owed announces)
            let mut pass = tokio::time::interval(Duration::from_millis(100));
            loop {
                pass.tick().await;
                for bytes in crate::direct::path_announces_owed(a_link.as_ref()) {
                    crate::direct::path_announce_from_signaling(b_link.as_ref(), &bytes);
                }
                for bytes in crate::direct::path_announces_owed(b_link.as_ref()) {
                    crate::direct::path_announce_from_signaling(a_link.as_ref(), &bytes);
                }
            }
        }
    });

    let (mut a_send, mut a_recv) = bounded("open", a_conn.open_bi()).await.expect("open stream");
    bounded("hello", a_send.write_all(b"hello")).await.expect("write hello");
    let (mut b_send, mut b_recv) = bounded("accept stream", b_conn.accept_bi()).await.expect("accept stream");
    let mut hello = [0u8; 5];
    bounded("read hello", b_recv.read_exact(&mut hello)).await.expect("read hello");
    let chunk = payload(256 * 1024);
    let mut got = vec![0u8; chunk.len()];
    bounded("write before", b_send.write_all(&chunk)).await.expect("write before");
    bounded("read before", a_recv.read_exact(&mut got)).await.expect("read before");

    // The server goes: both allocations are lost, neither pool has one.
    bounded("a's allocation lost", a.release()).await.expect("released a");
    bounded("b's allocation lost", b.release()).await.expect("released b");
    pool_a.set(None);
    pool_b.set(None);
    let held = tokio::spawn({
        let chunk = chunk.clone();
        async move {
            b_send.write_all(&chunk).await.expect("a write while the allocations are lost");
            b_send
        }
    });
    // It comes back: each end allocates anew, at a relayed address the
    // other has never heard of.
    let fresh_a = bounded("allocate a anew", RelaySocket::allocate(addr, long.clone())).await.expect("a anew");
    let fresh_b = bounded("allocate b anew", RelaySocket::allocate(addr, long.clone())).await.expect("b anew");
    pool_a.set(Some(relay_path(addr, fresh_a.clone(), long.clone())));
    pool_b.set(Some(relay_path(addr, fresh_b.clone(), long.clone())));
    bounded("the stream after both reallocations", a_recv.read_exact(&mut got)).await.expect("read after");
    let _b_send = bounded("the held write", held).await.expect("write task");
    assert_eq!(got, chunk);
    bounded("write back", a_send.write_all(b"after")).await.expect("write back");
    let mut back = [0u8; 5];
    bounded("read back", b_recv.read_exact(&mut back)).await.expect("read back");
    assert_eq!(&back, b"after");
    carry.abort();
    assert!(a_conn.close_reason().is_none() && b_conn.close_reason().is_none(), "the session ended at the loss");
    assert_eq!((a_conn.stable_id(), b_conn.stable_id()), ids, "a new connection replaced the session");
    assert_eq!((ea.open_connections(), eb.open_connections()), (1, 1), "a new link was built beside the session");
    drop((a, b));
    srv.close().await.expect("close");
}

/// Relay-quic gate R5 in one process: the TURN server refuses the
/// allocation a relay-born session rides (it is lost: released here, as a
/// refused refresh or the server's port refusing us latch the same), and a
/// new allocation comes only later, when the server is back. Allocation loss
/// is a path change under one session (owner decisions 1 and 7): a stream
/// written while the session has no allocation is held, not cut; once the
/// pool publishes the new allocation the session's relay path moves to it,
/// and the stream delivers byte-exact on the same connection, with no new
/// link beside it. Before, a lost allocation ended the link (or moved the
/// send by a relay-to-relay "upgrade" whose handoff could cut it, gate R5:
/// "warm link died while sending", rc 6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_born_session_rides_its_allocation_lost_and_reallocated() {
    let (srv, addr) = server().await;
    let short = creds(Duration::from_secs(4));
    let long = creds(Duration::from_secs(3600));
    let a = bounded("allocate a", RelaySocket::allocate(addr, short.clone())).await.expect("a");
    let b = bounded("allocate b", RelaySocket::allocate(addr, long.clone())).await.expect("b");
    let (pool_a, pool_b) = (super::pool::RelayPool::default(), super::pool::RelayPool::default());
    pool_a.set(Some(relay_path(addr, a.clone(), short.clone())));
    pool_b.set(Some(relay_path(addr, b.clone(), long.clone())));
    let (a_relayed, b_relayed) = (a.relayed(), b.relayed());
    let ea = pool_a.current().expect("a's allocation").endpoint(Some(b_relayed)).expect("a endpoint");
    let eb = pool_b.current().expect("b's allocation").endpoint(Some(a_relayed)).expect("b endpoint");
    bounded("permit", b.permit(vec![a_relayed.ip()])).await.expect("permission");
    let dial = async {
        let conn = ea.connect(b_relayed, "filament-direct").expect("connect").await.expect("dial handshake");
        let (s, r) = crate::direct::authenticate(&conn, &TKEY, true).await.expect("dialer MAC");
        (conn, s, r)
    };
    let accept = async {
        let conn = eb.accept().await.expect("incoming").await.expect("accept handshake");
        let (s, r) = crate::direct::authenticate(&conn, &TKEY, false).await.expect("acceptor MAC");
        (conn, s, r)
    };
    let ((a_conn, a_s, a_r), (b_conn, b_s, b_r)) = bounded("handshake", async { tokio::join!(dial, accept) }).await;
    let ids = (a_conn.stable_id(), b_conn.stable_id());
    let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
    let _a_link = crate::direct::make_transport("b".into(), a_conn.clone(), a_s, a_r, a_tx, false, Some(ea.clone()), true, None);
    let _b_link = crate::direct::make_transport("a".into(), b_conn.clone(), b_s, b_r, b_tx, true, Some(eb.clone()), true, None);
    crate::direct::path_socket::of(&ea, a_conn.remote_address()).expect("a's path socket").warm_relay(pool_a.clone());
    crate::direct::path_socket::of(&eb, b_conn.remote_address()).expect("b's path socket").warm_relay(pool_b.clone());

    let (mut a_send, mut a_recv) = bounded("open", a_conn.open_bi()).await.expect("open stream");
    bounded("hello", a_send.write_all(b"hello")).await.expect("write hello");
    let (mut b_send, mut b_recv) = bounded("accept stream", b_conn.accept_bi()).await.expect("accept stream");
    let mut hello = [0u8; 5];
    bounded("read hello", b_recv.read_exact(&mut hello)).await.expect("read hello");
    let chunk = payload(256 * 1024);
    let mut got = vec![0u8; chunk.len()];
    bounded("write before", b_send.write_all(&chunk)).await.expect("write before");
    bounded("read before", a_recv.read_exact(&mut got)).await.expect("read before");

    // The loss: the allocation is gone and the pool has none, as while the
    // TURN server is down. A write in that time is held, not cut.
    bounded("the allocation lost", a.release()).await.expect("released");
    assert!(a.lost(), "premise: the allocation is lost");
    pool_a.set(None);
    let held = tokio::spawn({
        let chunk = chunk.clone();
        async move {
            b_send.write_all(&chunk).await.expect("a write while the allocation is lost");
            b_send
        }
    });
    // allowance: time (the loss lasting is the subject: a second with no allocation)
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(a_conn.close_reason().is_none() && b_conn.close_reason().is_none(), "the session ended at the loss");
    // The server is back: a new allocation, published by the pool.
    let fresh = bounded("allocate a anew", RelaySocket::allocate(addr, long.clone())).await.expect("a anew");
    pool_a.set(Some(relay_path(addr, fresh.clone(), long.clone())));
    bounded("the stream after the reallocation", a_recv.read_exact(&mut got)).await.expect("read after");
    let _b_send = bounded("the held write", held).await.expect("write task");
    assert_eq!(got, chunk);
    bounded("write back", a_send.write_all(b"after")).await.expect("write back");
    let mut back = [0u8; 5];
    bounded("read back", b_recv.read_exact(&mut back)).await.expect("read back");
    assert_eq!(&back, b"after");
    assert!(a_conn.close_reason().is_none() && b_conn.close_reason().is_none(), "the session ended at the rotation");
    assert_eq!((a_conn.stable_id(), b_conn.stable_id()), ids, "a new connection replaced the session");
    assert_eq!((ea.open_connections(), eb.open_connections()), (1, 1), "a new link was built beside the session");
    assert!(!fresh.lost() && !b.lost());
    drop(a);
    srv.close().await.expect("close");
}

/// A proxy between the client and the TURN server whose client-to-server leg
/// can be held: what the client sends meanwhile queues, in order, and goes on
/// when it is let go (a bufferbloated uplink), or is dropped while `silent`
/// (a server that is gone). The server-to-client leg always carries, unless
/// silent.
struct QueueProxy {
    addr: SocketAddr,
    held: tokio::sync::watch::Sender<bool>,
    silent: Arc<std::sync::atomic::AtomicBool>,
}

async fn queue_proxy(server: SocketAddr) -> QueueProxy {
    use std::sync::atomic::{AtomicBool, Ordering};
    let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("front"));
    let addr = front.local_addr().expect("front addr");
    let up = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("upstream"));
    up.connect(server).await.expect("connect upstream");
    let (held, mut held_rx) = tokio::sync::watch::channel(false);
    let silent = Arc::new(AtomicBool::new(false));
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    let (qtx, mut qrx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (f, c, s) = (front.clone(), client.clone(), silent.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, from)) = f.recv_from(&mut buf).await {
            *c.lock().expect("client") = Some(from);
            if !s.load(Ordering::SeqCst) {
                let _ = qtx.send(buf[..n].to_vec());
            }
        }
    });
    let u = up.clone();
    tokio::spawn(async move {
        while let Some(p) = qrx.recv().await {
            let _ = held_rx.wait_for(|h| !*h).await;
            let _ = u.send(&p).await;
        }
    });
    let s = silent.clone();
    tokio::spawn(async move {
        let mut b = vec![0u8; 65_536];
        while let Ok(n) = up.recv(&mut b).await {
            let to = *client.lock().expect("client");
            if let (Some(to), false) = (to, s.load(Ordering::SeqCst)) {
                let _ = front.send_to(&b[..n], to).await;
            }
        }
    });
    QueueProxy { addr, held, silent }
}


/// A refresh queued behind a bufferbloated uplink is late, not lost: the
/// server's packets keep arriving on the leg (here a peer's data relayed to
/// us), so the allocation is there and the refresh is sent again in order
/// until its answer comes. The relayed slow-link gate at 64 kbit/s (run 20)
/// declared a live allocation gone ("Refresh: no answer") after the 5.75 s
/// resend schedule and allocated anew under the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_queued_behind_a_congested_uplink_is_not_a_lost_allocation() {
    let (srv, addr) = server().await;
    let proxy = queue_proxy(addr).await;
    let a = bounded("allocate", RelaySocket::allocate(proxy.addr, creds(Duration::from_secs(3600))))
        .await
        .expect("a");
    let _ea = endpoint_on(a.clone());
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("peer");
    bounded("permit", a.permit(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])).await.expect("permit");
    bounded("check while clear", a.check()).await.expect("a live allocation refreshes");
    let to = a.relayed();
    let sender = tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_millis(200));
        loop {
            every.tick().await;
            let _ = peer.send_to(b"from the peer", to).await;
        }
    });
    // The uplink holds for longer than the whole resend schedule (5.75 s).
    proxy.held.send_replace(true);
    let mut check = tokio::spawn({
        let a = a.clone();
        async move { a.check().await }
    });
    // Still waiting, not given up, past the schedule: the check has not ended.
    let early = tokio::time::timeout(Duration::from_secs(9), &mut check).await;
    assert!(early.is_err(), "the refresh ended while the uplink was held: {early:?}");
    assert!(!a.lost(), "a refresh behind a held uplink latched the allocation lost: {:?}", a.lost_reason());
    proxy.held.send_replace(false);
    let r = bounded("check after the uplink drains", check).await.expect("check task");
    assert!(r.is_ok(), "{r:?}");
    assert!(!a.lost(), "{:?}", a.lost_reason());
    sender.abort();
    srv.close().await.expect("close");
}

/// The other side of the same decision: a server that has gone silent (no
/// answer, nothing else on the leg) is gone once the leg has been silent for
/// the window its measured answers allow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_server_is_a_lost_allocation() {
    let (srv, addr) = server().await;
    let proxy = queue_proxy(addr).await;
    let a = bounded("allocate", RelaySocket::allocate(proxy.addr, creds(Duration::from_secs(3600))))
        .await
        .expect("a");
    bounded("check while clear", a.check()).await.expect("a live allocation refreshes");
    proxy.silent.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = bounded("check of a silent server", a.check()).await;
    assert!(r.is_err(), "{r:?}");
    assert!(a.lost() && a.lost_reason().is_some_and(|w| w.contains("refresh")), "{:?}", a.lost_reason());
    srv.close().await.expect("close");
}
