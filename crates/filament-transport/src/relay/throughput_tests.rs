//! A relayed link carries what a direct one carries over the same shaped legs.
//!
//! The slow-link gate (cli/tests/slow-link-gates.sh) shapes each leg with
//! netem (100 ms +- 30 ms) and then tbf (RATE, an 8 s queue). Here the same
//! leg runs in user space, a UDP middlebox per shaped leg, so the comparison
//! needs no root: a direct pair crosses one shaped leg each way, a relayed
//! pair (relay to relay through the in-process TURN server) crosses two, as in
//! the gate. Both move the same bytes on one stream, the gate's exec output
//! direction. At 1 Mbit/s with a leg whose jitter reorders (netem's own queue
//! is sorted by send time) direct reached 26.7 KB/s and relayed 15.8, both a
//! fraction of the link, every lost packet a reordered one; at 2 Mbit/s the
//! same, 25.7 and 15.9: the rate did not move them. With the leg in the order
//! sent, as the gate now shapes it, direct 114 KB/s and relayed 105 KB/s.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::socket::RelaySocket;
use super::tests::{creds, server};
use crate::direct::path_socket::PathSocket;

/// The gate's leg, each direction: netem's delay and uniform jitter, then tbf
/// at `RATE` with an 8 s queue (a packet that would wait longer is dropped).
const RATE_BPS: u64 = 1_000_000;
const DELAY: Duration = Duration::from_millis(100);
const JITTER: Duration = Duration::from_millis(30);
const QUEUE: Duration = Duration::from_secs(8);
/// IPv4 + UDP + Ethernet: what tbf counts on a veth beyond the UDP payload.
const WIRE_OVERHEAD: usize = 42;
/// What each pair moves.
const BYTES: usize = 1_000_000;
/// The longest a transfer may take: at the leg's rate it takes 9 s.
const BOUND: Duration = Duration::from_secs(120);

/// When a packet that entered the leg at `now` and drew `delay` leaves netem,
/// the packet before it leaving at `last`: never before it, as the gate's
/// netem (`rate` keeps its queue in the order sent; without it the jitter
/// reorders).
fn netem_departure(now: Instant, delay: Duration, last: Instant) -> Instant {
    (now + delay).max(last)
}

#[derive(Default, Debug)]
struct PipeStats {
    packets: AtomicU64,
    dropped: AtomicU64,
    /// Packets delivered after one that entered the leg later.
    reordered: AtomicU64,
}

/// One direction of a leg: packets from `rx`, out through `out` to `to`.
async fn pipe(
    seed: u64,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    out: Arc<UdpSocket>,
    to: Arc<Mutex<Option<SocketAddr>>>,
    stats: Arc<PipeStats>,
) {
    let mut rng = seed | 1;
    let mut draw = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let jitter = JITTER.as_nanos() as u64;
        DELAY - JITTER + Duration::from_nanos(rng % (2 * jitter))
    };
    let mut netem: BinaryHeap<Reverse<(Instant, u64, Vec<u8>)>> = BinaryHeap::new();
    let mut netem_last = Instant::now();
    let mut tbf: VecDeque<(Instant, u64, Vec<u8>)> = VecDeque::new();
    let mut tbf_free = Instant::now();
    let mut entered = 0u64;
    let mut delivered: Option<u64> = None;
    loop {
        let next = [
            netem.peek().map(|Reverse((t, _, _))| *t),
            tbf.front().map(|(t, _, _)| *t),
        ]
        .into_iter()
        .flatten()
        .min();
        tokio::select! {
            p = rx.recv() => {
                let Some(p) = p else { return };
                netem_last = netem_departure(Instant::now(), draw(), netem_last);
                netem.push(Reverse((netem_last, entered, p)));
                entered += 1;
            }
            _ = tokio::time::sleep_until(next.unwrap_or_else(|| Instant::now() + BOUND)) => {
                let now = Instant::now();
                while netem.peek().is_some_and(|Reverse((t, _, _))| *t <= now) {
                    let Reverse((_, n, p)) = netem.pop().expect("peeked");
                    let start = tbf_free.max(now);
                    if start.duration_since(now) > QUEUE {
                        stats.dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let wire = (p.len() + WIRE_OVERHEAD) as u64;
                    tbf_free = start + Duration::from_nanos(wire * 8 * 1_000_000_000 / RATE_BPS);
                    tbf.push_back((tbf_free, n, p));
                }
                while tbf.front().is_some_and(|(t, _, _)| *t <= now) {
                    let (_, n, p) = tbf.pop_front().expect("front");
                    if delivered.is_some_and(|d| n < d) {
                        stats.reordered.fetch_add(1, Ordering::Relaxed);
                    }
                    delivered = Some(delivered.map_or(n, |d| d.max(n)));
                    stats.packets.fetch_add(1, Ordering::Relaxed);
                    let dest = *to.lock().expect("dest");
                    if let Some(dest) = dest {
                        let _ = out.send_to(&p, dest).await;
                    }
                }
            }
        }
    }
}

/// A shaped leg in front of `target`: what is sent to [`Leg::addr`] reaches
/// `target` (from the leg's own back address) and what `target` answers goes
/// back to the last sender, each direction shaped.
struct Leg {
    addr: SocketAddr,
    up: Arc<PipeStats>,
    down: Arc<PipeStats>,
}

async fn leg(target: SocketAddr, seed: u64) -> Leg {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("front"));
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("back"));
    let addr = front.local_addr().expect("front addr");
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    let (up_tx, up_rx) = mpsc::unbounded_channel();
    let (down_tx, down_rx) = mpsc::unbounded_channel();
    let (up, down) = (Arc::new(PipeStats::default()), Arc::new(PipeStats::default()));
    let target = Arc::new(Mutex::new(Some(target)));
    tokio::spawn(pipe(seed, up_rx, back.clone(), target, up.clone()));
    tokio::spawn(pipe(seed.rotate_left(17), down_rx, front.clone(), client.clone(), down.clone()));
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, from)) = front.recv_from(&mut buf).await {
            *client.lock().expect("client") = Some(from);
            if up_tx.send(buf[..n].to_vec()).is_err() {
                return;
            }
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, _)) = back.recv_from(&mut buf).await {
            if down_tx.send(buf[..n].to_vec()).is_err() {
                return;
            }
        }
    });
    Leg { addr, up, down }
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

/// What one transfer measured.
struct Run {
    /// Payload bytes per second.
    rate: f64,
    sender: quinn::PathStats,
}

/// Dial `to` from `dialer`, accept on `acceptor`; the acceptor sends
/// [`BYTES`] on one stream to the dialer.
async fn move_bytes(dialer: &quinn::Endpoint, acceptor: &quinn::Endpoint, to: SocketAddr) -> Run {
    let dial = async { dialer.connect(to, "filament-direct").expect("connect").await.expect("dial") };
    let accept = async { acceptor.accept().await.expect("incoming").await.expect("accept") };
    let (d, a) = tokio::time::timeout(BOUND, async { tokio::join!(dial, accept) })
        .await
        .expect("handshake within the bound");
    let data = payload(BYTES);
    let started = Instant::now();
    let send = async {
        let mut s = a.open_uni().await.expect("open");
        s.write_all(&data).await.expect("write");
        s.finish().expect("finish");
    };
    let recv = async {
        let mut r = d.accept_uni().await.expect("accept stream");
        r.read_to_end(BYTES + 1).await.expect("read")
    };
    let (_, got) = tokio::time::timeout(BOUND, async { tokio::join!(send, recv) })
        .await
        .unwrap_or_else(|_| panic!("{BYTES} bytes within {BOUND:?}; sender {:?}", a.stats().path));
    assert_eq!(got, data, "the bytes arrive whole");
    let rate = BYTES as f64 / started.elapsed().as_secs_f64();
    let sender = a.stats().path;
    d.close(0u32.into(), b"done");
    Run { rate, sender }
}

fn report(what: &str, r: &Run, legs: &[&Leg]) -> String {
    let p = &r.sender;
    let mut s = format!(
        "{what}: {:.1} KB/s; sender rtt {:?} cwnd {} mtu {} sent {} lost {} congestion events {}",
        r.rate / 1e3,
        p.rtt,
        p.cwnd,
        p.current_mtu,
        p.sent_packets,
        p.lost_packets,
        p.congestion_events,
    );
    for l in legs {
        for (dir, st) in [("up", &l.up), ("down", &l.down)] {
            s += &format!(
                "\n  leg {dir}: {} packets, dropped {}, reordered {}",
                st.packets.load(Ordering::Relaxed),
                st.dropped.load(Ordering::Relaxed),
                st.reordered.load(Ordering::Relaxed),
            );
        }
    }
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relayed_link_carries_what_a_direct_one_does_over_the_same_shaped_legs() {
    // Direct: one leg between the two endpoints.
    let (dialer, _) = crate::direct::bind_endpoint().expect("dialer");
    let (acceptor, port) = crate::direct::bind_endpoint().expect("acceptor");
    let l = leg(SocketAddr::from(([127, 0, 0, 1], port)), 0x1234_5678).await;
    let direct = move_bytes(&dialer, &acceptor, l.addr).await;
    let direct_report = report("direct", &direct, &[&l]);
    println!("{direct_report}");

    // Relayed: each end's allocation behind a leg of its own.
    let (srv, turn) = server().await;
    let (la, lb) = (leg(turn, 0x1234_5678).await, leg(turn, 0x8765_4321).await);
    let a = RelaySocket::allocate(la.addr, creds(Duration::from_secs(3600)))
        .await
        .expect("allocate a");
    let b = RelaySocket::allocate(lb.addr, creds(Duration::from_secs(3600)))
        .await
        .expect("allocate b");
    let ea = crate::direct::endpoint_over(PathSocket::over(a.view(Some(b.relayed()))).expect("a"))
        .expect("endpoint a");
    let eb = crate::direct::endpoint_over(PathSocket::over(b.view(None)).expect("b"))
        .expect("endpoint b");
    b.permit(vec![a.relayed().ip()]).await.expect("permit");
    a.bind(b.relayed()).await.expect("bind a");
    b.bind(a.relayed()).await.expect("bind b");
    let relayed = move_bytes(&ea, &eb, b.relayed()).await;
    let relayed_report = report("relayed", &relayed, &[&la, &lb]);
    println!("{relayed_report}");
    srv.close().await.expect("close");

    for (r, what) in [(&direct, &direct_report), (&relayed, &relayed_report)] {
        assert_eq!(r.sender.lost_packets, 0, "a leg that drops nothing loses nothing\n{what}");
    }
    assert!(
        relayed.rate >= 0.8 * direct.rate,
        "the relayed link reaches the direct one's rate over the same legs\n{direct_report}\n{relayed_report}"
    );
}
