//! Baseline bench (not product code). Modes:
//!   l3-listen  <bind> <dev> <cidr> <mtu>   tunlion's point-to-point L3 pump (kernel TUN + QUIC datagrams)
//!   l3-connect <peer> <dev> <cidr> <mtu>
//!   raw-listen <bind>                      one QUIC stream, receiver reports Mbit/s
//!   raw-connect <peer> <secs>
//!   dg-listen <bind> / dg-connect <peer> <secs> <size>   raw QUIC datagram blast
use anyhow::Result;
use std::time::{Duration, Instant};

const SECRET: [u8; 32] = [7u8; 32];

fn cpu() -> (u64, u64) {
    // (busy, total) jiffies over all cpus, from /proc/stat
    let s = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let l = s.lines().next().unwrap_or("");
    let v: Vec<u64> = l.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    let total: u64 = v.iter().sum();
    let idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
    (total - idle, total)
}

fn self_cpu_s() -> f64 {
    let s = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let rest = s.rsplit(')').next().unwrap_or("");
    let f: Vec<&str> = rest.split_whitespace().collect();
    // after the comm: field 3 is index 0, so utime (14) is index 11, stime (15) index 12
    (f.get(11).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0) + f.get(12).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0)) / 100.0
}

#[tokio::main]
async fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "l3-listen" => {
            let c = filament_transport::direct::serve_tun_listen(a[2].parse()?, &SECRET).await?;
            eprintln!("l3 up: dg max {:?}", c.max_datagram_size());
            filament_peerloop::l3::run_point_to_point(c, &a[3], &a[4], a[5].parse()?).await?;
        }
        "l3-connect" => {
            let c = filament_transport::direct::serve_tun_connect(a[2].parse()?, &SECRET).await?;
            eprintln!("l3 up: dg max {:?}", c.max_datagram_size());
            filament_peerloop::l3::run_point_to_point(c, &a[3], &a[4], a[5].parse()?).await?;
        }
        "raw-listen" => {
            let c = filament_transport::direct::serve_tun_listen(a[2].parse()?, &SECRET).await?;
            let mut r = c.accept_uni().await?;
            let mut buf = vec![0u8; 1 << 20];
            let mut n: u64 = 0;
            let t0 = Instant::now();
            let c0 = cpu();
            while let Some(k) = r.read(&mut buf).await? { n += k as u64; }
            let dt = t0.elapsed().as_secs_f64();
            let c1 = cpu();
            let _ = (c0, c1);
            println!("raw-stream bytes={n} secs={dt:.2} mbps={:.0} rtt_ms={} rx_cpu_s={:.2}",
                n as f64 * 8.0 / dt / 1e6, c.rtt().as_millis(), self_cpu_s());
        }
        "raw-connect" => {
            let c = filament_transport::direct::serve_tun_connect(a[2].parse()?, &SECRET).await?;
            let secs: u64 = a[3].parse()?;
            let mut s = c.open_uni().await?;
            let buf = bytes::Bytes::from(vec![0xabu8; 1 << 20]);
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(secs) { s.write_all(&buf).await?; }
            s.finish()?;
            let _ = s.stopped().await;
            println!("tx_cpu_s={:.2}", self_cpu_s());
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        "dg-listen" => {
            let c = filament_transport::direct::serve_tun_listen(a[2].parse()?, &SECRET).await?;
            let mut n: u64 = 0; let mut pk: u64 = 0;
            let first = c.read_datagram().await?; n += first.len() as u64; pk += 1;
            let t0 = Instant::now();
            loop {
                match tokio::time::timeout(Duration::from_secs(2), c.read_datagram()).await {
                    Ok(Ok(d)) => { n += d.len() as u64; pk += 1; }
                    _ => break,
                }
            }
            let dt = t0.elapsed().as_secs_f64() - 2.0;
            println!("raw-dgram recv_bytes={n} pkts={pk} secs={dt:.2} mbps={:.0} rx_cpu_s={:.2}", n as f64 * 8.0 / dt / 1e6, self_cpu_s());
        }
        "dg-connect" => {
            let c = filament_transport::direct::serve_tun_connect(a[2].parse()?, &SECRET).await?;
            let secs: u64 = a[3].parse()?;
            let size: usize = a[4].parse()?;
            let size = size.min(c.max_datagram_size().unwrap_or(1200));
            let pkt = bytes::Bytes::from(vec![0x45u8; size]);
            let t0 = Instant::now(); let mut sent: u64 = 0; let mut err: u64 = 0;
            while t0.elapsed() < Duration::from_secs(secs) {
                for _ in 0..64 { if c.send_datagram(pkt.clone()).is_ok() { sent += 1 } else { err += 1 } }
                tokio::task::yield_now().await;
            }
            println!("sent_pkts={sent} err={err} size={size} tx_cpu_s={:.2}", self_cpu_s());
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        m => anyhow::bail!("unknown mode {m}"),
    }
    Ok(())
}
