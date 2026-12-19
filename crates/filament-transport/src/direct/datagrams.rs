//! A single datagram reader owns the QUIC connection receive lane. Neither
//! a blocked TUN consumer nor a held application stream can delay the echo.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;

use anyhow::{Result, anyhow};
use bytes::Bytes;
use tokio::sync::{Mutex, mpsc};

use crate::heartbeat::{Frame, HeartbeatAck};

/// Where each datagram of a link went. Every place a datagram can be dropped
/// counts it, so a loss on the L3 plane is attributed, never silent.
#[derive(Default)]
pub(crate) struct DatagramCounters {
    /// IP packets handed to quinn (`send_datagram` returned Ok). quinn may
    /// still discard one from its send buffer; see `report`.
    pub(crate) tx_ok: AtomicU64,
    /// Larger than the path's current datagram size.
    pub(crate) tx_too_big: AtomicU64,
    /// Refused for any other reason (closed, unsupported).
    pub(crate) tx_err: AtomicU64,
    /// Heartbeat frames written (they share quinn's datagram counters).
    pub(crate) tx_heartbeat: AtomicU64,
    /// Datagrams this end read from quinn.
    pub(crate) rx_read: AtomicU64,
    /// IP packets queued for the L3 pump.
    pub(crate) rx_ip: AtomicU64,
    /// IP packets dropped because the pump's queue was full (the backstop).
    pub(crate) rx_queue_full: AtomicU64,
    /// IP packets dropped because they waited past `RX_MAX_SOJOURN`.
    pub(crate) rx_stale: AtomicU64,
}

impl DatagramCounters {
    pub(crate) fn note_send(&self, r: &std::result::Result<(), quinn::SendDatagramError>) {
        match r {
            Ok(()) => &self.tx_ok,
            Err(quinn::SendDatagramError::TooLarge) => &self.tx_too_big,
            Err(_) => &self.tx_err,
        }
        .fetch_add(1, Relaxed);
    }

    /// The counters with quinn's own, as one JSON object. quinn drops the
    /// oldest datagram from its send buffer when a new one does not fit, and
    /// from its receive buffer when the reader falls behind; neither is
    /// reported, so both are derived: what we handed it against the DATAGRAM
    /// frames it sent, and the frames it received against what we read.
    pub(crate) fn report(&self, conn: &quinn::Connection) -> serde_json::Value {
        let st = conn.stats();
        let tx_ok = self.tx_ok.load(Relaxed);
        let tx_hb = self.tx_heartbeat.load(Relaxed);
        let sent_frames = st.frame_tx.datagram;
        let rx_frames = st.frame_rx.datagram;
        let rx_read = self.rx_read.load(Relaxed);
        // Bytes still queued in quinn are not lost yet; count a whole buffer's
        // worth of slack only as "queued", never as dropped.
        let queued_bytes = (1024 * 1024usize).saturating_sub(conn.datagram_send_buffer_space());
        serde_json::json!({
            "tx_ok": tx_ok,
            "tx_too_big": self.tx_too_big.load(Relaxed),
            "tx_err": self.tx_err.load(Relaxed),
            "tx_heartbeat": tx_hb,
            "tx_frames": sent_frames,
            // Includes datagrams still queued (tx_queued_bytes) at the moment
            // of reading; over a finished transfer it is the drops.
            "tx_dropped_in_quinn": (tx_ok + tx_hb).saturating_sub(sent_frames),
            "tx_queued_bytes": queued_bytes,
            "rx_frames": rx_frames,
            "rx_read": rx_read,
            "rx_dropped_in_quinn": rx_frames.saturating_sub(rx_read),
            "rx_ip": self.rx_ip.load(Relaxed),
            "rx_queue_full": self.rx_queue_full.load(Relaxed),
            "rx_stale": self.rx_stale.load(Relaxed),
            "path_lost_packets": st.path.lost_packets,
            "path_congestion_events": st.path.congestion_events,
            "path_cwnd": st.path.cwnd,
            "path_rtt_us": st.path.rtt.as_micros() as u64,
            "path_mtu": st.path.current_mtu,
            "max_datagram": conn.max_datagram_size(),
        })
    }
}

/// How long an inbound IP packet may wait for the L3 pump before it is
/// dropped (and counted as `rx_stale`). The queue is bounded by time, like a
/// router's buffer, not by a packet count: the 256-slot queue this replaces
/// dropped a burst arriving at line rate whenever the pump's one-packet TUN
/// writes fell a few hundred packets behind, and the inner TCP read each drop
/// as congestion (measured: every inner retransmit at 20 ms RTT matched one).
const RX_MAX_SOJOURN: std::time::Duration = std::time::Duration::from_millis(25);
/// A backstop so a pump that stopped reading cannot hold unbounded memory:
/// about 25 ms at 3 Gbit/s of 1280-byte packets, 10 MiB.
const RX_QUEUE_PACKETS: usize = 8192;

pub(super) struct PrimaryDatagrams {
    ip: Mutex<mpsc::Receiver<(std::time::Instant, Bytes)>>,
    counters: Arc<DatagramCounters>,
    acks: std::sync::Mutex<mpsc::Receiver<HeartbeatAck>>,
    task: tokio::task::JoinHandle<()>,
}

impl PrimaryDatagrams {
    pub(super) fn spawn(
        conn: quinn::Connection,
        progress: crate::heartbeat::LoopProgress,
        counters: Arc<DatagramCounters>,
    ) -> Self {
        let (ip_tx, ip) = mpsc::channel(RX_QUEUE_PACKETS);
        let task_counters = counters.clone();
        let (ack_tx, acks) = mpsc::channel(8);
        let task = tokio::spawn(async move {
            while let Ok(packet) = conn.read_datagram().await {
                task_counters.rx_read.fetch_add(1, Relaxed);
                match Frame::decode(&packet) {
                    Some(Frame::Probe(nonce)) => {
                        // An ack says the daemon behind this transport is
                        // making progress; a wedged loop stays silent.
                        if progress.answers() && write_heartbeat(&conn, Frame::Ack(nonce)).is_ok() {
                            task_counters.tx_heartbeat.fetch_add(1, Relaxed);
                        }
                    }
                    Some(Frame::Ack(nonce)) => {
                        let _ = ack_tx.try_send(HeartbeatAck {
                            nonce,
                            received_ms: crate::clock::now_ms(),
                        });
                    }
                    None if packet.first().is_some_and(|b| matches!(b >> 4, 4 | 6)) => {
                        if ip_tx.try_send((std::time::Instant::now(), packet)).is_ok() {
                            task_counters.rx_ip.fetch_add(1, Relaxed);
                        } else {
                            task_counters.rx_queue_full.fetch_add(1, Relaxed);
                        }
                    }
                    None => {}
                }
            }
        });
        Self {
            ip: Mutex::new(ip),
            counters,
            acks: std::sync::Mutex::new(acks),
            task,
        }
    }

    pub(super) async fn recv_ip(&self) -> Result<Bytes> {
        let mut ip = self.ip.lock().await;
        loop {
            let (queued, packet) = ip.recv().await.ok_or_else(|| anyhow!("primary datagram lane closed"))?;
            if queued.elapsed() <= RX_MAX_SOJOURN {
                return Ok(packet);
            }
            self.counters.rx_stale.fetch_add(1, Relaxed);
        }
    }

    /// [`recv_ip`](Self::recv_ip) for a burst: wait for one packet, then take
    /// every other already queued, up to `max`, under the one lock.
    pub(super) async fn recv_ip_batch(&self, out: &mut Vec<Bytes>, max: usize) -> Result<()> {
        let mut ip = self.ip.lock().await;
        let start = out.len();
        while out.len() == start {
            let (queued, packet) = ip.recv().await.ok_or_else(|| anyhow!("primary datagram lane closed"))?;
            self.keep_fresh(queued, packet, out);
        }
        while out.len() - start < max {
            let Ok((queued, packet)) = ip.try_recv() else { break };
            self.keep_fresh(queued, packet, out);
        }
        Ok(())
    }

    fn keep_fresh(&self, queued: std::time::Instant, packet: Bytes, out: &mut Vec<Bytes>) {
        if queued.elapsed() <= RX_MAX_SOJOURN {
            out.push(packet);
        } else {
            self.counters.rx_stale.fetch_add(1, Relaxed);
        }
    }

    pub(super) fn take_ack(&self) -> Option<HeartbeatAck> {
        self.acks.lock().ok()?.try_recv().ok()
    }
}

impl Drop for PrimaryDatagrams {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) fn write_heartbeat(conn: &quinn::Connection, frame: Frame) -> Result<()> {
    conn.send_datagram(Bytes::copy_from_slice(&frame.encode()))?;
    Ok(())
}
