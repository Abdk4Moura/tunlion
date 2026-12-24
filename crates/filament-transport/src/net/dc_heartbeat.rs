use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result};
use filament_pair::channel::HeartbeatKeys;
use tokio::sync::mpsc;
use webrtc::data_channel::{
    RTCDataChannel, data_channel_init::RTCDataChannelInit, data_channel_state::RTCDataChannelState,
};
use webrtc::peer_connection::RTCPeerConnection;

use crate::heartbeat::{Frame, HeartbeatAck, LEN};

/// Serialize writes on the heartbeat channel, exactly as the application
/// channel's `WriteGate` does for its own: one `write_data_channel` at a
/// time, gate held across the awaited write. The single writer task already
/// serializes sends; the gate makes that a stated invariant every raw write
/// passes through, so no writer can ever bypass it.
struct Gate(tokio::sync::Mutex<()>);

impl Gate {
    async fn send<W, F>(&self, packet: bytes::Bytes, write: W) -> Result<()>
    where
        W: FnOnce(bytes::Bytes) -> F,
        F: std::future::Future<Output = Result<()>>,
    {
        let _held = self.0.lock().await;
        write(packet).await
    }
}


/// The lane's writer: every frame queued is written, in order, however long
/// the association takes to admit it. The association's send queue is shared
/// with the application channel, so on a slow path a probe or an answer waits
/// behind bulk data; it is late, not lost, and the verdict counts a late
/// answer. Dropping it here (a 300 ms admission bound, and a skip while the
/// lane's own frames were unacknowledged) turned a slow path into a silent
/// one. Ends when a write fails: the channel closed.
async fn write_frames<W, F>(mut queue: mpsc::Receiver<Frame>, mut write: W)
where
    W: FnMut(Frame) -> F,
    F: std::future::Future<Output = Result<()>>,
{
    while let Some(frame) = queue.recv().await {
        if write(frame).await.is_err() {
            break;
        }
    }
}

pub(super) const LABEL: &str = "tunlion-heartbeat-v1";
pub(super) const CAPABILITY: &str = "heartbeat-lane-v1";
const PACKET_LEN: usize = LEN + HeartbeatKeys::TAG_LEN;
const MAX_LIFETIME_MS: u16 = 750;

pub(super) struct Sidecar {
    keys: Arc<HeartbeatKeys>,
    answerer: bool,
    claimed: AtomicBool,
    outgoing: OnceLock<mpsc::Sender<Frame>>,
    ack_tx: mpsc::Sender<HeartbeatAck>,
    ack_rx: Mutex<mpsc::Receiver<HeartbeatAck>>,
    /// The owning loop's last pass; probes are answered only while it is fresh.
    progress: crate::heartbeat::LoopProgress,
}

impl Sidecar {
    pub(super) fn new(keys: HeartbeatKeys, answerer: bool) -> Self {
        let (ack_tx, ack_rx) = mpsc::channel(8);
        Self {
            keys: Arc::new(keys),
            answerer,
            claimed: AtomicBool::new(false),
            outgoing: OnceLock::new(),
            ack_tx,
            ack_rx: Mutex::new(ack_rx),
            progress: crate::heartbeat::LoopProgress::default(),
        }
    }

    pub(super) fn note_progress(&self) {
        self.progress.note();
    }

    pub(super) fn claim(&self) -> bool {
        !self.claimed.swap(true, Ordering::Relaxed)
    }

    pub(super) fn accept_incoming(&self) -> bool {
        self.answerer && self.claim()
    }

    pub(super) async fn create(self: Arc<Self>, pc: Arc<RTCPeerConnection>) {
        let init = RTCDataChannelInit {
            ordered: Some(false),
            max_packet_life_time: Some(MAX_LIFETIME_MS),
            ..Default::default()
        };
        if let Ok(dc) = pc.create_data_channel(LABEL, Some(init)).await {
            self.wire(dc).await;
        }
    }

    pub(super) async fn wire(self: Arc<Self>, dc: Arc<RTCDataChannel>) {
        if dc.ordered()
            || !dc
                .max_packet_lifetime()
                .is_some_and(|ms| ms > 0 && ms <= MAX_LIFETIME_MS)
        {
            let _ = dc.close().await;
            return;
        }
        let channel = Arc::downgrade(&dc);
        dc.on_open(Box::new(move || {
            Box::pin(async move {
                let Some(channel) = channel.upgrade() else {
                    return;
                };
                let Ok(raw) = channel.detach().await else {
                    return;
                };
                let (out, queue) = mpsc::channel(4);
                if self.outgoing.set(out.clone()).is_err() {
                    return;
                }
                let keys = self.keys.clone();
                let acks = self.ack_tx.clone();
                let progress = self.progress.clone();
                let chan_state = Arc::downgrade(&channel);
                let gate = Arc::new(Gate(tokio::sync::Mutex::new(())));
                // Neither task retains the sidecar or the parent peer connection.
                // Closing the DataChannel ends the reader and cancels the writer.
                tokio::spawn(async move {
                    let reader = async {
                        // Oversized data may close this lane, never the main channel.
                        let mut packet = [0; PACKET_LEN];
                        loop {
                            match raw.read_data_channel(&mut packet).await {
                                Ok((0, _)) => break,
                                Ok((n, text)) => {
                                    if text || n != PACKET_LEN {
                                        continue;
                                    }
                                    match keys.open(&packet).and_then(Frame::decode) {
                                        Some(Frame::Probe(nonce)) => {
                                            if progress.answers() {
                                                let _ = out.try_send(Frame::Ack(nonce));
                                            }
                                        }
                                        Some(Frame::Ack(nonce)) => {
                                            let _ = acks.try_send(HeartbeatAck {
                                                nonce,
                                                received_ms: crate::clock::now_ms(),
                                            });
                                        }
                                        None => {}
                                    }
                                }
                                Err(_) => {
                                    // A transient read error while the channel
                                    // itself is still open (an ICE restart in
                                    // flight) must not silence the lane for
                                    // good: retry while open, exactly as the
                                    // application reader does. A closed channel
                                    // still ends the reader here.
                                    let alive = chan_state
                                        .upgrade()
                                        .is_some_and(|dc| dc.ready_state() != RTCDataChannelState::Closed);
                                    if !alive {
                                        break;
                                    }
                                    tokio::task::yield_now().await;
                                }
                            }
                        }
                    };
                    let (lane, sealer) = (raw.clone(), keys.clone());
                    let writer = write_frames(queue, move |frame: Frame| {
                        let (raw, gate) = (lane.clone(), gate.clone());
                        let packet = sealer.seal(&frame.encode());
                        async move { gate.send(packet.into(), |m| super::write_raw(&raw, m)).await }
                    });
                    tokio::select! { _ = reader => {}, _ = writer => {} }
                });
            })
        }));
    }

    pub(super) fn ready(&self) -> bool {
        self.outgoing.get().is_some_and(|tx| !tx.is_closed())
    }

    pub(super) fn send(&self, nonce: u64) -> Result<()> {
        self.outgoing
            .get()
            .context("heartbeat lane not ready")?
            .try_send(Frame::Probe(nonce))
            .context("heartbeat lane cannot queue probe")
    }

    pub(super) fn take_ack(&self) -> Option<HeartbeatAck> {
        self.ack_rx.lock().ok()?.try_recv().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frame the association admits only after seconds (bulk data ahead of
    /// it on a slow path) is still written, and so is the one behind it.
    #[tokio::test(start_paused = true)]
    async fn a_frame_admitted_late_is_written_not_dropped() {
        let (tx, rx) = mpsc::channel(4);
        tx.try_send(Frame::Probe(1)).unwrap();
        tx.try_send(Frame::Ack(2)).unwrap();
        drop(tx);
        let written = Arc::new(Mutex::new(Vec::new()));
        let sink = written.clone();
        write_frames(rx, move |frame| {
            let sink = sink.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                sink.lock().unwrap().push(frame);
                Ok(())
            }
        })
        .await;
        assert_eq!(*written.lock().unwrap(), vec![Frame::Probe(1), Frame::Ack(2)]);
    }
}
