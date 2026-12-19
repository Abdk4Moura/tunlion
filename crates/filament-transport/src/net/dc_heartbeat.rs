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
                let (out, mut queue) = mpsc::channel(4);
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
                    let writer = async {
                        while let Some(frame) = queue.recv().await {
                            if raw.buffered_amount() > PACKET_LEN * 4 {
                                continue;
                            }
                            let packet = keys.seal(&frame.encode());
                            let send = gate.send(packet.into(), |m| super::write_raw(&raw, m));
                            if matches!(
                                tokio::time::timeout(std::time::Duration::from_millis(300), send)
                                    .await,
                                Ok(Err(_))
                            ) {
                                break;
                            }
                        }
                    };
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
