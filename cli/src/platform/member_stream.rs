//! A stream to a member of the mesh, over the link this device's daemon holds
//! with it: the one way every stream verb (`mount`, `sync`, and what comes
//! next) reaches a device that has no pairing here. A member has no cold dial,
//! so no verb dials one itself: it asks the daemon (`ctl::try_stream`), which
//! opens and waits, and the verb gets the acceptor's ack and a byte stream.
//!
//! The stream is handed to the verb as the two things its protocol already
//! uses: a [`Transport`] to write frames to and a pipe of the bytes that come
//! back, so the verb's own protocol code is the same as on a cold link.

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::net::Transport;

/// The stream, once the peer acked.
pub(crate) struct MemberStream {
    /// Writes frames to the peer (the socket's write half).
    pub(crate) t: Arc<dyn Transport>,
    /// The sid the daemon opened it under (from the ack).
    pub(crate) sid: u32,
    /// What the peer sends back; `None` is the end of the stream.
    pub(crate) pipe: mpsc::Receiver<Option<Bytes>>,
    /// The acceptor's ack frame (`caps`, `dest`, ...).
    pub(crate) ack: Value,
}

/// How the open ended.
pub(crate) enum Opened {
    Stream(MemberStream),
    /// The peer refused, in its words. Final.
    Refused(filament_peerloop::refusal::Refused),
    /// No daemon or no usable link: the cause as the daemon said it.
    NoPath(String),
}

/// The socket's write half as the verb's [`Transport`]: a frame is bytes on the
/// stream. Control frames have no place here (the daemon owns the link); the
/// verb ends the stream by closing, which a `l2-close` stands for.
struct SocketTransport {
    wr: Mutex<tokio::io::WriteHalf<tunlion_client::ControlStream>>,
}

#[async_trait]
impl Transport for SocketTransport {
    async fn send_control(&self, msg: &Value) -> Result<()> {
        if msg["type"].as_str() == Some("l2-close") {
            let _ = self.wr.lock().await.shutdown().await;
        }
        Ok(())
    }
    async fn send_frame(&self, _sid: u32, _offset: u64, payload: &[u8]) -> Result<()> {
        self.wr.lock().await.write_all(payload).await?;
        Ok(())
    }
    async fn flush(&self) -> Result<()> {
        self.wr.lock().await.flush().await?;
        Ok(())
    }
    fn max_payload(&self) -> usize {
        64 * 1024
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Open one stream to `peer` with `open` (the open frame, no `sid`). `after`
/// sees the ack and may return a frame to send now it is in (mount's
/// `mount-cap-ack`).
pub(crate) async fn open(peer: &str, open: &Value, after: impl FnOnce(&Value) -> Option<Value>) -> Opened {
    use crate::ctl::{DaemonNo, DaemonReply};
    match crate::ctl::try_stream(peer, open).await {
        // The daemon's own no (it holds no link): the caller may use another
        // way if the peer has one.
        DaemonReply::Refused(DaemonNo::NoLink(why) | DaemonNo::Daemon(why)) => Opened::NoPath(why),
        DaemonReply::NoAnswer(why) => Opened::NoPath(why.sentence().to_string()),
        DaemonReply::Refused(DaemonNo::Peer(said)) => Opened::Refused(crate::refusal::from_client(said)),
        DaemonReply::Answered((mut sock, ack)) => {
            let line = match after(&ack) {
                Some(frame) => serde_json::json!({ "control": frame }),
                None => serde_json::json!({}),
            };
            let mut bytes = line.to_string().into_bytes();
            bytes.push(b'\n');
            if sock.write_all(&bytes).await.is_err() {
                return Opened::NoPath("the daemon closed the stream".into());
            }
            let (mut rd, wr) = sock.into_split();
            let (tx, pipe) = mpsc::channel::<Option<Bytes>>(64);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let _ = tx.send(None).await;
                            return;
                        }
                        Ok(n) => {
                            if tx.send(Some(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
            let sid = ack["sid"].as_u64().map(|s| s as u32).unwrap_or(0);
            Opened::Stream(MemberStream { t: Arc::new(SocketTransport { wr: Mutex::new(wr) }), sid, pipe, ack })
        }
    }
}
