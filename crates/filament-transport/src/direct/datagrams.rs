//! A single datagram reader owns the QUIC connection receive lane. Neither
//! a blocked TUN consumer nor a held application stream can delay the echo.

use anyhow::{Result, anyhow};
use bytes::Bytes;
use tokio::sync::{Mutex, mpsc};

use crate::heartbeat::{Frame, HeartbeatAck};

pub(super) struct PrimaryDatagrams {
    ip: Mutex<mpsc::Receiver<Bytes>>,
    acks: std::sync::Mutex<mpsc::Receiver<HeartbeatAck>>,
    task: tokio::task::JoinHandle<()>,
}

impl PrimaryDatagrams {
    pub(super) fn spawn(conn: quinn::Connection, progress: crate::heartbeat::LoopProgress) -> Self {
        let (ip_tx, ip) = mpsc::channel(256);
        let (ack_tx, acks) = mpsc::channel(8);
        let task = tokio::spawn(async move {
            while let Ok(packet) = conn.read_datagram().await {
                match Frame::decode(&packet) {
                    Some(Frame::Probe(nonce)) => {
                        // An ack says the daemon behind this transport is
                        // making progress; a wedged loop stays silent.
                        if progress.answers() {
                            let _ = write_heartbeat(&conn, Frame::Ack(nonce));
                        }
                    }
                    Some(Frame::Ack(nonce)) => {
                        let _ = ack_tx.try_send(HeartbeatAck {
                            nonce,
                            received_ms: crate::clock::now_ms(),
                        });
                    }
                    None if packet.first().is_some_and(|b| matches!(b >> 4, 4 | 6)) => {
                        let _ = ip_tx.try_send(packet);
                    }
                    None => {}
                }
            }
        });
        Self {
            ip: Mutex::new(ip),
            acks: std::sync::Mutex::new(acks),
            task,
        }
    }

    pub(super) async fn recv_ip(&self) -> Result<Bytes> {
        self.ip
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| anyhow!("primary datagram lane closed"))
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
