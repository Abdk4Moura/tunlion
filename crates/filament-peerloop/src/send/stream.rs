//! One file, streamed over one or more established transports.
//!
//! Moved from `cli/src/send_cmd.rs` so the library sender and the CLI use one
//! chunking/completion implementation. The caller supplies the transport set,
//! the log/presentation seams, and the event sender; this module owns the byte
//! loop, the parallel ranges, `file-end`, and the "bytes sent, not yet acked"
//! state. It does not decide whether a transfer may start.

use crate::host::LogSink;
use crate::present::{Presentation, Progress};
use crate::recv::transfer_truth::resume_line;
use crate::test_hooks;
use anyhow::{Result, anyhow};
use filament_proto as protocol;
use filament_transport::net::{Ev, Transport};
use filament_transfer::Outgoing;
use serde_json::json;
use std::io::SeekFrom;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// Stream one offered file from `offset`. Once `stop` is set the stream
/// finishes the frame it is writing and ends without a file-end (it was
/// replaced, see [`StreamTasks`]).
#[allow(clippy::too_many_arguments)]
pub async fn stream_one(
    outgoing: Arc<tokio::sync::Mutex<Vec<Outgoing>>>,
    transports: Vec<Arc<dyn Transport>>,
    id: String,
    offset: u64,
    chunk: usize,
    active_sid: Option<String>,
    tx: mpsc::UnboundedSender<Ev>,
    log: Arc<dyn LogSink>,
    present: Arc<dyn Presentation>,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> Result<()> {
    let (sid, name, size, path) = {
        let out = outgoing.lock().await;
        let o = out
            .iter()
            .find(|o| o.id == id)
            .ok_or_else(|| anyhow!("unknown transfer {id}"))?;
        (o.sid, o.name.clone(), o.size, o.path.clone())
    };
    if offset > 0 {
        log.say(&resume_line(&name, offset, size));
    }
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let inject_at: Option<u64> = test_hooks::inject_peer_left_at();
    let num = transports.len().max(1);
    let bar: Arc<tokio::sync::Mutex<Box<dyn Progress>>> =
        Arc::new(tokio::sync::Mutex::new(present.progress(&name, size)));
    {
        let mut out = outgoing.lock().await;
        if let Some(o) = out.iter_mut().find(|o| o.id == id) {
            o.stream_started = Some(std::time::Instant::now());
            o.stream_bytes = size.saturating_sub(offset);
        }
    }
    let progress = Arc::new(std::sync::atomic::AtomicU64::new(offset));
    let injected = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let remaining = size.saturating_sub(offset);
    let per = remaining / num as u64;
    // The range tasks belong to this stream: a JoinSet aborts them when the
    // stream is dropped or aborted (the send is over), so none outlives it.
    let mut handles = tokio::task::JoinSet::new();
    for i in 0..num {
        let start = offset + i as u64 * per;
        let end = if i == num - 1 { size } else { start + per };
        if start >= end {
            continue;
        }
        let t = transports[i].clone();
        let path = path.clone();
        let bar = bar.clone();
        let progress = progress.clone();
        let injected = injected.clone();
        let tx = tx.clone();
        let active_sid = active_sid.clone();
        let log = log.clone();
        let stop = stop.clone();
        handles.spawn(async move {
            let trace =
                cfg!(feature = "debug-logs") && std::env::var("TUNLION_TRACE_THROUGHPUT").is_ok();
            use crate::send::source::source_read;
            let mut f = tokio::fs::File::open(&path)
                .await
                .map_err(|e| source_read(&path, e))?;
            f.seek(SeekFrom::Start(start))
                .await
                .map_err(|e| source_read(&path, e))?;
            let mut pos = start;
            let mut buf_a = vec![0u8; chunk];
            let mut buf_b = vec![0u8; chunk];
            let mut using_buf_a = true;
            let mut chunk_idx: u64 = 0;

            let first_want = std::cmp::min(chunk as u64, end - pos) as usize;
            if first_want == 0 {
                return Ok(());
            }
            let t_first_read = if trace {
                Some(filament_transport::clock::Instant::now())
            } else {
                None
            };
            let mut cur_n = f
                .read(&mut buf_a[..first_want])
                .await
                .map_err(|e| source_read(&path, e))?;
            let _first_read_us = t_first_read.map(|t| t.elapsed().as_micros()).unwrap_or(0);
            if cur_n == 0 {
                return Err(source_read(
                    &path,
                    format!("it ended at {pos} bytes, shorter than offered"),
                ));
            }

            while pos < end {
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    return Ok(());
                }
                let stall = test_hooks::transfer_stall_ms();
                if stall > 0 {
                    let units = (cur_n as u64).div_ceil(64 * 1024).max(1);
                    tokio::time::sleep(Duration::from_millis(stall.saturating_mul(units))).await;
                    // Replaced while the test hook slept: still no frame
                    // after the one in progress.
                    if stop.load(std::sync::atomic::Ordering::SeqCst) {
                        return Ok(());
                    }
                }
                let next_want = std::cmp::min(chunk as u64, end - (pos + cur_n as u64)) as usize;
                let next_read = if next_want > 0 {
                    let mut f2 = tokio::fs::File::open(&path)
                        .await
                        .map_err(|e| source_read(&path, e))?;
                    f2.seek(SeekFrom::Start(pos + cur_n as u64))
                        .await
                        .map_err(|e| source_read(&path, e))?;
                    let alt_buf = if using_buf_a {
                        std::mem::replace(&mut buf_b, vec![0u8; chunk])
                    } else {
                        std::mem::replace(&mut buf_a, vec![0u8; chunk])
                    };
                    let read_path = path.clone();
                    Some(tokio::spawn(async move {
                        let mut buf = alt_buf;
                        let n = f2
                            .read(&mut buf[..next_want])
                            .await
                            .map_err(|e| source_read(&read_path, e))?;
                        Ok::<(Vec<u8>, usize), anyhow::Error>((buf, n))
                    }))
                } else {
                    None
                };

                let cur_buf = if using_buf_a {
                    &buf_a[..cur_n]
                } else {
                    &buf_b[..cur_n]
                };
                let t_send_start = if trace {
                    Some(filament_transport::clock::Instant::now())
                } else {
                    None
                };
                t.send_bulk_frame(sid, pos, cur_buf).await?;
                let send_us = t_send_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
                pos += cur_n as u64;

                let total = progress.fetch_add(cur_n as u64, std::sync::atomic::Ordering::Relaxed)
                    + cur_n as u64;
                chunk_idx += 1;
                let should_tick = chunk_idx % 8 == 0 || pos >= end;
                let t_tick_start = if trace && should_tick {
                    Some(filament_transport::clock::Instant::now())
                } else {
                    None
                };
                if should_tick {
                    bar.lock().await.tick(total);
                }
                let tick_us = t_tick_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
                // Compiled out unless `debug-logs`: a runtime `trace` check alone
                // still links the format string, and cli-release fails any
                // release binary that carries a `[TRACE ...]` marker.
                #[cfg(not(feature = "debug-logs"))]
                let _ = (trace, send_us, tick_us);
                #[cfg(feature = "debug-logs")]
                if trace && (chunk_idx % 10 == 0 || send_us + tick_us > 5000) {
                    log.debug(&format!(
                        "[TRACE stream_one] chunk={} offset={} len={} send_frame={}us tick={}us",
                        chunk_idx,
                        pos - cur_n as u64,
                        cur_n,
                        send_us,
                        tick_us
                    ));
                }
                if let (Some(at), Some(asid)) = (inject_at, active_sid.as_ref()) {
                    if total >= at && !injected.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        eprintln!(
                            "[test] injecting synthetic peer-left for active sid at {total} bytes"
                        );
                        let _ = tx.send(Ev::PeerLeft(json!({ "id": asid })));
                    }
                }

                match next_read {
                    Some(handle) => match handle.await {
                        Ok(Ok((buf, n))) => {
                            if using_buf_a {
                                buf_b = buf;
                            } else {
                                buf_a = buf;
                            }
                            using_buf_a = !using_buf_a;
                            cur_n = n;
                            if cur_n == 0 {
                                return Err(source_read(
                                    &path,
                                    format!("it ended at {pos} bytes, shorter than offered"),
                                ));
                            }
                        }
                        Ok(Err(e)) => return Err(e.into()),
                        Err(e) => return Err(anyhow!("read-ahead task panicked: {e}")),
                    },
                    None => break,
                }
            }
            t.flush().await?;
            Ok::<(), anyhow::Error>(())
        });
    }
    while let Some(r) = handles.join_next().await {
        r.map_err(|e| anyhow!("stream task join: {e}"))??;
    }
    if stop.load(std::sync::atomic::Ordering::SeqCst) {
        return Ok(());
    }
    transports[0]
        .send_control(&protocol::end_msg(&id, sid))
        .await?;
    for t in &transports {
        t.flush().await?;
    }
    let mut out = outgoing.lock().await;
    if let Some(o) = out.iter_mut().find(|o| o.id == id) {
        o.sent = true;
        if o.full.is_none() {
            o.acked = true;
            o.done = true;
            bar.lock().await.done(o.stream_bytes);
        }
    }
    Ok(())
}

/// A send's stream tasks, at most ONE sending per transfer. A second accept
/// for a transfer that is still streaming (the receiver re-requests after a
/// stall or an ICE restart, on the same link) REPLACES the running stream: the
/// old one is told to stop, finishes the frame it is writing, and ends without
/// a file-end or a done/failed report (its spawner checks the flag).
///
/// It is stopped, never aborted: webrtc-sctp numbers an ordered message before
/// it waits for queue space, so a write cancelled in that wait leaves a gap in
/// the channel's sequence numbers and the peer delivers nothing after it.
/// Dropping the holder (the send is over and its links close next) aborts
/// what is left, so no stream outlives its send.
#[derive(Default)]
pub struct StreamTasks {
    by_id: Vec<(String, Arc<std::sync::atomic::AtomicBool>, tokio::task::JoinHandle<()>)>,
}

impl StreamTasks {
    /// Stop the running stream of `id`, if any, and start `spawn(stop)` as
    /// its replacement; `stop` is the new stream's own flag.
    pub fn start(
        &mut self,
        id: String,
        spawn: impl FnOnce(Arc<std::sync::atomic::AtomicBool>) -> tokio::task::JoinHandle<()>,
    ) {
        // Replaced streams stay listed until the send ends, so Drop still
        // reaches one that is finishing its last frame.
        self.by_id.retain(|(_, _, h)| !h.is_finished());
        for (_, old, _) in self.by_id.iter().filter(|(t, _, _)| *t == id) {
            old.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task = spawn(stop.clone());
        self.by_id.push((id, stop, task));
    }

    pub fn drain(&mut self) -> impl Iterator<Item = tokio::task::JoinHandle<()>> + '_ {
        self.by_id.drain(..).map(|(_, _, h)| h)
    }
}

impl Drop for StreamTasks {
    fn drop(&mut self) {
        for (_, _, h) in &self.by_id {
            h.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A transport that counts the frames it starts and finishes. While
    /// `hold` is set a write stays in progress, so a test can replace the
    /// stream exactly while one of its writes is underway.
    #[derive(Default)]
    struct Counting {
        started: AtomicUsize,
        frames: AtomicUsize,
        ends: AtomicUsize,
        hold: AtomicBool,
    }

    #[async_trait::async_trait]
    impl Transport for Counting {
        async fn send_control(&self, msg: &serde_json::Value) -> Result<()> {
            if msg["type"] == "file-end" {
                self.ends.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> Result<()> {
            self.started.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
            while self.hold.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            self.frames.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn flush(&self) -> Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1024
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    fn spawn_stream(
        outgoing: &Arc<tokio::sync::Mutex<Vec<Outgoing>>>,
        t: &Arc<Counting>,
        offset: u64,
        stop: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        let (tx, _rx) = mpsc::unbounded_channel();
        let transports: Vec<Arc<dyn Transport>> = vec![t.clone()];
        let out = outgoing.clone();
        tokio::spawn(async move {
            let _ = stream_one(
                out,
                transports,
                "t1".into(),
                offset,
                1024,
                None,
                tx,
                Arc::new(crate::host::NoLog),
                Arc::new(crate::present::NoScreen),
                stop,
            )
            .await;
        })
    }

    /// One 1 MiB transfer `t1` backed by a temp file named after `tag`.
    fn one_transfer(tag: &str) -> (Arc<tokio::sync::Mutex<Vec<Outgoing>>>, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("tunlion-stream-{tag}-{}.bin", std::process::id()));
        std::fs::write(&path, vec![7u8; 1024 * 1024]).unwrap();
        let outgoing = Arc::new(tokio::sync::Mutex::new(vec![Outgoing {
            id: "t1".into(),
            sid: 3,
            name: "f.bin".into(),
            size: 1024 * 1024,
            head: None,
            full: None,
            path: path.clone(),
            temp: false,
            accepted_once: true,
            sent: false,
            acked: false,
            declined: false,
            done: false,
            stream_started: None,
            stream_bytes: 0,
        }]));
        (outgoing, path)
    }

    /// A replaced stream stops sending, and stops between frames: the write it
    /// was in finishes (an SCTP write cancelled while it waits for queue space
    /// leaves a sequence-number gap on the channel), and it sends no file-end.
    #[tokio::test]
    async fn a_replaced_stream_stops_between_frames() {
        let (outgoing, path) = one_transfer("replace");
        let old = Arc::new(Counting::default());
        let new = Arc::new(Counting::default());
        let mut tasks = StreamTasks::default();
        tasks.start("t1".into(), |stop| spawn_stream(&outgoing, &old, 0, stop));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(old.frames.load(Ordering::SeqCst) > 0, "the first stream was sending");

        // Park the first stream inside a write, then replace it there: the
        // receiver re-requests from 256 KiB on the same link.
        old.hold.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            old.started.load(Ordering::SeqCst) > old.frames.load(Ordering::SeqCst),
            "the first stream is inside a write"
        );
        tasks.start("t1".into(), |stop| spawn_stream(&outgoing, &new, 256 * 1024, stop));
        tokio::time::sleep(Duration::from_millis(30)).await;
        old.hold.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let at_replace = old.started.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(old.started.load(Ordering::SeqCst), at_replace, "the replaced stream kept sending");
        assert_eq!(
            old.frames.load(Ordering::SeqCst),
            old.started.load(Ordering::SeqCst),
            "a write of the replaced stream was cancelled mid-frame"
        );
        assert_eq!(old.ends.load(Ordering::SeqCst), 0, "the replaced stream sent a file-end");
        assert!(new.frames.load(Ordering::SeqCst) > 0, "the new stream is sending");
        drop(tasks);
        let _ = std::fs::remove_file(path);
    }

    /// Leaving the send stops every range task with it: `stream_one` owns
    /// them (a JoinSet), so aborting the stream on drop reaches them too. A
    /// detached range task would keep writing after the send is over.
    #[tokio::test]
    async fn dropping_the_tasks_stops_every_range_task() {
        let (outgoing, path) = one_transfer("drop");
        let t = Arc::new(Counting::default());
        let mut tasks = StreamTasks::default();
        tasks.start("t1".into(), |stop| spawn_stream(&outgoing, &t, 0, stop));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(t.frames.load(Ordering::SeqCst) > 0, "the stream was sending");

        drop(tasks);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let at_drop = t.started.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(t.started.load(Ordering::SeqCst), at_drop, "a range task outlived its send");
        let _ = std::fs::remove_file(path);
    }
}

/// Source guard: a transfer's bytes (a file sent, a warm-link file, a folder
/// sync's records) ride the bulk lane (`Transport::send_bulk_frame`), below
/// every session's bytes and the access gossip; a session's bytes ride
/// `send_frame` (the interactive lane). Which lane a frame rides is then
/// decided by `lane::lane_of` alone.
#[cfg(test)]
mod lane_class_guard {
    #[test]
    fn a_transfers_bytes_ride_the_bulk_lane() {
        for (file, src) in [
            ("send/stream.rs", tunlion_source_scan::production(&tunlion_source_scan::source!("stream.rs"))),
            ("l2/warm_send.rs", tunlion_source_scan::production(&tunlion_source_scan::source!("../l2/warm_send.rs"))),
            ("sync.rs", tunlion_source_scan::production(&tunlion_source_scan::source!("../sync.rs"))),
        ] {
            assert!(src.contains(".send_bulk_frame("), "{file} sends a transfer's bytes on the bulk lane");
            assert!(!src.contains(".send_frame("), "{file} sends a transfer's bytes on the interactive lane");
        }
    }
}
