//! `tunlion exec` warm reuse: ride a daemon's already-established link.
//!
//! The daemon side is `filament_peerloop::l2::warm_exec`. This half makes ONE
//! attempt against the local control socket:
//!
//!   * `NoPath` - no daemon, no warm link, or the daemon explicitly said
//!     `no warm path`. The caller falls back to the normal cold establish.
//!   * `Done`   - the daemon carried the exec (or answered definitively). This
//!     is returned even for a network error AFTER the open left the daemon, so
//!     `exec_cmd` cannot replay a non-idempotent command on a fresh link.
//!
//! Only an explicit `no warm path` reply (or a failure to connect/write the
//! request) falls back. A refusal from the peer is definitive: the peer already
//! answered, and a cold retry would only turn a clear refusal into a timeout.
//!
//! Stdout, stderr and the exit status are byte-exact: the binary framing in
//! `filament_peerloop::exec_frame` carries them separately, and nothing in this
//! path writes status text to stdout.

/// The outcome of the one warm attempt.
pub(crate) enum WarmExec {
    /// Safe to cold-establish: no daemon, no warm link, or an explicit miss.
    NoPath,
    /// The daemon owns the result now. Errors here are final; never replay.
    Done(anyhow::Result<i32>),
}

mod imp {
    use super::WarmExec;
    use crate::exec_send::{
        ExecOpts, Interrupted, local_output_failed, revoked_mid_session,
        spawn_bounded_stdin_reader, spawn_refusal_code, spawn_refused,
    };
    use anyhow::{Result, bail};
    use filament_peerloop::exec_frame::{
        FRAME_CLOSE, FRAME_EXIT, FRAME_SIGNAL, FRAME_STDERR, FRAME_STDIN, FRAME_STDIN_EOF,
        FRAME_STDOUT, read_frame, write_frame,
    };
    use serde_json::{Value, json};
    use std::path::Path;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tunlion_client::ControlStream;
    use tokio::sync::mpsc;

    /// Read the one JSON reply line, byte at a time, so the binary frames that
    /// follow are never consumed by the line reader.
    async fn read_line(s: &mut ControlStream, max: usize) -> Result<String> {
        let mut buf = Vec::with_capacity(64);
        let mut byte = [0u8; 1];
        loop {
            let n = s.read(&mut byte).await?;
            if n == 0 {
                bail!("the local daemon closed before answering the warm exec request");
            }
            if byte[0] == b'\n' {
                break;
            }
            buf.push(byte[0]);
            if buf.len() > max {
                bail!("the local daemon's warm exec reply is too long");
            }
        }
        Ok(String::from_utf8(buf)?)
    }

    /// A warm control connection that died mid-session is the same fact the
    /// cold path classifies through `link_died_error`: if THIS device's own
    /// access ended (an invitation expiring mid-exec), that is a refusal
    /// (exit 4 naming the expiry), not an unreachable peer (exit 6).
    fn warm_link_died(peer: &str, ends_at: Option<u64>, cause: Option<&str>) -> anyhow::Error {
        let said = filament_peerloop::link_end::warm_link_died("during exec", cause);
        crate::identity_flow::link_died_error(peer, &format!("during exec ({said})"), ends_at)
    }

    /// Does the RUNNING daemon understand the `exec` op? A stale daemon from
    /// before this feature closes an unknown request without a reply; that must
    /// be a cold fallback, not the "reply lost after the open" failure. One
    /// short local round trip is cheap next to a cold establish.
    async fn supports_warm_exec_at(path: &Path) -> bool {
        let Ok(mut sock) = ControlStream::connect(&path).await else {
            return false;
        };
        if sock.write_all(b"{\"op\":\"exec-cap\"}\n").await.is_err() || sock.flush().await.is_err()
        {
            return false;
        }
        let Ok(line) =
            tokio::time::timeout(std::time::Duration::from_secs(1), read_line(&mut sock, 256))
                .await
        else {
            return false;
        };
        match line
            .ok()
            .and_then(|l| serde_json::from_str::<Value>(&l).ok())
        {
            Some(v) => v["ok"].as_bool() == Some(true),
            None => false,
        }
    }

    pub(crate) async fn try_exec(
        peer: &str,
        opts: &ExecOpts,
        interrupted: &mut Interrupted,
    ) -> WarmExec {
        try_exec_at(&crate::ctl::control_sock_path(), peer, opts, interrupted).await
    }

    /// How long `exec` asks again while the daemon says a live link is still
    /// proving its key (`WARM_MISS_PROVING`): a link re-made after a network
    /// change proves within seconds, and a key-joined device has no other
    /// way to be reached. Bounded; then it is an ordinary miss.
    pub(crate) const PROVING_WAIT: std::time::Duration = std::time::Duration::from_secs(3);
    const PROVING_RETRY: std::time::Duration = std::time::Duration::from_millis(250);

    /// `try_exec` against an explicit socket path, so tests can drive a fake
    /// daemon with no process-global config or TTY. While the daemon says a
    /// link is still proving its key, the request is asked again, for at most
    /// `PROVING_WAIT`: the daemon sent nothing to the peer on such a miss, so
    /// asking again cannot run the command twice.
    pub(crate) async fn try_exec_at(
        path: &Path,
        peer: &str,
        opts: &ExecOpts,
        interrupted: &mut Interrupted,
    ) -> WarmExec {
        try_exec_at_within(path, peer, opts, interrupted, PROVING_WAIT).await
    }

    pub(crate) async fn try_exec_at_within(
        path: &Path,
        peer: &str,
        opts: &ExecOpts,
        interrupted: &mut Interrupted,
        proving_wait: std::time::Duration,
    ) -> WarmExec {
        let deadline = tokio::time::Instant::now() + proving_wait;
        loop {
            let mut proving = false;
            let r = try_exec_once(path, peer, opts, interrupted, &mut proving).await;
            if !proving {
                return r;
            }
            if tokio::time::Instant::now() + PROVING_RETRY > deadline {
                crate::ui::debug(&format!("exec: a link to '{peer}' is still proving its key; giving up the warm path"));
                return WarmExec::NoPath;
            }
            crate::ui::debug(&format!("exec: a link to '{peer}' is still proving its key; asking again"));
            tokio::time::sleep(PROVING_RETRY).await;
        }
    }

    /// One warm request. `proving` is set when the daemon missed because a
    /// live link is still proving its key (the result is then `NoPath`).
    async fn try_exec_once(
        path: &Path,
        peer: &str,
        opts: &ExecOpts,
        interrupted: &mut Interrupted,
        proving: &mut bool,
    ) -> WarmExec {
        if crate::ctl::reuse_disabled() || !supports_warm_exec_at(path).await {
            return WarmExec::NoPath;
        }
        let mut sock = match ControlStream::connect(&path).await {
            Ok(s) => s,
            Err(_) => return WarmExec::NoPath,
        };
        let mut req = json!({
            "op": "exec",
            "peer": peer,
            "argv": opts.argv.clone(),
            "tty": opts.tty,
        });
        if let Some(ask) = opts.ask {
            req["ask"] = ask.to_json();
        }
        if let Some(account) = crate::login_target::requested() {
            req["as"] = json!(account);
        }
        if let Some(cwd) = &opts.cwd {
            req["cwd"] = json!(cwd.to_string_lossy());
        }
        if !opts.env.is_empty() {
            req["env"] = json!(
                opts.env
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
            );
        }
        let mut line = match serde_json::to_vec(&req) {
            Ok(v) => v,
            Err(e) => return WarmExec::Done(Err(e.into())),
        };
        line.push(b'\n');
        // The daemon's request line is bounded at 1 MiB. A bigger command line
        // never reached it, so falling back to the cold path is safe.
        if line.len() > 1024 * 1024 {
            return WarmExec::NoPath;
        }
        // Before the request is fully flushed, a failure means the daemon never
        // saw a complete request: no exec can have started, so cold is safe.
        if sock.write_all(&line).await.is_err() || sock.flush().await.is_err() {
            return WarmExec::NoPath;
        }
        // AFTER the flush the daemon may already have sent `exec-open`. A lost
        // reply is now a failure, never a fallback.
        let reply = match tokio::time::timeout(
            std::time::Duration::from_secs(15),
            read_line(&mut sock, 64 * 1024),
        )
        .await
        {
            Ok(Ok(line)) => line,
            Ok(Err(_)) => return WarmExec::Done(Err(warm_link_died(peer, None, None))),
            Err(_) => {
                return WarmExec::Done(Err(anyhow::anyhow!(
                    "the local daemon did not answer the warm exec request in 15s"
                )));
            }
        };
        let v: Value = match serde_json::from_str(&reply) {
            Ok(v) => v,
            Err(e) => return WarmExec::Done(Err(e.into())),
        };
        if v["ok"].as_bool() == Some(true) {
            crate::ui::debug(&format!(
                "exec: riding the local daemon's warm link to '{peer}'"
            ));
            // The acceptor named an end within its warning window (#881).
            let ends_at = v["ends"].as_u64();
            if let Some(end) = ends_at {
                crate::render::exec_ends_soon(peer, end, crate::capability::now_secs());
            }
            return WarmExec::Done(serve(sock, peer, opts, interrupted, ends_at).await);
        }
        let err = v["err"].as_str().unwrap_or("rejected").to_string();
        if err.starts_with("no warm path") {
            *proving = err == filament_peerloop::conn::WARM_MISS_PROVING;
            return WarmExec::NoPath;
        }
        if let Some(frame) = err.strip_prefix("refused-frame: ") {
            if let Ok(v) = serde_json::from_str::<Value>(frame) {
                return WarmExec::Done(close_result(peer, opts, &v, None));
            }
            return WarmExec::Done(Err(anyhow::anyhow!(
                "the local daemon sent a malformed warm exec refusal"
            )));
        }
        if let Some(reason) = err.strip_prefix("refused: ") {
            if let Some(code) = spawn_refusal_code(reason) {
                return WarmExec::Done(Ok(spawn_refused(
                    peer,
                    opts.argv.first().map(String::as_str).unwrap_or("?"),
                    reason,
                    code,
                )));
            }
            return WarmExec::Done(Err(anyhow::anyhow!("{reason}")));
        }
        let msg = err
            .strip_prefix("failed: ")
            .unwrap_or(err.as_str())
            .to_string();
        if err.starts_with("failed: ") {
            // Rejected after `exec-open` was sent: the link may have died with
            // the local access expiring. Same classification as the cold path.
            return WarmExec::Done(Err(warm_link_died(peer, None, None)));
        }
        WarmExec::Done(Err(anyhow::anyhow!("{msg}")))
    }

    async fn serve(
        sock: ControlStream,
        peer: &str,
        opts: &ExecOpts,
        interrupted: &mut Interrupted,
        ends_at: Option<u64>,
    ) -> Result<i32> {
        let (read_half, mut write_half) = sock.into_split();
        let (tx, mut frames) = mpsc::channel::<(u8, Vec<u8>)>(32);
        let reader = tokio::spawn(async move {
            let mut r = read_half;
            loop {
                match read_frame(&mut r).await {
                    Ok(Some(f)) => {
                        if tx.send(f).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        });
        let mut stdin_rx = spawn_bounded_stdin_reader();
        let mut stdin_done = false;
        let mut stdout = tokio::io::stdout();
        let mut stderr = tokio::io::stderr();
        let result = loop {
            tokio::select! {
                frame = frames.recv() => match frame {
                    Some((FRAME_STDOUT, bytes)) => {
                        if let Err(e) = stdout.write_all(&bytes).await {
                            break local_output_failed(e);
                        }
                        if let Err(e) = stdout.flush().await {
                            break local_output_failed(e);
                        }
                    }
                    Some((FRAME_STDERR, bytes)) => {
                        if let Err(e) = stderr.write_all(&bytes).await {
                            break local_output_failed(e);
                        }
                        if let Err(e) = stderr.flush().await {
                            break local_output_failed(e);
                        }
                    }
                    Some((FRAME_EXIT, payload)) => {
                        if payload.len() != 4 {
                            break Err(anyhow::anyhow!(
                                "the daemon sent a malformed warm exec exit status"
                            ));
                        }
                        let code = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        let _ = stdout.flush().await;
                        let _ = stderr.flush().await;
                        break Ok(code);
                    }
                    Some((FRAME_CLOSE, payload)) => {
                        match serde_json::from_slice::<Value>(&payload) {
                            Ok(v) => break close_result(peer, opts, &v, ends_at),
                            Err(e) => break Err(e.into()),
                        }
                    }
                    Some(_) => {}
                    None => break Err(warm_link_died(peer, ends_at, None)),
                },
                chunk = stdin_rx.recv(), if !stdin_done => match chunk {
                    // A write that fails means the daemon stopped reading:
                    // usually because the command already exited and its exit
                    // frame is waiting in the read half. Stop sending stdin
                    // and let the frames decide; a session that really died
                    // ends the read half too (`None` above). Failing here
                    // turned a command that exited 0 before it read its empty
                    // stdin into "control connection closed" (chaos baseline
                    // exec, refused 2 jobs of 12 worlds on 2026-11-26).
                    Some(c) if c.is_empty() => {
                        let _ = write_frame(&mut write_half, FRAME_STDIN_EOF, &[]).await;
                        stdin_done = true;
                    }
                    Some(c) => {
                        for chunk in c.chunks(16 * 1024) {
                            if write_frame(&mut write_half, FRAME_STDIN, chunk).await.is_err() {
                                stdin_done = true;
                                break;
                            }
                        }
                    }
                    None => stdin_done = true,
                },
                (sig, code) = interrupted.as_mut() => {
                    // The daemon forwards this to the remote tree and then ends
                    // the session; this side exits exactly as the cold path does.
                    let _ = write_frame(&mut write_half, FRAME_SIGNAL, sig.wire().as_bytes()).await;
                    break Ok(code);
                }
            }
        };
        drop(write_half);
        reader.abort();
        result
    }

    fn close_result(peer: &str, opts: &ExecOpts, v: &Value, ends_at: Option<u64>) -> Result<i32> {
        if v["type"].as_str() == Some("link-revoked") {
            bail!("{}", revoked_mid_session(peer, v));
        }
        if v["type"].as_str() == Some("warm-error") {
            if let Some(cause) = filament_peerloop::link_end::link_died_in(v) {
                return Err(warm_link_died(peer, ends_at, cause));
            }
            bail!("{}", v["err"].as_str().unwrap_or("warm exec failed"));
        }
        let err = v["err"].as_str().unwrap_or("closed");
        if let Some(code) = spawn_refusal_code(err) {
            return Ok(spawn_refused(
                peer,
                opts.argv.first().map(String::as_str).unwrap_or("?"),
                err,
                code,
            ));
        }
        let (code, _) = crate::refusal::from_frame(v, "err");
        if code.is_some() {
            return Err(crate::access_ask::refused_from_frame("exec", peer, v, "err"));
        }
        bail!("'{peer}' closed the exec stream: {err}")
    }

    #[cfg(test)]
    mod link_end_tests {
        use super::*;
        use serde_json::json;

        fn opts() -> ExecOpts {
            ExecOpts { argv: vec!["true".into()], tty: false, cwd: None, env: vec![], ask: None }
        }

        /// The daemon's typed end reaches the CLI with its cause; the CLI does
        /// not read sentences to learn that the link died.
        #[test]
        fn a_typed_link_end_keeps_the_daemons_cause() {
            let _cfg = crate::tests::scratch_config_dir("a_typed_link_end_keeps_the_daemons_cause");
            let frame = filament_peerloop::link_end::link_died_frame("during exec", Some("no answer from the peer for 12s"));
            let e = close_result("box", &opts(), &frame, None).unwrap_err().to_string();
            assert!(e.contains("no answer from the peer for 12s"), "the cause was dropped: {e}");
            assert!(e.contains("'box'"), "{e}");
        }

        #[test]
        fn the_same_words_without_the_typed_end_are_not_a_link_end() {
            let _cfg = crate::tests::scratch_config_dir("the_same_words_without_the_typed_end");
            let words = filament_peerloop::link_end::warm_link_died("during exec", None);
            let frame = json!({ "type": "warm-error", "err": words });
            let e = close_result("box", &opts(), &frame, None).unwrap_err().to_string();
            assert_eq!(e, words, "an untyped warm-error is reported as the daemon said it");
            let closed = json!({ "type": "warm-error", "err": "the warm exec control channel closed without an exit status" });
            assert!(!close_result("box", &opts(), &closed, None).unwrap_err().to_string().contains("link to 'box' died"));
        }
    }

    /// The proving retry, against a fake daemon.
    #[cfg(test)]
    mod proving_tests {
        use super::super::WarmExec;

        /// A fake daemon that answers the probe, then misses `proving` exec
        /// requests with "still proving", then answers `last`; returns how many
        /// exec requests it saw.
        async fn proving_daemon(path: std::path::PathBuf, proving: usize, last: serde_json::Value) -> (tokio::task::JoinHandle<usize>, std::path::PathBuf) {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut listener = tunlion_client::ControlListener::bind(&path, tunlion_client::Access::Owner).unwrap();
            let server = tokio::spawn(async move {
                let mut execs = 0usize;
                loop {
                    let Ok(Ok(mut s)) = tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept()).await else {
                        return execs;
                    };
                    let mut buf = Vec::new();
                    let mut byte = [0u8; 1];
                    while s.read(&mut byte).await.unwrap_or(0) == 1 && byte[0] != b'\n' {
                        buf.push(byte[0]);
                    }
                    let v: serde_json::Value = serde_json::from_slice(&buf).unwrap_or_default();
                    let reply = if v["op"].as_str() == Some("exec-cap") {
                        serde_json::json!({ "ok": true })
                    } else {
                        execs += 1;
                        if execs <= proving {
                            serde_json::json!({ "ok": false, "err": filament_peerloop::conn::WARM_MISS_PROVING })
                        } else {
                            last.clone()
                        }
                    };
                    let _ = s.write_all(format!("{reply}\n").as_bytes()).await;
                    let _ = s.flush().await;
                }
            });
            (server, path)
        }

        fn short_sock(tag: &str) -> std::path::PathBuf {
            let dir = std::path::PathBuf::from("/tmp").join(format!(
                "fw-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            dir.join("control.sock")
        }

        fn true_opts() -> crate::exec_send::ExecOpts {
            crate::exec_send::ExecOpts { argv: vec!["true".to_string()], tty: false, cwd: None, env: Vec::new(), ask: None }
        }

        /// A link re-made after a network change is live before its key is
        /// proven: the daemon misses with "still proving", and exec asks again
        /// until the link is placed, instead of failing at once.
        #[tokio::test]
        async fn a_proving_miss_is_asked_again_until_the_link_is_placed() {
            let _cfg = crate::tests::scratch_config_dir("a_proving_miss_is_asked_again_until_the");
            let last = serde_json::json!({ "ok": false, "err": "failed: the warm link could not carry the exec open" });
            let (server, path) = proving_daemon(short_sock("prove"), 2, last).await;
            let mut never: crate::exec_send::Interrupted =
                Box::pin(std::future::pending::<(crate::platform::TreeSignal, i32)>());
            let result = super::try_exec_at(&path, "box", &true_opts(), &mut never).await;
            let execs = server.await.unwrap();
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            assert_eq!(execs, 3, "two proving misses, then the request that was placed");
            assert!(matches!(result, WarmExec::Done(Err(_))), "the third answer is the one returned");
        }

        /// The wait is bounded: a link that never proves is an ordinary miss
        /// (cold fallback) once the bound passes.
        #[tokio::test]
        async fn a_link_that_never_proves_is_a_miss_within_the_bound() {
            let _cfg = crate::tests::scratch_config_dir("a_link_that_never_proves_is_a_miss_with");
            let (server, path) = proving_daemon(short_sock("never"), usize::MAX, serde_json::Value::Null).await;
            let mut never: crate::exec_send::Interrupted =
                Box::pin(std::future::pending::<(crate::platform::TreeSignal, i32)>());
            let at = std::time::Instant::now();
            let result =
                super::try_exec_at_within(&path, "box", &true_opts(), &mut never, std::time::Duration::from_millis(800)).await;
            let took = at.elapsed();
            let execs = server.await.unwrap();
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            assert!(matches!(result, WarmExec::NoPath), "a miss after the bound");
            assert!(execs >= 2, "asked again within the bound ({execs})");
            assert!(took < std::time::Duration::from_secs(2), "{took:?}");
        }
    }
}

pub(crate) use imp::try_exec;

#[cfg(test)]
mod tests {
    use super::WarmExec;

    /// The one decision that keeps exec from replaying: only an explicit miss
    /// may fall back. A daemon that already sent `exec-open` reports `Done`,
    /// even when that result is an error, and the caller must not cold-retry.

    /// A control-send failure after `exec-open` is relayed as `failed:`, which
    /// must be FINAL. This fake daemon speaks the probe + exec op and answers
    /// exactly what a failed `send_control` produces; the client must not turn
    /// that into `NoPath` (which would cold-run the command a second time).
    #[tokio::test]
    async fn a_failed_after_open_reply_never_falls_back_to_cold() {
        let _cfg = crate::tests::scratch_config_dir("a_failed_after_open_reply_never_falls_ba");
        use crate::exec_send::ExecOpts;
        use serde_json::{Value, json};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        
        async fn read_line(s: &mut tunlion_client::ControlStream) -> String {
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let n = s.read(&mut byte).await.unwrap();
                if n == 0 || byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
            }
            String::from_utf8(buf).unwrap()
        }

        // Unix socket paths are capped at SUN_LEN (~108 bytes). A CI runner's
        // TMPDIR is a deep job directory, so the old descriptive name pushed
        // this test's path past the cap and it failed with EINVAL before it
        // tested anything. /tmp is short everywhere this test compiles.
        let dir = std::path::PathBuf::from("/tmp").join(format!(
            "fw-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("control.sock");
        let mut listener = tunlion_client::ControlListener::bind(&path, tunlion_client::Access::Owner).unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let mut s = listener.accept().await.unwrap();
                let line = read_line(&mut s).await;
                let v: Value = serde_json::from_str(&line).unwrap();
                let reply = if v["op"].as_str() == Some("exec-cap") {
                    json!({ "ok": true })
                } else {
                    json!({ "ok": false, "err": "failed: the warm link could not carry the exec open" })
                };
                s.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                s.flush().await.unwrap();
            }
        });
        let opts = ExecOpts {
            argv: vec!["true".to_string()],
            tty: false,
            cwd: None,
            env: Vec::new(),
            ask: None,
        };
        let mut never: crate::exec_send::Interrupted =
            Box::pin(std::future::pending::<(crate::platform::TreeSignal, i32)>());
        let result = super::imp::try_exec_at(&path, "box", &opts, &mut never).await;
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        match result {
            WarmExec::Done(Err(_)) => {}
            WarmExec::NoPath => panic!("a failed after-open reply became a cold fallback"),
            WarmExec::Done(Ok(code)) => panic!("unexpected exit {code}"),
        }
    }

    #[test]
    fn only_no_path_falls_back() {
        fn is_fallback(w: &WarmExec) -> bool {
            matches!(w, WarmExec::NoPath)
        }
        assert!(is_fallback(&WarmExec::NoPath));
        assert!(!is_fallback(&WarmExec::Done(Err(anyhow::anyhow!(
            "the warm link died during exec"
        )))));
        assert!(!is_fallback(&WarmExec::Done(Ok(7))));
    }
}
