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
    /// Safe to cold-establish: no daemon, no warm link, or an explicit miss,
    /// with the daemon's own reason when it gave one (`no warm path: <why>`).
    NoPath(Option<String>),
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
    fn warm_link_died(peer: &crate::device_names::DeviceAddr, ends_at: Option<u64>, cause: Option<&str>) -> anyhow::Error {
        let said = filament_peerloop::link_end::warm_link_died("during exec", cause);
        crate::identity_flow::link_died_error(&peer, &format!("during exec ({said})"), ends_at)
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
        peer: &crate::device_names::DeviceAddr,
        opts: &ExecOpts,
        interrupted: &mut Interrupted,
    ) -> WarmExec {
        try_exec_at(&crate::ctl::control_sock_path(), peer, opts, interrupted).await
    }

    /// `try_exec` against an explicit socket path, so tests can drive a fake
    /// daemon with no process-global config or TTY. The request is sent once:
    /// a daemon whose link to the peer is still in flight holds it and
    /// answers when the link is ready or the hold ends.
    pub(crate) async fn try_exec_at(
        path: &Path,
        peer: &crate::device_names::DeviceAddr,
        opts: &ExecOpts,
        interrupted: &mut Interrupted,
    ) -> WarmExec {
        try_exec_once(path, peer, opts, interrupted).await
    }

    /// One warm request.
    async fn try_exec_once(
        path: &Path,
        peer: &crate::device_names::DeviceAddr,
        opts: &ExecOpts,
        interrupted: &mut Interrupted,
    ) -> WarmExec {
        filament_peerloop::test_latmark("exec cli-ask-support");
        if crate::ctl::reuse_disabled() || !supports_warm_exec_at(path).await {
            return WarmExec::NoPath(None);
        }
        filament_peerloop::test_latmark("exec cli-supported");
        let mut sock = match ControlStream::connect(&path).await {
            Ok(s) => s,
            Err(_) => return WarmExec::NoPath(None),
        };
        let mut req = json!({
            "op": "exec",
            "peer": peer.address_form(),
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
            return WarmExec::NoPath(None);
        }
        // Before the request is fully flushed, a failure means the daemon never
        // saw a complete request: no exec can have started, so cold is safe.
        if sock.write_all(&line).await.is_err() || sock.flush().await.is_err() {
            return WarmExec::NoPath(None);
        }
        filament_peerloop::test_latmark("exec cli-sent");
        // AFTER the flush the daemon may already have sent `exec-open`. A lost
        // reply is now a failure, never a fallback.
        // The first line within 15 s; a `held` line means the daemon waits on
        // a link in flight, and its answer follows within that link's bound.
        let reply = match tokio::time::timeout(
            std::time::Duration::from_secs(15),
            read_line(&mut sock, 64 * 1024),
        )
        .await
        {
            Ok(Ok(line)) => match tunlion_client::read_past_held(&mut sock, line, 64 * 1024).await {
                Ok(line) => line,
                Err(tunlion_client::HeldEnd::Closed) => return WarmExec::Done(Err(warm_link_died(peer, None, None))),
                // Never a fallback: the daemon may still serve what it held,
                // and a command must not run twice.
                Err(tunlion_client::HeldEnd::NoAnswer) => {
                    return WarmExec::Done(Err(crate::exit_codes::err(
                        crate::exit_codes::ExitKind::Unreachable,
                        format!("tunlion exec: {}", tunlion_client::HELD_NO_ANSWER),
                    )))
                }
            },
            Ok(Err(_)) => return WarmExec::Done(Err(warm_link_died(peer, None, None))),
            Err(_) => {
                return WarmExec::Done(Err(anyhow::anyhow!(
                    "the local daemon did not answer the warm exec request in 15s"
                )));
            }
        };
        filament_peerloop::test_latmark("exec cli-acked");
        let v: Value = match serde_json::from_str(&reply) {
            Ok(v) => v,
            Err(e) => return WarmExec::Done(Err(e.into())),
        };
        if v["ok"].as_bool() == Some(true) {
            crate::ui::debug(&format!(
                "exec: riding the local daemon's warm link to '{peer}'",
                peer = peer.address_form()
            ));
            // The acceptor named an end within its warning window (#881).
            let ends_at = v["ends"].as_u64();
            if let Some(end) = ends_at {
                crate::render::exec_ends_soon(peer, end, crate::capability::now_secs());
            }
            let served = serve(sock, peer, opts, interrupted, ends_at).await;
            filament_peerloop::test_latmark("exec cli-served");
            return WarmExec::Done(served);
        }
        let err = v["err"].as_str().unwrap_or("rejected").to_string();
        if let Some(why) = err.strip_prefix("no warm path") {
            let why = why.trim_start_matches(':').trim();
            return WarmExec::NoPath((!why.is_empty()).then(|| why.to_string()));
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
        peer: &crate::device_names::DeviceAddr,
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
                        filament_peerloop::test_latmark("exec cli-exit-recv");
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
                        filament_peerloop::test_latmark("exec cli-close-recv");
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

    fn close_result(peer: &crate::device_names::DeviceAddr, opts: &ExecOpts, v: &Value, ends_at: Option<u64>) -> Result<i32> {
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
            return Err(crate::access_ask::refused_from_frame("exec", &peer, v, "err"));
        }
        bail!("'{peer}' closed the exec stream: {err}", peer = peer.shown())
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
            let e = close_result(&crate::device_names::DeviceAddr::new("box"), &opts(), &frame, None).unwrap_err().to_string();
            assert!(e.contains("no answer from the peer for 12s"), "the cause was dropped: {e}");
            assert!(e.contains("'box'"), "{e}");
        }

        #[test]
        fn the_same_words_without_the_typed_end_are_not_a_link_end() {
            let _cfg = crate::tests::scratch_config_dir("the_same_words_without_the_typed_end");
            let words = filament_peerloop::link_end::warm_link_died("during exec", None);
            let frame = json!({ "type": "warm-error", "err": words });
            let e = close_result(&crate::device_names::DeviceAddr::new("box"), &opts(), &frame, None).unwrap_err().to_string();
            assert_eq!(e, words, "an untyped warm-error is reported as the daemon said it");
            let closed = json!({ "type": "warm-error", "err": "the warm exec control channel closed without an exit status" });
            assert!(!close_result(&crate::device_names::DeviceAddr::new("box"), &opts(), &closed, None).unwrap_err().to_string().contains("link to 'box' died"));
        }
    }

    /// The proving retry, against a fake daemon.
    #[cfg(test)]
    mod proving_tests {
        use super::super::WarmExec;

        /// A fake daemon that answers the probe, then answers each exec request
        /// `delay_ms` after it arrives with `last`; returns how many exec
        /// requests it saw.
        async fn proving_daemon(path: std::path::PathBuf, delay_ms: usize, last: serde_json::Value) -> (tokio::task::JoinHandle<usize>, std::path::PathBuf) {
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
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms as u64)).await;
                        last.clone()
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

        /// A link in flight (its key or its caps not here yet): the daemon holds
        /// the request and answers when the link is ready. The client sends it
        /// once and uses that answer; it never asks again.
        #[tokio::test]
        async fn a_request_the_daemon_holds_is_sent_once_and_its_answer_is_used() {
            let _cfg = crate::tests::scratch_config_dir("a_request_the_daemon_holds_is_sent_once");
            let last = serde_json::json!({ "ok": false, "err": "failed: the warm link could not carry the exec open" });
            let (server, path) = proving_daemon(short_sock("held"), 400, last).await;
            let mut never: crate::exec_send::Interrupted =
                Box::pin(std::future::pending::<(crate::platform::TreeSignal, i32)>());
            let result = super::try_exec_at(&path, &crate::device_names::DeviceAddr::new("box"), &true_opts(), &mut never).await;
            let execs = server.await.unwrap();
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            assert_eq!(execs, 1, "one request, however long the daemon held it");
            assert!(matches!(result, WarmExec::Done(Err(_))), "the daemon's answer is the one returned");
        }

        /// The daemon's "no warm path" (the hold ended, or no link) is an
        /// ordinary miss after that one request: the cold path follows.
        #[tokio::test]
        async fn a_no_warm_path_answer_is_a_miss_after_one_request() {
            let _cfg = crate::tests::scratch_config_dir("a_no_warm_path_answer_is_a_miss_after_o");
            let last = serde_json::json!({ "ok": false, "err": "no warm path: no live link to that peer" });
            let (server, path) = proving_daemon(short_sock("nopath"), 0, last).await;
            let mut never: crate::exec_send::Interrupted =
                Box::pin(std::future::pending::<(crate::platform::TreeSignal, i32)>());
            let result = super::try_exec_at(&path, &crate::device_names::DeviceAddr::new("box"), &true_opts(), &mut never).await;
            let execs = server.await.unwrap();
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            assert_eq!(execs, 1);
            assert!(matches!(&result, WarmExec::NoPath(Some(why)) if why == "no live link to that peer"), "a miss, with the daemon's reason");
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
        let result = super::imp::try_exec_at(&path, &crate::device_names::DeviceAddr::new("box"), &opts, &mut never).await;
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        match result {
            WarmExec::Done(Err(_)) => {}
            WarmExec::NoPath(_) => panic!("a failed after-open reply became a cold fallback"),
            WarmExec::Done(Ok(code)) => panic!("unexpected exit {code}"),
        }
    }

    #[test]
    fn only_no_path_falls_back() {
        fn is_fallback(w: &WarmExec) -> bool {
            matches!(w, WarmExec::NoPath(_))
        }
        assert!(is_fallback(&WarmExec::NoPath(None)));
        assert!(!is_fallback(&WarmExec::Done(Err(anyhow::anyhow!(
            "the warm link died during exec"
        )))));
        assert!(!is_fallback(&WarmExec::Done(Ok(7))));
    }
}
