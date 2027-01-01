//! The PTY the shell server spawns into. Everywhere but Android this is
//! portable-pty. Android goes without: the crate pulls in `serial`/`termios`,
//! which do not build there, and a phone never serves shells
//! (docs/android-app-spec.md). The Android stand-in has the same surface and
//! refuses at `openpty`, so the caller's existing failure path sends the reason.

#[cfg(not(target_os = "android"))]
pub use portable_pty::{native_pty_system, CommandBuilder, PtySize};

#[cfg(target_os = "android")]
pub use android::{native_pty_system, CommandBuilder, PtySize};

#[cfg(target_os = "android")]
mod android {
    use std::ffi::OsStr;

    #[derive(Clone, Copy, Debug)]
    pub struct PtySize {
        pub rows: u16,
        pub cols: u16,
        pub pixel_width: u16,
        pub pixel_height: u16,
    }

    pub struct CommandBuilder;

    impl CommandBuilder {
        pub fn new<S: AsRef<OsStr>>(_program: S) -> Self {
            CommandBuilder
        }
        pub fn arg<S: AsRef<OsStr>>(&mut self, _arg: S) {}
        pub fn env<K: AsRef<OsStr>, V: AsRef<OsStr>>(&mut self, _key: K, _val: V) {}
        pub fn env_clear(&mut self) {}
        pub fn cwd<D: AsRef<OsStr>>(&mut self, _dir: D) {}
    }

    /// Uninhabited: `openpty` never succeeds, so no master, slave or child exists.
    pub enum Never {}

    impl Never {
        pub fn spawn_command(&self, _cmd: CommandBuilder) -> anyhow::Result<Never> {
            match *self {}
        }
        pub fn process_id(&self) -> Option<u32> {
            match *self {}
        }
        pub fn try_clone_reader(&self) -> anyhow::Result<Box<dyn std::io::Read + Send>> {
            match *self {}
        }
        pub fn take_writer(&self) -> anyhow::Result<Box<dyn std::io::Write + Send>> {
            match *self {}
        }
        pub fn resize(&self, _size: PtySize) -> anyhow::Result<()> {
            match *self {}
        }
        pub fn kill(&mut self) -> std::io::Result<()> {
            match *self {}
        }
        pub fn wait(&mut self) -> std::io::Result<()> {
            match *self {}
        }
    }

    pub struct PtyPair {
        pub master: Never,
        pub slave: Never,
    }

    pub struct NoPty;

    impl NoPty {
        pub fn openpty(&self, _size: PtySize) -> anyhow::Result<PtyPair> {
            anyhow::bail!("this device runs Android and does not serve shells")
        }
    }

    pub fn native_pty_system() -> NoPty {
        NoPty
    }
}

/// What the shell server drives once a session's pseudoterminal is up: a
/// window resize and the end of the shell. Platform-neutral; the backend that
/// made it is chosen in [`spawn_shell`], so the session loop has no platform
/// branches of its own.
pub struct ShellControl {
    resize: Box<dyn FnMut(u16, u16) + Send>,
    end: Box<dyn FnMut() + Send>,
    wait: Box<dyn FnMut() -> Option<u32> + Send>,
}

impl ShellControl {
    /// Resize the pseudoterminal (a zero is an unknown dimension:
    /// `served_size`).
    pub fn resize(&mut self, cols: u16, rows: u16) {
        let (cols, rows) = filament_peerloop::shell::served_size(cols, rows);
        (self.resize)(cols, rows)
    }

    /// Kill the shell and reap it.
    pub fn end(&mut self) {
        (self.end)()
    }

    /// Wait for the shell to end (its terminal's output has ended) and give
    /// its exit code. Blocking.
    pub fn wait(&mut self) -> Option<u32> {
        (self.wait)()
    }
}

/// A reaped child's exit code.
#[cfg(not(target_os = "android"))]
fn exit_code(status: std::io::Result<portable_pty::ExitStatus>) -> Option<u32> {
    status.ok().map(|s| s.exit_code())
}
#[cfg(target_os = "android")]
fn exit_code(_status: std::io::Result<()>) -> Option<u32> {
    None
}

/// A shell's pseudoterminal: output reader, input writer, and its control.
pub type ShellPty = (Box<dyn std::io::Read + Send>, Box<dyn std::io::Write + Send>, ShellControl);

/// Start `argv` on a pseudoterminal of `cols` x `rows` with `term`, or say why
/// not (the text goes to the peer as the l2-close reason).
///
/// Everywhere but Windows, portable-pty opens the pseudoterminal and spawns the
/// shell directly. On Windows `portable-pty 0.8.1` hardcodes CreateProcessW, so
/// it cannot start a shell under a different token; the daemon goes through
/// `crate::win_pty` instead, which launches this executable as a hidden
/// pseudoconsole relay under the desired token. There is deliberately NO
/// portable-pty fallback on Windows: falling back would silently serve the
/// daemon's own (possibly elevated) token.
pub fn spawn_shell(argv: &[String], cols: u16, rows: u16, term: &str) -> Result<ShellPty, String> {
    #[cfg(not(windows))]
    {
        let (cols, rows) = filament_peerloop::shell::served_size(cols, rows);
        let size = PtySize { rows, cols, pixel_width: 0, pixel_height: 0 };
        let pair = native_pty_system().openpty(size).map_err(|e| format!("pty: {e}"))?;
        // A raised open-file limit is the daemon's, not the shell's:
        // portable-pty takes no pre-exec hook, so /bin/sh puts the original
        // soft limit back and execs the shell (fd_limit::argv_restoring_limit).
        let run = filament_peerloop::fd_limit::argv_restoring_limit(argv);
        let mut cmd = CommandBuilder::new(&run[0]);
        for a in &run[1..] {
            cmd.arg(a);
        }
        // Like sshd: the account's default environment and identity, never
        // the daemon's process environment; the login shell's profile files
        // build the rest. A `--shell-user` argv is the `runuser -l` drop: the
        // target's identity is runuser's job (it resets HOME/USER/LOGNAME/
        // SHELL/PATH), but the daemon's TUNLION_CONFIG_DIR must not follow it
        // there (#602 is same-account only).
        let dropped = crate::platform::is_login_drop(argv);
        let daemon: Vec<(String, String)> = std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect();
        let mut user = crate::platform::Paths::exec_user_context(None)?;
        if dropped {
            // `user` is the daemon's account here, not the shell's: never
            // derive the daemon uid's XDG_RUNTIME_DIR/DBUS_SESSION_BUS_ADDRESS
            // for another account. `runuser -l` opens the target's own
            // session through PAM instead.
            user.uid = None;
        }
        let env = filament_peerloop::shell::user_env::child_env(
            false,
            &user,
            dropped,
            crate::platform::account_environment(),
            &daemon,
            &[],
        )?;
        cmd.env_clear();
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.env("TERM", term);
        // Advertise 24-bit color. opentui-based TUIs (e.g. opencode) downgrade to a
        // 256-color palette when COLORTERM is unset; the web-shell xterm.js renders
        // truecolor fine, so set this to get full-color output (verified: opencode
        // emits 38;2;R;G;B with this set, 38;5;N without).
        cmd.env("COLORTERM", "truecolor");
        cmd.env(filament_peerloop::shell::user_env::REMOTE_SESSION_ENV, filament_peerloop::served_procs::session_marker());
        cmd.cwd(crate::platform::Paths::home_dir());
        let child = pair.slave.spawn_command(cmd).map_err(|e| format!("spawn: {e}"))?;
        // Lockdown ends this shell's whole tree from its recorded ids, for as
        // long as the session lives (the guard goes with `end` below).
        let mut root = child.process_id().map(filament_peerloop::served_procs::record_root);
        // One child, reaped by whichever comes first: its natural end
        // (`wait`, after its output ended) or the session's (`end`).
        let child = std::sync::Arc::new(std::sync::Mutex::new(child));
        let waited = child.clone();
        drop(pair.slave); // close our copy so the shell owns the only slave
        let master = pair.master;
        let reader = master.try_clone_reader().map_err(|e| format!("pty: {e}"))?;
        let writer = master.take_writer().map_err(|e| format!("pty: {e}"))?;
        let control = ShellControl {
            resize: Box::new(move |cols, rows| {
                let _ = master.resize(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 });
            }),
            end: Box::new(move || {
                let mut child = child.lock().unwrap_or_else(|p| p.into_inner());
                let _ = child.kill();
                let _ = child.wait();
                drop(root.take());
            }),
            wait: Box::new(move || exit_code(waited.lock().unwrap_or_else(|p| p.into_inner()).wait())),
        };
        Ok((reader, writer, control))
    }
    #[cfg(windows)]
    {
        // The relay owns the shell's environment: it fixes TERM/COLORTERM and
        // the cwd itself, so the requested terminal name is not forwarded here.
        let _ = term;
        // Refuse the session exactly like the portable-pty spawn failure; never
        // fall back to the daemon's own token.
        let (cols, rows) = filament_peerloop::shell::served_size(cols, rows);
        let pty = crate::platform::win_pty::spawn(argv, cols, rows).map_err(|e| format!("spawn: {e}"))?;
        // The resize pipe is a *synchronous* Windows pipe: `write_all` blocks once
        // its buffer fills (a relay that stopped draining it, or a wedged shell),
        // and the caller resizes from its session task, which also drives the
        // output, input and revocation paths. A dedicated writer thread keeps the
        // loop non-blocking and preserves resize order. The pipe closes when the
        // control is dropped, which is how the relay sees its parent go.
        let (tx, rx) = std::sync::mpsc::channel::<(u16, u16)>();
        let mut pipe = pty.resize;
        std::thread::spawn(move || {
            while let Ok((c, r)) = rx.recv() {
                if write_pty_resize(&mut pipe, c, r).is_err() {
                    // The relay's read end closed: the session is ending.
                    break;
                }
            }
        });
        let child = std::sync::Arc::new(std::sync::Mutex::new(pty.child));
        let waited = child.clone();
        let control = ShellControl {
            // Unbounded send, so this never blocks the session loop. A failed
            // send means the relay's resize pipe is gone; the reader thread hits
            // EOF and ends the session, so the lost resize needs no handling.
            resize: Box::new(move |cols, rows| {
                let _ = tx.send((cols, rows));
            }),
            end: Box::new(move || {
                let mut child = child.lock().unwrap_or_else(|p| p.into_inner());
                let _ = child.kill();
                let _ = child.wait();
            }),
            // The relay exits with the shell's code (`win_pty::relay`).
            wait: Box::new(move || waited.lock().unwrap_or_else(|p| p.into_inner()).exit_code()),
        };
        Ok((pty.reader, pty.writer, control))
    }
}

/// Hand a window size to the Windows pseudoconsole relay.
///
/// The relay's resize pipe carries exactly four bytes: `cols` then `rows`, each
/// little-endian `u16` (`win_pty::relay` decodes the same layout). A pipe write
/// is a `WriteFile` on a synchronous handle, so this can BLOCK once the pipe
/// buffer is full; it runs on the session's dedicated resize thread. `Err`
/// means the relay's read end is gone (session teardown), not something to
/// retry.
#[cfg(windows)]
fn write_pty_resize(resize: &mut std::fs::File, cols: u16, rows: u16) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut buf = [0u8; 4];
    let (cols, rows) = filament_peerloop::shell::served_size(cols, rows);
    buf[..2].copy_from_slice(&cols.to_le_bytes());
    buf[2..].copy_from_slice(&rows.to_le_bytes());
    resize.write_all(&buf)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read;

    /// The size the shell's terminal reports for a requested size (`stty
    /// size` prints "rows cols").
    fn remote_size(cols: u16, rows: u16) -> String {
        let argv = vec!["/bin/sh".to_string(), "-c".to_string(), "stty size".to_string()];
        let (mut out, _input, mut control) = spawn_shell(&argv, cols, rows, "xterm").unwrap();
        let mut text = Vec::new();
        let mut buf = [0u8; 256];
        // The shell prints one line and exits; the pty then reads EOF (or EIO).
        while let Ok(n) = out.read(&mut buf) {
            if n == 0 {
                break;
            }
            text.extend_from_slice(&buf[..n]);
            if text.contains(&b'\n') {
                break;
            }
        }
        control.end();
        String::from_utf8_lossy(&text).trim().to_string()
    }

    /// The shell's own exit code comes back once its output ends.
    #[test]
    fn a_terminal_gives_its_programs_exit_code() {
        let argv = vec!["/bin/sh".to_string(), "-c".to_string(), "echo bye; exit 7".to_string()];
        let (mut out, _input, mut control) = spawn_shell(&argv, 80, 24, "xterm").unwrap();
        let mut buf = [0u8; 256];
        while let Ok(n) = out.read(&mut buf) {
            if n == 0 {
                break;
            }
        }
        assert_eq!(control.wait(), Some(7));
    }

    /// A client that cannot tell its terminal's size sends 0x0. That is an
    /// unknown size, served as 80x24: it was clamped to one column and one
    /// row, where line editing echoes nothing usable.
    #[test]
    fn an_unknown_size_is_served_as_80_by_24_never_one_column() {
        assert_eq!(remote_size(0, 0), "24 80");
        assert_eq!(remote_size(0, 40), "40 80");
        assert_eq!(remote_size(120, 0), "24 120");
        assert_eq!(remote_size(100, 30), "30 100");
    }
}
