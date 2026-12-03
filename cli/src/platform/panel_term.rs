//! The few terminal calls the `forward` status panel makes: who owns the
//! terminal's foreground, single-key input without raw mode (ICANON and ECHO
//! off, ISIG kept), restoring the terminal on every exit, the suspend and
//! quit signals, and the clipboard. Unix: termios, process groups and
//! signals through libc. Elsewhere: no keys, and the foreground is assumed.

#[cfg(unix)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// The terminal settings `keys_on` replaced, to put back.
#[cfg(unix)]
static SAVED: Mutex<Option<libc::termios>> = Mutex::new(None);
/// Keys are being read.
pub(crate) static KEYS: AtomicBool = AtomicBool::new(false);
/// Between Ctrl-Z and the stop: the ticker must not put the panel back.
pub(crate) static SUSPENDING: AtomicBool = AtomicBool::new(false);
/// The forward is exiting: keys stay off for good.
pub(crate) static TEARING_DOWN: AtomicBool = AtomicBool::new(false);

/// Undoes `keys_on` when the forward's scope ends.
pub(crate) struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        keys_off();
    }
}

/// This process is in the foreground process group of the terminal on `fd`.
#[cfg(unix)]
pub(crate) fn foreground(fd: i32) -> bool {
    // SAFETY: plain queries on a descriptor; a non-terminal answers -1.
    unsafe {
        let pg = libc::tcgetpgrp(fd);
        pg > 0 && pg == libc::getpgrp()
    }
}
#[cfg(not(unix))]
pub(crate) fn foreground(_fd: i32) -> bool {
    true
}

/// Keys on: ICANON and ECHO off on stdin, ISIG kept, bracketed paste on.
/// Only from the foreground (a background tcsetattr would stop us).
#[cfg(unix)]
pub(crate) fn keys_on() -> bool {
    if TEARING_DOWN.load(Ordering::SeqCst) {
        return false;
    }
    if KEYS.load(Ordering::SeqCst) {
        return true;
    }
    if !foreground(0) || !foreground(2) {
        return false;
    }
    // SAFETY: termios on stdin, which is a terminal (checked by caller).
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(0, &mut t) != 0 {
            return false;
        }
        let mut n = t;
        n.c_lflag &= !(libc::ICANON | libc::ECHO);
        n.c_cc[libc::VMIN] = 1;
        n.c_cc[libc::VTIME] = 0;
        if libc::tcsetattr(0, libc::TCSANOW, &n) != 0 {
            return false;
        }
        if TEARING_DOWN.load(Ordering::SeqCst) {
            // Teardown began while this was switching keys on: undo it,
            // or the exit would leave the terminal without echo.
            libc::tcsetattr(0, libc::TCSANOW, &t);
            return false;
        }
        // Keep the FIRST settings seen: after a stop and `fg` the shell
        // may hand back this process's own changed settings, and those
        // are not what the user's terminal had.
        SAVED.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(t);
    }
    // A paste arrives wrapped (ESC [200~ ... ESC [201~), so `KeyParser`
    // can skip it whole.
    crate::ui::write_raw("\x1b[?2004h");
    KEYS.store(true, Ordering::SeqCst);
    true
}
#[cfg(not(unix))]
pub(crate) fn keys_on() -> bool {
    false
}

/// Keys off: put back what `keys_on` changed. Any number of times, from
/// anywhere (a panic hook, a signal task, the background).
pub(crate) fn keys_off() {
    if !KEYS.swap(false, Ordering::SeqCst) {
        return;
    }
    #[cfg(unix)]
    {
        // Only the foreground writes the terminal back. In the background
        // (stopped with `kill -STOP`, then `bg`) the shell owns it and has
        // its own settings in force: writing ours would clobber them. The
        // saved copy is kept for a later return to the foreground.
        if !foreground(0) {
            return;
        }
        let saved = SAVED.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = saved {
            // SAFETY: restoring settings read from the same descriptor.
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &t);
            }
        }
        if foreground(2) {
            crate::ui::write_raw("\x1b[?2004l");
        }
    }
}

/// A panic must not leave the terminal without echo.
pub(crate) fn install_panic_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // Only a panic that ends the process restores the terminal. A
            // runtime worker's panic ends one task; the panel and its
            // keys carry on and must stay as they are.
            if crate::forward_view::panic_ends_process(std::thread::current().name()) {
                TEARING_DOWN.store(true, Ordering::SeqCst);
                keys_off();
                crate::ui::block_forget();
                crate::ui::flush_stderr(std::time::Duration::from_millis(200));
            }
            previous(info);
        }));
    });
}

/// Read single key presses from stdin while keys are on and this process
/// is in the foreground (a background read would stop it with SIGTTIN).
/// `KeyParser` drops pastes and escape sequences.
#[cfg(unix)]
pub(crate) fn spawn_reader(on_key: impl Fn(u8) -> bool + Send + 'static) {
    std::thread::spawn(move || {
        let mut parser = crate::forward_view::KeyParser::default();
        loop {
            if !KEYS.load(Ordering::SeqCst) || !foreground(0) {
                std::thread::sleep(std::time::Duration::from_millis(200));
                continue;
            }
            let mut pfd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
            // SAFETY: one pollfd on stdin.
            let r = unsafe { libc::poll(&mut pfd, 1, 200) };
            if r <= 0 || !KEYS.load(Ordering::SeqCst) || !foreground(0) {
                continue;
            }
            let mut buf = [0u8; 64];
            // SAFETY: reading into a local buffer of the given length.
            let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 {
                return; // stdin closed
            }
            if n < 0 {
                continue;
            }
            for b in parser.feed(&buf[..n as usize], std::time::Instant::now()) {
                if !on_key(b) {
                    return;
                }
            }
        }
    });
}
#[cfg(not(unix))]
pub(crate) fn spawn_reader(_on_key: impl Fn(u8) -> bool + Send + 'static) {}

/// Ctrl-Z and Ctrl-\ for the forward panel. Ctrl-Z: `on_stop` (take the
/// panel off), give the terminal back, let the erase reach it (bounded), then
/// stop for real; a resume in the background drops any panel output still
/// queued. Ctrl-\: restore the terminal, then the signal's default action.
#[cfg(unix)]
pub(crate) fn spawn_suspend_handlers(on_stop: impl Fn() + Send + Sync + 'static) {
    use std::time::Duration;
    tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut tstp) = signal(SignalKind::from_raw(libc::SIGTSTP)) else { return };
        while tstp.recv().await.is_some() {
            SUSPENDING.store(true, Ordering::SeqCst);
            on_stop();
            keys_off();
            // The erase is queued: let it reach the terminal before the stop,
            // so the panel is gone when the shell takes over. Bounded: a
            // paused terminal must not keep Ctrl-Z from stopping us.
            crate::ui::flush_stderr(Duration::from_millis(500));
            // SAFETY: stopping this process; the shell resumes it with SIGCONT.
            unsafe {
                libc::kill(libc::getpid(), libc::SIGSTOP);
            }
            if !foreground(2) {
                // Resumed in the background (`bg`) with the erase still queued
                // (the flush timed out): the screen is the shell's now.
                crate::ui::block_forget();
            }
            // Resumed (fg or bg): the ticker decides whether to draw again.
            SUSPENDING.store(false, Ordering::SeqCst);
        }
    });
    tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut quit) = signal(SignalKind::quit()) else { return };
        if quit.recv().await.is_some() {
            keys_off();
            crate::ui::block_forget();
            crate::ui::flush_stderr(Duration::from_millis(300));
            // SAFETY: restore the default disposition and re-raise.
            unsafe {
                libc::signal(libc::SIGQUIT, libc::SIG_DFL);
                libc::raise(libc::SIGQUIT);
            }
        }
    });
}
#[cfg(not(unix))]
pub(crate) fn spawn_suspend_handlers(_on_stop: impl Fn() + Send + Sync + 'static) {}

/// Copy `text` to the system clipboard with the platform's own tool, so
/// "copied" is said only when it is known to have worked (Terminal.app and
/// others ignore the OSC 52 escape, and it gives no answer either way).
pub(crate) fn copy_text(text: &str) -> bool {
    use std::io::Write;
    use std::process::Stdio;
    let tools: &[(&str, &[&str])] = if cfg!(target_os = "macos") {
        &[("pbcopy", &[])]
    } else if cfg!(windows) {
        &[("clip", &[])]
    } else {
        &[("wl-copy", &[]), ("xclip", &["-selection", "clipboard"]), ("xsel", &["--clipboard", "--input"])]
    };
    for (bin, args) in tools {
        let Ok(mut child) = crate::platform::command(bin)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        let wrote = child.stdin.take().map(|mut s| s.write_all(text.as_bytes()).is_ok()).unwrap_or(false);
        if wrote && child.wait().map(|s| s.success()).unwrap_or(false) {
            return true;
        }
    }
    false
}

/// Prompt on stderr and read one line from stdin with terminal echo disabled on
/// Unix TTYs so entered secrets are never displayed on screen.
pub(crate) fn read_secret_line(prompt: &str) -> std::io::Result<String> {
    use std::io::Write;
    {
        let mut err_out = std::io::stderr().lock();
        err_out.write_all(prompt.as_bytes())?;
        err_out.flush()?;
    }
    #[cfg(unix)]
    struct EchoGuard(Option<libc::termios>);
    #[cfg(unix)]
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if let Some(ref orig) = self.0 {
                // SAFETY: restoring terminal settings saved from fd 0.
                unsafe {
                    libc::tcsetattr(0, libc::TCSANOW, orig);
                }
            }
        }
    }
    #[cfg(unix)]
    let guard = {
        // SAFETY: querying fd 0 tty status and disabling ECHO cleanly.
        let orig = unsafe {
            if libc::isatty(0) == 1 {
                let mut t: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(0, &mut t) == 0 {
                    let mut n = t;
                    n.c_lflag &= !libc::ECHO;
                    if libc::tcsetattr(0, libc::TCSANOW, &n) == 0 {
                        Some(t)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };
        EchoGuard(orig)
    };
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    #[cfg(unix)]
    if guard.0.is_some() {
        let mut err_out = std::io::stderr().lock();
        let _ = err_out.write_all(b"\n");
        let _ = err_out.flush();
    }
    Ok(line.trim().to_string())
}
