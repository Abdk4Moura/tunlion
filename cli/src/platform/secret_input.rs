//! Terminal secret input with echo suppressed on Unix TTYs.

use std::io::{self, Write};

/// Prompt on stderr and read one line from stdin with terminal echo disabled on
/// Unix TTYs so entered secrets are never displayed on screen.
pub(crate) fn read_secret_line(prompt: &str) -> io::Result<String> {
    {
        let mut err_out = io::stderr().lock();
        err_out.write_all(prompt.as_bytes())?;
        err_out.flush()?;
    }
    read_secret_line_platform()
}

#[cfg(unix)]
fn read_secret_line_platform() -> io::Result<String> {
    struct EchoGuard(Option<libc::termios>);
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

    // SAFETY: querying fd 0 tty status and disabling ECHO cleanly.
    let guard = unsafe {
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
    let _guard = EchoGuard(guard);
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if _guard.0.is_some() {
        let mut err_out = io::stderr().lock();
        let _ = err_out.write_all(b"\n");
        let _ = err_out.flush();
    }
    Ok(line.trim().to_string())
}

#[cfg(not(unix))]
fn read_secret_line_platform() -> io::Result<String> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}
