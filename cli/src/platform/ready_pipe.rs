//! The daemon readiness signal `up --detach` blocks on.
//!
//! `ready_pipe` makes one inheritable kernel object (a pipe on Unix, a
//! manual-reset event on Windows). `spawn_detached` hands the write end to
//! the daemon child (an fd number on Unix, a handle value on Windows, each
//! named in an environment variable). The daemon signals it exactly once,
//! at its ready edge (its loop has answered a control request:
//! `mark_daemon_ready`). The detach parent then blocks in a single
//! `poll`/`WaitForSingleObject` -- the request deadline is its only bound,
//! never a sleep-and-check loop over pidfiles or socket presence.
//!
//! Without the environment variables (a foreground daemon, a service
//! launch) `signal_ready` is a no-op: the ready marker and sd_notify still
//! publish at the same edge for their own consumers.

/// The write end, handed to the detached child by `spawn_detached`.
pub(crate) struct ReadyPipeWriter {
    #[cfg(unix)]
    fd: std::os::unix::io::RawFd,
    #[cfg(windows)]
    handle: isize,
    #[cfg(not(any(unix, windows)))]
    _priv: (),
}

impl ReadyPipeWriter {
    /// Signal readiness in-process (the end the child inherits is signalled
    /// through `signal_ready` from the child's own mark).
    pub(crate) fn signal(&self) {
        #[cfg(unix)]
        {
            let _ = unsafe { libc::write(self.fd, b"1".as_ptr().cast::<libc::c_void>(), 1) };
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::System::Threading::SetEvent;
            unsafe {
                let _ = SetEvent(self.handle as HANDLE);
            }
        }
    }

    #[cfg(unix)]
    pub(crate) fn unix_fd(&self) -> std::os::unix::io::RawFd {
        self.fd
    }

    #[cfg(windows)]
    pub(crate) fn windows_handle(&self) -> isize {
        self.handle
    }
}

/// On Unix the writer owns its fd: closing the parent's copy after spawn
/// leaves the child's dup untouched. On Windows the value is a handle the
/// parent also waits on through the reader, so neither side closes it (one
/// handle per detach, in a process that exits right after reporting it).
#[cfg(unix)]
impl Drop for ReadyPipeWriter {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// The read end the detach parent blocks on.
pub(crate) struct ReadyPipeReader {
    #[cfg(unix)]
    file: std::fs::File,
    #[cfg(windows)]
    handle: isize,
    #[cfg(not(any(unix, windows)))]
    _priv: (),
}

impl ReadyPipeReader {
    /// Block until the daemon signals readiness or `timeout` passes. One
    /// kernel wait, however long it lasts: a signalled pipe whose writer
    /// closed without signalling (the child died first) reads as not
    /// ready at once, which the caller then confirms with `try_wait`.
    pub(crate) fn wait_ready(&self, timeout: std::time::Duration) -> bool {
        #[cfg(unix)]
        {
            use std::io::Read;
            let mut pfd = libc::pollfd {
                fd: {
                    use std::os::unix::io::AsRawFd;
                    self.file.as_raw_fd()
                },
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = i32::try_from(timeout.as_millis().min(i32::MAX as u128)).unwrap_or(i32::MAX);
            let ret = unsafe { libc::poll(&mut pfd, 1, ms) };
            if ret <= 0 {
                return false;
            }
            let mut buf = [0u8; 1];
            matches!((&self.file).read(&mut buf), Ok(1)) && buf[0] == b'1'
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::System::Threading::{WaitForSingleObject, WAIT_OBJECT_0};
            let ms = u32::try_from(timeout.as_millis().min(u32::MAX as u128)).unwrap_or(u32::MAX);
            let ret = unsafe { WaitForSingleObject(self.handle as HANDLE, ms) };
            ret == WAIT_OBJECT_0
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = timeout;
            false
        }
    }
}

/// Make the pair. The writer is inheritable (Unix: the child dup2s it onto
/// a fixed fd in `pre_exec`; Windows: `HANDLE_FLAG_INHERIT`), the reader
/// stays with the caller.
pub(crate) fn ready_pipe() -> std::io::Result<(ReadyPipeWriter, ReadyPipeReader)> {
    #[cfg(unix)]
    {
        let mut fds = [0; 2];
        let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        if ret != 0 {
            return Err(std::io::Error::last_os_error());
        }
        use std::os::unix::io::FromRawFd;
        Ok((
            ReadyPipeWriter { fd: fds[1] },
            ReadyPipeReader {
                file: unsafe { std::fs::File::from_raw_fd(fds[0]) },
            },
        ))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT;
        use windows_sys::Win32::Foundation::SetHandleInformation;
        use windows_sys::Win32::System::Threading::CreateEventW;
        let handle = unsafe {
            CreateEventW(
                std::ptr::null(),
                1, // manual reset: stays signalled until the wait consumes it
                0, // initially unsignalled
                std::ptr::null(),
            )
        };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let ok = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let value = handle as isize;
        Ok((
            ReadyPipeWriter { handle: value },
            ReadyPipeReader { handle: value },
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok((ReadyPipeWriter { _priv: () }, ReadyPipeReader { _priv: () }))
    }
}

/// The child-side signal, from the environment `spawn_detached` set.
struct ChildReady {
    #[cfg(unix)]
    file: std::fs::File,
    #[cfg(windows)]
    handle: isize,
}

#[cfg(unix)]
fn take_child_ready() -> Option<ChildReady> {
    use std::os::unix::io::FromRawFd;
    let raw = std::env::var("TUNLION_READY_FD").ok()?.parse::<i32>().ok()?;
    if raw < 0 {
        return None;
    }
    // SAFETY: the fd number is the one this process's parent dup2'd for us
    // in pre_exec; taking ownership once (OnceLock below) is the contract.
    Some(ChildReady {
        file: unsafe { std::fs::File::from_raw_fd(raw) },
    })
}

#[cfg(windows)]
fn take_child_ready() -> Option<ChildReady> {
    let handle = std::env::var("TUNLION_READY_EVENT").ok()?.parse::<isize>().ok()?;
    if handle == 0 {
        return None;
    }
    Some(ChildReady { handle })
}

#[cfg(not(any(unix, windows)))]
fn take_child_ready() -> Option<ChildReady> {
    None
}

/// Signal the detach parent that this daemon's loop has answered a control
/// request (its ready edge). No-op when no detach parent handed us an end.
/// Called from the daemon's `mark_daemon_ready`, beside the ready marker
/// and sd_notify, so every readiness consumer sees the same edge.
pub(crate) fn signal_ready() {
    use std::sync::OnceLock;
    static READY: OnceLock<Option<ChildReady>> = OnceLock::new();
    let ready = READY.get_or_init(take_child_ready);
    #[cfg(unix)]
    if let Some(child) = ready {
        use std::io::Write;
        let _ = (&child.file).write_all(b"1");
        let _ = (&child.file).flush();
    }
    #[cfg(windows)]
    if let Some(child) = ready {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::Threading::SetEvent;
        unsafe {
            let _ = SetEvent(child.handle as HANDLE);
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = ready;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn a_signalled_pipe_reads_ready_and_an_unsignalled_one_times_out() {
        let (writer, reader) = ready_pipe().expect("ready pipe");
        let at = Instant::now();
        assert!(!reader.wait_ready(Duration::from_millis(50)), "nothing signalled yet");
        assert!(at.elapsed() < Duration::from_secs(2), "the bound is the wait, not a poll loop: {:?}", at.elapsed());
        writer.signal();
        assert!(reader.wait_ready(Duration::from_secs(2)), "the signalled end reads ready");
    }

    #[test]
    fn a_writer_closed_without_signalling_reads_not_ready_at_once() {
        let (writer, reader) = ready_pipe().expect("ready pipe");
        drop(writer);
        let at = Instant::now();
        assert!(!reader.wait_ready(Duration::from_secs(5)), "closed is not ready");
        assert!(at.elapsed() < Duration::from_secs(2), "EOF wakes the wait at once: {:?}", at.elapsed());
    }
}
