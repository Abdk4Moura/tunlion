//! Catching SIGINT and SIGTERM for a short stretch, and whether stdin is a
//! pipe: both arms live here, never in the caller (docs/architecture/PLATFORM.md).

/// The handlers a catch replaced, restored when it drops. Off Unix it holds
/// nothing: Ctrl-C reaches a terminal wait as a key, and there is no SIGTERM.
pub(crate) struct InterruptCatch {
    #[cfg(unix)]
    previous: [libc::sighandler_t; 2],
}

/// Route SIGINT and SIGTERM to `handler` until the returned guard drops.
/// `handler` runs in signal context: it may only store an atomic.
pub(crate) fn catch_interrupts(handler: extern "C" fn(i32)) -> InterruptCatch {
    #[cfg(unix)]
    {
        let h = handler as libc::sighandler_t;
        // SAFETY: installing a handler that only stores an atomic; the
        // previous ones are kept to be restored.
        let previous = unsafe { [libc::signal(libc::SIGINT, h), libc::signal(libc::SIGTERM, h)] };
        InterruptCatch { previous }
    }
    #[cfg(not(unix))]
    {
        let _ = handler;
        InterruptCatch {}
    }
}

impl Drop for InterruptCatch {
    fn drop(&mut self) {
        #[cfg(unix)]
        // SAFETY: restoring the handlers this catch replaced.
        unsafe {
            libc::signal(libc::SIGINT, self.previous[0]);
            libc::signal(libc::SIGTERM, self.previous[1]);
        }
    }
}

/// Whether stdin is a pipe (or a socket) on every OS, Windows included (the
/// older `stdin_is_pipe` says no there): a parent holds it open, and its
/// closing is a Cancel. A terminal, a file or the null device is not.
pub(crate) fn stdin_is_held_pipe() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::File::open("/dev/stdin")
            .and_then(|f| f.metadata())
            .map(|m| m.file_type().is_fifo() || m.file_type().is_socket())
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
        // SAFETY: a handle query and a type query on this process's own stdin.
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            !h.is_null() && GetFileType(h) == FILE_TYPE_PIPE
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}
