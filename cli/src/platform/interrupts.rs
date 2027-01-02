//! Catching SIGINT and SIGTERM for a short stretch, and whether stdin is a
//! pipe: both arms live here, never in the caller (docs/design/platform-boundaries.md).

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

/// What stdin is, asked once per process before anything reads it
/// ([`note_stdin`], first thing in `main`), and answered from that record
/// after. A stdin does not change kind while a process runs. Asking again
/// is not only redundant: on Windows a type or name query on a pipe handle
/// waits behind a synchronous read pending on it, so once the stdin reader
/// (`program_stdin`) waits for a line, `is_terminal()` on that pipe blocked
/// the thread that asked until the parent wrote. `add --via code --json`
/// asked "is stdin a terminal?" on its event loop after the reader started,
/// and sent no offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StdinKind {
    terminal: bool,
    held_pipe: bool,
}

static STDIN_KIND: std::sync::OnceLock<StdinKind> = std::sync::OnceLock::new();

/// Record what stdin is. `main` calls it before any thread exists; any
/// later call returns the record.
pub(crate) fn note_stdin() {
    let _ = stdin_kind();
}

fn stdin_kind() -> StdinKind {
    *STDIN_KIND.get_or_init(|| StdinKind { terminal: std::io::IsTerminal::is_terminal(&std::io::stdin()), held_pipe: ask_stdin_is_held_pipe() })
}

/// Whether stdin is a terminal, as recorded once ([`note_stdin`]). THE one
/// answer in the CLI: every "is stdin a terminal?" asks here.
pub(crate) fn stdin_is_terminal() -> bool {
    stdin_kind().terminal
}

/// Whether stdin is a pipe (or a socket) on every OS, Windows included: a
/// parent holds it open, and its closing is a Cancel. A terminal, a file or
/// the null device is not. As recorded once ([`note_stdin`]).
pub(crate) fn stdin_is_held_pipe() -> bool {
    stdin_kind().held_pipe
}

fn ask_stdin_is_held_pipe() -> bool {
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
