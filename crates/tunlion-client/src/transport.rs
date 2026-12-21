//! The local control channel's transport: the ONE place that knows what the
//! channel between a `tunlion up` daemon and its sibling processes is made of.
//!
//! * unix: a unix-domain stream socket at the control path. The listener binds
//!   it with mode 0600 (owner only) or 0666 (the read socket), inside a
//!   directory the caller has already made private.
//! * Windows: a named pipe whose name is derived from the control path. Its
//!   security descriptor names the daemon's user as owner and grants access to
//!   that user alone (or, for the read socket, to any authenticated local
//!   user). A client verifies the pipe's owner is its own user before it sends
//!   a byte, so a pipe another account created under the same name is never
//!   talked to: the same boundary the 0600 socket in a private directory is.
//!
//! Everything above this module speaks [`ControlStream`] and [`ControlListener`]
//! and never names the platform type. A source guard
//! (`crates/tunlion-source-guards/tests/control_transport_guard.rs`) keeps it
//! that way.
//!
//! STREAM SEMANTICS: callers rely on what a stream socket gives them, including
//! a HALF-CLOSE: a one-shot client shuts its write half at stdin EOF and keeps
//! reading the command's output, and the daemon reads that EOF as "no more
//! input". A named pipe has no half-close (its shutdown is a no-op), so on
//! Windows the stream is carried in length-prefixed chunks and a zero-length
//! chunk is the write-side EOF. Both ends are always this type, so the framing
//! never shows above this module.
//!
//! HANGUP: [`ControlStream::hangup_probe`] is a second handle on the stream,
//! used only to ask whether the process on the far end went away entirely (a
//! full close), as distinct from a half-close. On unix it polls a duplicated
//! descriptor for `POLLHUP`; on Windows it peeks a duplicated pipe handle,
//! which fails with a broken-pipe error once the far end closed its handle.

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

enum Stream {
    Platform(imp::Stream),
    #[cfg(feature = "sim")]
    InMemory(tokio::io::DuplexStream),
}

/// Who may connect to a [`ControlListener`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Only the user the daemon runs as: the control socket.
    Owner,
    /// Any local account: the read socket, which answers only the read verbs.
    AnyLocalUser,
}

/// Whose endpoint a client is willing to talk to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    /// Only an endpoint created by this process's own user (the control
    /// socket). On unix the private directory the path sits in is that check.
    SameUser,
    /// Any account's endpoint: the read socket of another account (the system
    /// service's), which answers only read verbs and holds nothing secret.
    AnyUser,
}

/// One connection on the control channel. Reads and writes raw bytes, with the
/// stream semantics described in the module docs.
pub struct ControlStream {
    inner: Stream,
}

impl ControlStream {
    /// Connect to the endpoint at `path`, which must belong to this user.
    pub async fn connect(path: &Path) -> io::Result<Self> {
        Self::connect_to(path, Peer::SameUser).await
    }

    /// Connect to the endpoint at `path`, saying whose it may be.
    pub async fn connect_to(path: &Path, peer: Peer) -> io::Result<Self> {
        Ok(ControlStream { inner: Stream::Platform(imp::connect(path, peer).await?) })
    }

    /// Two connected ends, for handing a request to an in-process loop (the
    /// engine's own control channel, tests).
    pub async fn pair() -> io::Result<(Self, Self)> {
        let (a, b) = imp::pair().await?;
        Ok((
            ControlStream { inner: Stream::Platform(a) },
            ControlStream { inner: Stream::Platform(b) },
        ))
    }

    /// Two connected in-memory ends with a bounded buffer, for simulated
    /// senders and query requests. Real socket readiness is serviced off the
    /// paused simulation clock and can resume after virtual time advances, so
    /// simulated pairs must not touch the kernel.
    #[cfg(feature = "sim")]
    pub fn sim_pair() -> (Self, Self) {
        let (a, b) = tokio::io::duplex(framed::MAX_CHUNK);
        (
            ControlStream { inner: Stream::InMemory(a) },
            ControlStream { inner: Stream::InMemory(b) },
        )
    }

    /// A second handle on this stream, only to ask whether the far end went
    /// away. `None` when the platform could not make one (handle exhaustion),
    /// or for an in-memory pair that has no kernel peer to probe; the caller
    /// then never sees a hangup, which is the old behaviour.
    pub fn hangup_probe(&self) -> Option<HangupProbe> {
        match &self.inner {
            Stream::Platform(inner) => imp::hangup_probe(inner).map(HangupProbe),
            #[cfg(feature = "sim")]
            Stream::InMemory(_) => None,
        }
    }

    /// Resolves once the far end's handle is closed, as the kernel sees it:
    /// the event a hangup probe answers to. Test support only; panics for an
    /// in-memory pair, which has no kernel handle.
    #[cfg(test)]
    pub(crate) async fn far_end_closed(&mut self) {
        match &mut self.inner {
            Stream::Platform(inner) => imp::far_end_closed(inner).await,
            #[cfg(feature = "sim")]
            Stream::InMemory(_) => {
                panic!("far_end_closed is a kernel probe; in-memory control pairs have no kernel peer")
            }
        }
    }

    /// The two halves, each usable from its own task.
    pub fn into_split(self) -> (tokio::io::ReadHalf<ControlStream>, tokio::io::WriteHalf<ControlStream>) {
        tokio::io::split(self)
    }
}

impl AsyncRead for ControlStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Stream::Platform(inner) => Pin::new(inner).poll_read(cx, buf),
            #[cfg(feature = "sim")]
            Stream::InMemory(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ControlStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            Stream::Platform(inner) => Pin::new(inner).poll_write(cx, buf),
            #[cfg(feature = "sim")]
            Stream::InMemory(inner) => Pin::new(inner).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Stream::Platform(inner) => Pin::new(inner).poll_flush(cx),
            #[cfg(feature = "sim")]
            Stream::InMemory(inner) => Pin::new(inner).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Stream::Platform(inner) => Pin::new(inner).poll_shutdown(cx),
            #[cfg(feature = "sim")]
            Stream::InMemory(inner) => Pin::new(inner).poll_shutdown(cx),
        }
    }
}

/// See [`ControlStream::hangup_probe`].
pub struct HangupProbe(imp::Probe);

impl HangupProbe {
    /// Did the process on the far end go away (a full close)? A half-close is
    /// not a hangup. Never blocks.
    pub fn peer_hung_up(&self) -> bool {
        imp::peer_hung_up(&self.0)
    }
}

/// The daemon's end: accepts [`ControlStream`]s at a control path.
pub struct ControlListener {
    inner: imp::Listener,
}

impl ControlListener {
    /// Serve at `path` for `access`. A stale endpoint left at `path` by a dead
    /// process is replaced; the caller has already made sure no live daemon
    /// serves there.
    pub fn bind(path: &Path, access: Access) -> io::Result<Self> {
        Ok(ControlListener { inner: imp::bind(path, access)? })
    }

    /// The next connection.
    pub async fn accept(&mut self) -> io::Result<ControlStream> {
        Ok(ControlStream { inner: Stream::Platform(self.inner.accept().await?) })
    }
}

// ---------------------------------------------------------------- framing --
/// A byte stream with a half-close over a duplex pipe that has none (a named
/// pipe): each write is one chunk, a 4-byte little-endian length then the
/// bytes, and a zero-length chunk is the write-side EOF. Generic, so its
/// tests run on every platform over an in-memory pipe; only Windows serves
/// the control channel through it.
#[cfg_attr(not(windows), allow(dead_code))]
mod framed {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// The largest chunk one write carries.
    pub(super) const MAX_CHUNK: usize = 64 * 1024;

    enum ReadState {
        /// Reading a chunk's 4-byte little-endian length.
        Header { buf: [u8; 4], got: usize },
        /// Inside a chunk, with this many bytes left.
        Body { left: usize },
        /// The far end shut its write half, or closed.
        Eof,
    }

    /// A byte stream with a half-close, over any duplex byte pipe: each write
    /// is one chunk (length, then bytes); a zero-length chunk is EOF.
    pub struct Framed<P> {
        io: P,
        rd: ReadState,
        /// A chunk the pipe took only part of; drained before anything else.
        pending: Vec<u8>,
        pending_off: usize,
        write_shut: bool,
    }

    impl<P> Framed<P> {
        pub fn new(io: P) -> Self {
            Framed { io, rd: ReadState::Header { buf: [0; 4], got: 0 }, pending: Vec::new(), pending_off: 0, write_shut: false }
        }
        pub fn get_ref(&self) -> &P {
            &self.io
        }
        #[cfg(test)]
        pub fn get_mut(&mut self) -> &mut P {
            &mut self.io
        }
    }

    /// The far end is gone: a read reports it as an error on a pipe, and as
    /// end of stream on a socket. Both are EOF here.
    fn is_gone(e: &io::Error) -> bool {
        matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset)
            || matches!(e.raw_os_error(), Some(109) | Some(232) | Some(233))
    }

    impl<P: AsyncRead + AsyncWrite + Unpin> Framed<P> {
        fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            while self.pending_off < self.pending.len() {
                match Pin::new(&mut self.io).poll_write(cx, &self.pending[self.pending_off..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(n)) => self.pending_off += n,
                }
            }
            self.pending.clear();
            self.pending_off = 0;
            Poll::Ready(Ok(()))
        }

        /// Hand one whole chunk to the pipe. `Pending` means none of it was
        /// taken; anything less than all of it is kept and drained next.
        fn put_chunk(&mut self, cx: &mut Context<'_>, payload: &[u8]) -> Poll<io::Result<()>> {
            let mut chunk = Vec::with_capacity(4 + payload.len());
            chunk.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            chunk.extend_from_slice(payload);
            match Pin::new(&mut self.io).poll_write(cx, &chunk) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    if n < chunk.len() {
                        self.pending = chunk;
                        self.pending_off = n;
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    impl<P: AsyncRead + AsyncWrite + Unpin> AsyncRead for Framed<P> {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            loop {
                match &mut this.rd {
                    ReadState::Eof => return Poll::Ready(Ok(())),
                    ReadState::Header { buf, got } => {
                        let mut rb = ReadBuf::new(&mut buf[*got..]);
                        match Pin::new(&mut this.io).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) if is_gone(&e) => this.rd = ReadState::Eof,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    this.rd = ReadState::Eof;
                                    continue;
                                }
                                *got += n;
                                if *got == 4 {
                                    let len = u32::from_le_bytes(*buf) as usize;
                                    this.rd = if len == 0 { ReadState::Eof } else { ReadState::Body { left: len } };
                                }
                            }
                        }
                    }
                    ReadState::Body { left } => {
                        if out.remaining() == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        let want = (*left).min(out.remaining());
                        let dst = out.initialize_unfilled_to(want);
                        let mut rb = ReadBuf::new(dst);
                        match Pin::new(&mut this.io).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) if is_gone(&e) => {
                                this.rd = ReadState::Eof;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    this.rd = ReadState::Eof;
                                    return Poll::Ready(Ok(()));
                                }
                                out.advance(n);
                                *left -= n;
                                if *left == 0 {
                                    this.rd = ReadState::Header { buf: [0; 4], got: 0 };
                                }
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                }
            }
        }
    }

    impl<P: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Framed<P> {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.write_shut {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            match this.drain_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let n = buf.len().min(MAX_CHUNK);
            match this.put_chunk(cx, &buf[..n]) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            match this.drain_pending(cx) {
                Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(cx),
                other => other,
            }
        }

        /// The write-side EOF: a zero-length chunk. The pipe stays open, so the
        /// far end can go on writing and this end on reading.
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if !this.write_shut {
                match this.drain_pending(cx) {
                    Poll::Ready(Ok(())) => {}
                    other => return other,
                }
                match this.put_chunk(cx, &[]) {
                    Poll::Ready(Ok(())) => this.write_shut = true,
                    other => return other,
                }
            }
            match this.drain_pending(cx) {
                Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(cx),
                other => other,
            }
        }
    }


    #[cfg(test)]
    mod tests {
        use super::Framed;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        /// A pipe that takes a few bytes at a time splits chunks and headers
        /// anywhere; every byte still arrives once, in order, and the
        /// half-close still reads as EOF after them.
        #[tokio::test]
        async fn chunks_survive_a_pipe_that_takes_a_few_bytes_at_a_time() {
            let (x, y) = tokio::io::duplex(7);
            let (mut a, mut b) = (Framed::new(x), Framed::new(y));
            let data: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
            let send = data.clone();
            let w = tokio::spawn(async move {
                for piece in send.chunks(70_001) {
                    a.write_all(piece).await.unwrap();
                }
                a.shutdown().await.unwrap();
                let mut back = Vec::new();
                a.read_to_end(&mut back).await.unwrap();
                back
            });
            let mut got = Vec::new();
            b.read_to_end(&mut got).await.unwrap();
            assert!(got == data, "{} bytes back of {}", got.len(), data.len());
            b.write_all(b"after the half-close").await.unwrap();
            b.shutdown().await.unwrap();
            assert_eq!(w.await.unwrap(), b"after the half-close");
        }

        /// The far end closing outright (no EOF chunk) is EOF too, and a
        /// write after this end's shutdown is refused like a socket's.
        #[tokio::test]
        async fn a_closed_pipe_is_eof_and_a_write_after_shutdown_fails() {
            let (x, y) = tokio::io::duplex(64);
            let (mut a, b) = (Framed::new(x), Framed::new(y));
            drop(b);
            let mut got = Vec::new();
            a.read_to_end(&mut got).await.unwrap();
            assert!(got.is_empty());
            let (x, _y) = tokio::io::duplex(64);
            let mut c = Framed::new(x);
            c.shutdown().await.unwrap();
            assert!(c.write_all(b"x").await.is_err());
        }
    }
}

// ------------------------------------------------------------------- unix --
#[cfg(unix)]
mod imp {
    use super::{Access, Peer};
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};
    use std::path::Path;
    use tokio::net::{UnixListener, UnixStream};

    pub type Stream = UnixStream;
    pub type Probe = OwnedFd;

    pub async fn connect(path: &Path, _peer: Peer) -> io::Result<Stream> {
        UnixStream::connect(path).await
    }

    pub async fn pair() -> io::Result<(Stream, Stream)> {
        UnixStream::pair()
    }

    pub fn hangup_probe(s: &Stream) -> Option<Probe> {
        s.as_fd().try_clone_to_owned().ok()
    }

    /// Dropping a unix socket closes its descriptor in the drop itself, so the
    /// far end is already closed when this is reached: no event to wait for.
    #[cfg(test)]
    pub async fn far_end_closed(_s: &mut Stream) {}

    /// A full close (the process exited or was killed, so the kernel closed
    /// its descriptor) shuts BOTH directions, which `poll` reports as
    /// `POLLHUP`. A half-close leaves our send side open. Asking only about
    /// writability keeps the two apart on Linux and on the BSDs (where a
    /// read-side EOF alone would also raise `POLLHUP`).
    pub fn peer_hung_up(fd: &Probe) -> bool {
        let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
        // SAFETY: one valid pollfd, zero timeout, the descriptor is owned by
        // the probe for the duration of the call.
        let r = unsafe { libc::poll(&mut p, 1, 0) };
        r > 0 && (p.revents & (libc::POLLHUP | libc::POLLERR)) != 0
    }

    pub struct Listener(UnixListener);

    pub fn bind(path: &Path, access: Access) -> io::Result<Listener> {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::remove_file(path); // a stale leftover
        let l = UnixListener::bind(path)?;
        let mode = match access {
            Access::Owner => 0o600,
            Access::AnyLocalUser => 0o666,
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        Ok(Listener(l))
    }

    impl Listener {
        pub async fn accept(&mut self) -> io::Result<Stream> {
            self.0.accept().await.map(|(s, _)| s)
        }
    }
}

// ---------------------------------------------------------------- windows --
#[cfg(windows)]
mod imp {
    use super::{Access, Peer};
    use std::io;
    use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
    use std::path::Path;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};

    /// The pipe name for a control path: the path is only a key here (a named
    /// pipe lives in the pipe namespace, not the file system), hashed so two
    /// config directories never share a pipe. Pure.
    pub fn pipe_name(path: &Path) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in path.to_string_lossy().as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!(r"\\.\pipe\tunlion-{h:016x}")
    }

    // ------------------------------------------------------------ framing --

    /// Either end of a pipe.
    pub enum Pipe {
        Client(NamedPipeClient),
        Server(NamedPipeServer),
    }

    impl Pipe {
        pub fn handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
            match self {
                Pipe::Client(c) => c.as_handle(),
                Pipe::Server(s) => s.as_handle(),
            }
        }
    }

    impl AsyncRead for Pipe {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Pipe::Client(c) => Pin::new(c).poll_read(cx, buf),
                Pipe::Server(s) => Pin::new(s).poll_read(cx, buf),
            }
        }
    }

    impl AsyncWrite for Pipe {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            match self.get_mut() {
                Pipe::Client(c) => Pin::new(c).poll_write(cx, buf),
                Pipe::Server(s) => Pin::new(s).poll_write(cx, buf),
            }
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Pipe::Client(c) => Pin::new(c).poll_flush(cx),
                Pipe::Server(s) => Pin::new(s).poll_flush(cx),
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Pipe::Client(c) => Pin::new(c).poll_shutdown(cx),
                Pipe::Server(s) => Pin::new(s).poll_shutdown(cx),
            }
        }
    }

    use super::framed::Framed;

    pub type Stream = Framed<Pipe>;
    pub type Probe = OwnedHandle;

    // ----------------------------------------------------------- security --

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A SID as its string form (`S-1-5-21-...`).
    pub fn sid_string(sid: PSID) -> io::Result<String> {
        let mut out: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is a valid SID for the call; `out` receives a
        // LocalAlloc'd string freed below.
        if unsafe { ConvertSidToStringSidW(sid, &mut out) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `out` is a NUL-terminated wide string from the call above.
        let s = unsafe {
            let mut len = 0;
            while *out.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(out, len))
        };
        // SAFETY: allocated by ConvertSidToStringSidW with LocalAlloc.
        unsafe { LocalFree(out as _) };
        Ok(s)
    }

    /// This process's user, as a SID string.
    pub fn current_user_sid() -> io::Result<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo-handle of this process; `token` is closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            let mut len = 0u32;
            // SAFETY: a size query; the buffer is null with length 0.
            unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
            // u64 words keep the TOKEN_USER the call writes aligned.
            let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
            // SAFETY: `buf` holds at least `len` bytes.
            if unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the call filled `buf` with a TOKEN_USER whose SID points
            // into `buf`, which lives across the conversion.
            let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
            sid_string(user.User.Sid)
        })();
        // SAFETY: opened above.
        unsafe { CloseHandle(token) };
        result
    }

    /// The pipe's security descriptor in SDDL: owned by this user, with a
    /// protected DACL (nothing inherited) that grants this user full access
    /// and, for the read socket, read and write to authenticated users. No
    /// other ACE: the default pipe DACL also lets Everyone and anonymous read,
    /// which the control channel must not. Pure.
    pub fn sddl_for(user_sid: &str, access: Access) -> String {
        match access {
            Access::Owner => format!("O:{user_sid}D:P(A;;GA;;;{user_sid})"),
            Access::AnyLocalUser => format!("O:{user_sid}D:P(A;;GA;;;{user_sid})(A;;GRGW;;;AU)"),
        }
    }

    /// A self-relative security descriptor, freed on drop.
    pub struct Descriptor(PSECURITY_DESCRIPTOR);
    // SAFETY: an immutable self-relative descriptor; only read by the kernel.
    unsafe impl Send for Descriptor {}
    // SAFETY: as above.
    unsafe impl Sync for Descriptor {}

    impl Descriptor {
        pub fn from_sddl(sddl: &str) -> io::Result<Self> {
            let w = wide(sddl);
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: `w` is NUL-terminated; `sd` receives a LocalAlloc'd
            // descriptor owned by the returned value.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Descriptor(sd))
        }

        fn attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.0,
                bInheritHandle: 0,
            }
        }
    }

    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.0 as _) };
        }
    }

    /// The owner of the kernel object behind `h`, as a SID string.
    pub fn owner_of(h: std::os::windows::io::BorrowedHandle<'_>) -> io::Result<String> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a live handle; `owner` points into `sd`, freed below.
        let rc = unsafe {
            GetSecurityInfo(
                h.as_raw_handle() as HANDLE,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let s = sid_string(owner);
        // SAFETY: allocated by GetSecurityInfo.
        unsafe { LocalFree(sd as _) };
        s
    }

    // ------------------------------------------------------------ connect --

    pub async fn connect(path: &Path, peer: Peer) -> io::Result<Stream> {
        use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
        // The server may identify this client but never act as it.
        let c = ClientOptions::new().security_qos_flags(SECURITY_IDENTIFICATION).open(pipe_name(path))?;
        if peer == Peer::SameUser {
            let me = current_user_sid()?;
            let owner = owner_of(c.as_handle())?;
            if owner != me {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("the control pipe for {} is owned by {owner}, not this user ({me})", path.display()),
                ));
            }
        }
        Ok(Framed::new(Pipe::Client(c)))
    }

    /// A connected pair on a fresh, uniquely named pipe that only this user
    /// can open.
    pub async fn pair() -> io::Result<(Stream, Stream)> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!(
            r"\\.\pipe\tunlion-pair-{}-{}-{nanos:x}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let sd = Descriptor::from_sddl(&sddl_for(&current_user_sid()?, Access::Owner))?;
        let server = create(&name, &sd, true)?;
        let client = ClientOptions::new().open(&name)?;
        server.connect().await?;
        Ok((Framed::new(Pipe::Client(client)), Framed::new(Pipe::Server(server))))
    }

    fn create(name: &str, sd: &Descriptor, first: bool) -> io::Result<NamedPipeServer> {
        let mut attrs = sd.attributes();
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first).reject_remote_clients(true);
        // SAFETY: `attrs` and the descriptor it points to outlive the call,
        // which copies the descriptor into the pipe object.
        unsafe { opts.create_with_security_attributes_raw(name, (&mut attrs as *mut SECURITY_ATTRIBUTES).cast()) }
    }

    // ------------------------------------------------------------- hangup --

    pub fn hangup_probe(s: &Stream) -> Option<Probe> {
        s.get_ref().handle().try_clone_to_owned().ok()
    }

    /// Dropping a tokio pipe end does not close its handle in the drop: mio
    /// cancels the end's pending overlapped read, and the handle is closed
    /// when that cancellation completes on the reactor. The kernel then fails
    /// THIS end's own pending read with ERROR_BROKEN_PIPE, so reading the raw
    /// pipe (under the framing, which stops at the EOF chunk) to its end is
    /// the event: it resolves exactly when the far handle is closed, and it
    /// drains whatever was still in transit.
    #[cfg(test)]
    pub async fn far_end_closed(s: &mut Stream) {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 4096];
        while let Ok(n) = s.get_mut().read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    }

    /// Peeking a pipe whose far end closed its handle fails with
    /// ERROR_BROKEN_PIPE (or not-connected / being-closed). A half-close is a
    /// zero-length chunk, which leaves the pipe open, so it is not a hangup.
    pub fn peer_hung_up(h: &Probe) -> bool {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED};
        use windows_sys::Win32::System::Pipes::PeekNamedPipe;
        let mut avail = 0u32;
        // SAFETY: a live duplicated pipe handle; no buffer is read.
        let ok = unsafe {
            PeekNamedPipe(
                h.as_raw_handle() as HANDLE,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut avail,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            return false;
        }
        // SAFETY: reads this thread's last error, set by the call above.
        let e = unsafe { GetLastError() };
        matches!(e, ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA)
    }

    // ----------------------------------------------------------- listener --

    /// How many pipe instances wait for a client at once: the pipe's accept
    /// backlog. A client arriving while every instance is taken gets
    /// ERROR_PIPE_BUSY, as a unix connect to a full backlog is refused; each
    /// connected instance is replaced the moment it connects.
    const BACKLOG: usize = 8;

    pub struct Listener {
        rx: tokio::sync::mpsc::Receiver<io::Result<NamedPipeServer>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    pub fn bind(path: &Path, access: Access) -> io::Result<Listener> {
        let name = pipe_name(path);
        let sd = Descriptor::from_sddl(&sddl_for(&current_user_sid()?, access))?;
        // The first instance claims the name: if another process (another
        // account's, or a second daemon) already serves it, binding fails
        // here rather than joining its instances.
        let first = create(&name, &sd, true)?;
        let (tx, rx) = tokio::sync::mpsc::channel(BACKLOG);
        let task = tokio::spawn(async move {
            let mut waiting = tokio::task::JoinSet::new();
            let wait = |s: NamedPipeServer| async move {
                let r = s.connect().await;
                r.map(|()| s)
            };
            waiting.spawn(wait(first));
            for _ in 1..BACKLOG {
                match create(&name, &sd, false) {
                    Ok(s) => {
                        waiting.spawn(wait(s));
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        break;
                    }
                }
            }
            while let Some(done) = waiting.join_next().await {
                // Replace the instance at once, before handing it over.
                match create(&name, &sd, false) {
                    Ok(s) => {
                        waiting.spawn(wait(s));
                    }
                    Err(e) => {
                        if tx.send(Err(e)).await.is_err() {
                            return;
                        }
                    }
                }
                let got = match done {
                    Ok(r) => r,
                    Err(e) => Err(io::Error::other(e)),
                };
                if tx.send(got).await.is_err() {
                    return;
                }
            }
        });
        Ok(Listener { rx, task })
    }

    impl Listener {
        pub async fn accept(&mut self) -> io::Result<Stream> {
            match self.rx.recv().await {
                Some(Ok(s)) => Ok(Framed::new(Pipe::Server(s))),
                Some(Err(e)) => Err(e),
                None => Err(io::Error::other("the control pipe listener stopped")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Bytes go both ways, and a half-close is an EOF to the reader while the
    /// other direction keeps working: what a one-shot client depends on.
    #[tokio::test]
    async fn a_half_close_is_eof_one_way_and_the_other_way_still_works() {
        let (mut a, mut b) = ControlStream::pair().await.unwrap();
        a.write_all(b"request\n").await.unwrap();
        a.shutdown().await.unwrap();
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"request\n");
        b.write_all(b"reply").await.unwrap();
        drop(b);
        let mut back = Vec::new();
        a.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"reply");
    }

    /// More than one chunk's worth of bytes arrives whole and in order.
    #[tokio::test]
    async fn a_large_write_arrives_whole() {
        let (mut a, mut b) = ControlStream::pair().await.unwrap();
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let send = data.clone();
        let w = tokio::spawn(async move {
            a.write_all(&send).await.unwrap();
            a.shutdown().await.unwrap();
            a
        });
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), data.len());
        assert!(got == data);
        drop(w.await.unwrap());
    }

    /// A closed client is a hangup; a half-close (stdin EOF) is not.
    #[tokio::test]
    async fn a_closed_peer_is_a_hangup_and_a_half_close_is_not() {
        let (mut ours, mut theirs) = ControlStream::pair().await.unwrap();
        let probe = ours.hangup_probe().expect("probe");
        assert!(!probe.peer_hung_up(), "a live peer is not a hangup");
        theirs.shutdown().await.unwrap();
        assert!(!probe.peer_hung_up(), "a half-close is stdin EOF, not a hangup");
        drop(theirs);
        // Asked once, after the far end's close has completed (see
        // `far_end_closed`: at once on unix, on the reactor on Windows).
        ours.far_end_closed().await;
        assert!(probe.peer_hung_up(), "a closed peer is a hangup");
        drop(ours);
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("tlt-{tag}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir.join("c.sock")
    }

    /// A listener accepts a client that connects by the same path, and a
    /// client finds nothing at a path nobody serves.
    #[tokio::test]
    async fn a_client_reaches_the_listener_by_path() {
        let p = scratch("bind");
        let mut l = ControlListener::bind(&p, Access::Owner).unwrap();
        let srv = tokio::spawn(async move {
            let mut s = l.accept().await.unwrap();
            let mut line = [0u8; 5];
            s.read_exact(&mut line).await.unwrap();
            s.write_all(b"pong\n").await.unwrap();
            s.flush().await.unwrap();
            line
        });
        let mut c = ControlStream::connect(&p).await.unwrap();
        c.write_all(b"ping\n").await.unwrap();
        let mut back = [0u8; 5];
        c.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"pong\n");
        assert_eq!(&srv.await.unwrap(), b"ping\n");
        assert!(ControlStream::connect(&scratch("nobody")).await.is_err());
    }

    /// Several clients at once are all served (the pipe keeps a backlog).
    #[tokio::test]
    async fn concurrent_clients_are_all_accepted() {
        let p = scratch("many");
        let mut l = ControlListener::bind(&p, Access::Owner).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok(mut s) = l.accept().await else { return };
                tokio::spawn(async move {
                    let mut b = [0u8; 1];
                    if s.read_exact(&mut b).await.is_ok() {
                        let _ = s.write_all(&b).await;
                    }
                });
            }
        });
        let mut joins = Vec::new();
        for i in 0..6u8 {
            let p = p.clone();
            joins.push(tokio::spawn(async move {
                let mut c = ControlStream::connect(&p).await.unwrap();
                c.write_all(&[i]).await.unwrap();
                let mut b = [0u8; 1];
                c.read_exact(&mut b).await.unwrap();
                b[0]
            }));
        }
        for (i, j) in joins.into_iter().enumerate() {
            assert_eq!(j.await.unwrap(), i as u8);
        }
    }

    /// The control pipe is this user's alone: owned by this user, with a
    /// protected DACL whose only entry grants this user. The default pipe DACL
    /// (which lets Everyone and anonymous read) must not be what is served.
    #[cfg(windows)]
    #[tokio::test]
    async fn the_control_pipe_admits_only_its_owner() {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows_sys::Win32::Security::{
            GetAce, ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        };
        let p = scratch("dacl");
        let _l = ControlListener::bind(&p, Access::Owner).unwrap();
        let c = ControlStream::connect(&p).await.unwrap();
        let me = imp::current_user_sid().unwrap();
        let h = match &c.inner {
            Stream::Platform(inner) => inner.get_ref().handle(),
            #[cfg(feature = "sim")]
            Stream::InMemory(_) => panic!("a connected client must be a platform pipe"),
        };
        assert_eq!(imp::owner_of(h).unwrap(), me, "the pipe is owned by this user");
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a live handle; `dacl` points into `sd`, freed below.
        let rc = unsafe {
            GetSecurityInfo(
                h.as_raw_handle() as HANDLE,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, 0, "GetSecurityInfo");
        assert!(!dacl.is_null(), "a NULL DACL admits everyone");
        // SAFETY: a valid ACL from GetSecurityInfo.
        let count = unsafe { (*dacl).AceCount };
        let mut sids = Vec::new();
        for i in 0..count as u32 {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: index below AceCount.
            assert_ne!(unsafe { GetAce(dacl, i, &mut ace) }, 0);
            // SAFETY: an access-allowed ACE (the only kind the SDDL makes);
            // its SID starts at SidStart.
            let sid = unsafe { &(*(ace as *const ACCESS_ALLOWED_ACE)).SidStart as *const u32 as PSID };
            sids.push(imp::sid_string(sid).unwrap());
        }
        // SAFETY: allocated by GetSecurityInfo.
        unsafe { LocalFree(sd as _) };
        assert_eq!(sids, vec![me], "the DACL grants this user and nobody else");
    }
}
