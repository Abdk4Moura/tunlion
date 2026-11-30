//! CLI shim over `filament_peerloop::fs_at`, plus small platform pieces: a
//! file's device and inode (daemon_version), who owns the other end of a
//! loopback connection, and an owner-only file to hand a sign-in link to the
//! browser (the dashboard).
//!
//! The directory-relative metadata/read primitives moved with the mount server
//! (`git mv`), so the security-reviewed implementation has one home. The CLI's
//! `platform::fs_at` name still resolves for its own mode setters.
#![allow(unused_imports)]

pub use filament_peerloop::fs_at::*;

/// The (device, inode) pair naming the file at `path`, following symlinks.
/// Two paths name the same file exactly when these match; a file replaced by
/// a rename gets a new inode even when its size and times look the same.
/// On Windows the pair is (volume serial number, file index), which NTFS and
/// ReFS keep per file the same way. None where the platform has neither or
/// the file cannot be read.
#[cfg(unix)]
pub fn file_dev_ino(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino()))
}

#[cfg(windows)]
pub fn file_dev_ino(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    // std opens with read, write and delete sharing, so this never blocks a
    // writer's rename over the file.
    let f = std::fs::File::open(path).ok()?;
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value of this
    // plain C struct, and the call only writes into it.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open for the lifetime of `f`, and `info` is a
    // valid out pointer.
    if unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } == 0 {
        return None;
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Some((u64::from(info.dwVolumeSerialNumber), index))
}

#[cfg(not(any(unix, windows)))]
pub fn file_dev_ino(_path: &std::path::Path) -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod file_identity_tests {
    use super::file_dev_ino;

    /// A write that replaces the file (temp file, then rename over it, as
    /// every store writer does) is a new identity; an untouched file keeps
    /// its identity across reads. On every platform CI runs.
    #[test]
    fn a_replacing_write_changes_the_identity_and_none_keeps_it() {
        let dir = std::env::temp_dir().join(format!("tl-file-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("store.json");
        std::fs::write(&p, b"[1]").unwrap();
        let first = file_dev_ino(&p);
        assert!(cfg!(not(any(unix, windows))) || first.is_some(), "no identity on a supported platform");
        assert_eq!(file_dev_ino(&p), first, "an unchanged file keeps its identity");
        let tmp = dir.join("store.json.tmp");
        std::fs::write(&tmp, b"[2]").unwrap();
        std::fs::rename(&tmp, &p).unwrap();
        let second = file_dev_ino(&p);
        if first.is_some() {
            assert_ne!(second, first, "a same-size replacing write must be a new identity");
        }
        assert!(file_dev_ino(&dir.join("missing")).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

use std::net::{SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};

// ------------------------------------------------- the loopback peer's user --

/// Does a TCP connection from `peer` to our loopback listener at `local`
/// belong to a process of THIS user? `Some(true)` / `Some(false)` when the
/// platform can tell, `None` when it cannot.
///
/// - Linux answers per connection from `/proc/net/tcp`
///   (`platform::loopback_peer_uid`); this returns None there.
/// - macOS has no such table, and `getpeereid` / `LOCAL_PEERCRED` work on
///   unix-domain sockets only, not TCP. It asks `lsof` for THIS user's TCP
///   sockets: a non-root `lsof -u <uid>` lists only ours, and the client end
///   of the connection is listed exactly when one of our processes owns it.
/// - Windows: `GetExtendedTcpTable` names the process that owns the client
///   end, and that process's token names its user, compared with ours.
///
/// macOS spawns, so callers use this once per sign-in, not per request.
#[cfg(target_os = "macos")]
pub fn loopback_peer_is_this_user(peer: SocketAddr, local: SocketAddr) -> Option<bool> {
    let out = super::command("/usr/sbin/lsof")
        .args(["-nP", "-a", "-u", &current_uid().to_string(), "-iTCP", "-sTCP:ESTABLISHED", "-Fn"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    // lsof exits 1 when nothing matched; its output is still the answer.
    Some(lsof_lists_connection(&String::from_utf8_lossy(&out.stdout), peer, local))
}

#[cfg(windows)]
pub fn loopback_peer_is_this_user(peer: SocketAddr, local: SocketAddr) -> Option<bool> {
    let (SocketAddr::V4(peer), SocketAddr::V4(local)) = (peer, local) else { return None };
    let rows = win::tcp_rows()?;
    let owner = match owner_pid_of(&rows, peer, local) {
        None => PeerOwner::NoRow,
        Some(pid) => win::owner_of_pid(pid),
    };
    peer_verdict(&owner, &win::my_sid()?)
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn loopback_peer_is_this_user(_peer: SocketAddr, _local: SocketAddr) -> Option<bool> {
    None
}

/// Whether `lsof -Fn` output names the client end of `peer -> local`: a
/// line `n<peer>-><local>`. Our own server end reads `n<local>-><peer>` and
/// does not count. Pure, so the decision is tested everywhere.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub fn lsof_lists_connection(lsof_fn: &str, peer: SocketAddr, local: SocketAddr) -> bool {
    let want = format!("n{peer}->{local}");
    lsof_fn.lines().any(|l| l.trim_end() == want)
}

/// One row of the system's TCP table: the socket's local and remote ends,
/// and the process that owns it.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpRow {
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub pid: u32,
}

/// The pid owning the CLIENT end of `peer -> local`: the row whose local end
/// is the peer and whose remote end is our listener. Our own accepted socket
/// is the mirror row and does not match. Pure.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub fn owner_pid_of(rows: &[TcpRow], peer: SocketAddrV4, local: SocketAddrV4) -> Option<u32> {
    rows.iter().find(|r| r.local == peer && r.remote == local).map(|r| r.pid)
}

/// What could be learned about the client end's owner.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerOwner {
    /// No row names the connection (it closed, or the table could not see it).
    NoRow,
    /// The owning process cannot be opened: another user's, to a non-admin.
    Denied,
    /// Something else failed; nothing can be said.
    Unknown,
    /// The owning process's user, as its SID's bytes.
    Sid(Vec<u8>),
}

/// The decision, given the owner and our own SID's bytes. Byte-equal SIDs are
/// the same SID (what `EqualSid` compares). Pure, tested with mock SIDs.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub fn peer_verdict(owner: &PeerOwner, me: &[u8]) -> Option<bool> {
    match owner {
        PeerOwner::Sid(s) => Some(s.as_slice() == me),
        PeerOwner::Denied => Some(false),
        PeerOwner::NoRow | PeerOwner::Unknown => None,
    }
}

#[cfg(windows)]
mod win {
    use super::{PeerOwner, TcpRow};
    use std::net::{Ipv4Addr, SocketAddrV4};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS};
    use windows_sys::Win32::Security::{GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

    const AF_INET: u32 = 2;

    /// Every IPv4 TCP connection on the machine, with its owning pid.
    pub(super) fn tcp_rows() -> Option<Vec<TcpRow>> {
        let mut size: u32 = 0;
        let mut buf: Vec<u64> = Vec::new();
        for _ in 0..4 {
            let r = unsafe {
                GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
            };
            if r == NO_ERROR && !buf.is_empty() {
                let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                let n = unsafe { (*table).dwNumEntries } as usize;
                let first = unsafe { std::ptr::addr_of!((*table).table) } as *const MIB_TCPROW_OWNER_PID;
                let rows = unsafe { std::slice::from_raw_parts(first, n) };
                let end = |addr: u32, port: u32| SocketAddrV4::new(Ipv4Addr::from(addr.to_ne_bytes()), u16::from_be(port as u16));
                return Some(
                    rows.iter()
                        .map(|r| TcpRow { local: end(r.dwLocalAddr, r.dwLocalPort), remote: end(r.dwRemoteAddr, r.dwRemotePort), pid: r.dwOwningPid })
                        .collect(),
                );
            }
            if r != ERROR_INSUFFICIENT_BUFFER && !(r == NO_ERROR && buf.is_empty()) {
                return None;
            }
            // Room for what it asked for, and a little for connections made since.
            buf = vec![0u64; (size as usize + 1024) / 8 + 1];
            size = (buf.len() * 8) as u32;
        }
        None
    }

    /// The user SID bytes of a process's token.
    fn token_sid(process: HANDLE) -> Result<Vec<u8>, bool> {
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(unsafe { GetLastError() } == ERROR_ACCESS_DENIED);
        }
        let mut len: u32 = 0;
        unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
        let mut buf = vec![0u64; len as usize / 8 + 1];
        let ok = unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut len) };
        let out = if ok == 0 {
            Err(false)
        } else {
            let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
            let sid = user.User.Sid;
            let n = unsafe { GetLengthSid(sid) } as usize;
            Ok(unsafe { std::slice::from_raw_parts(sid as *const u8, n) }.to_vec())
        };
        unsafe { CloseHandle(token) };
        out
    }

    pub(super) fn my_sid() -> Option<Vec<u8>> {
        token_sid(unsafe { GetCurrentProcess() }).ok()
    }

    pub(super) fn owner_of_pid(pid: u32) -> PeerOwner {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return if unsafe { GetLastError() } == ERROR_ACCESS_DENIED { PeerOwner::Denied } else { PeerOwner::Unknown };
        }
        let r = token_sid(h);
        unsafe { CloseHandle(h) };
        match r {
            Ok(sid) => PeerOwner::Sid(sid),
            Err(true) => PeerOwner::Denied,
            Err(false) => PeerOwner::Unknown,
        }
    }
}

// ----------------------------------------------- the owner-only link file --

/// Where sign-in link files go: a per-user directory nobody else can enter.
/// Unix: `$XDG_RUNTIME_DIR/tunlion-links` when there is one (0700 by spec),
/// else the user's cache dir (`~/.cache/tunlion/links`,
/// `~/Library/Caches/tunlion/links`). Windows: the profile's temp dir.
pub fn link_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        Some(std::env::temp_dir().join("tunlion-links"))
    }
    #[cfg(unix)]
    {
        if let Some(r) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(r).join("tunlion-links"));
        }
        directories::BaseDirs::new().map(|b| b.cache_dir().join("tunlion").join("links"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Write `contents` to `dir/name`, readable by this user only (0600; on
/// Windows an owner-only ACL), in a directory only this user can enter
/// (0700, created if missing; on Windows an owner-only ACL). A directory
/// that exists with looser rights is tightened when it is ours, and refused
/// when it is not.
pub fn write_private_link(dir: &Path, name: &str, contents: &str) -> std::io::Result<PathBuf> {
    super::create_private_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let m = std::fs::symlink_metadata(dir)?;
        if !m.is_dir() || m.uid() != current_uid() {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("{} is not a directory of this user", dir.display())));
        }
        if m.mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(windows)]
    {
        super::SecretFile::restrict(dir)?;
    }
    let path = dir.join(name);
    super::SecretFile::write_str(&path, contents)?;
    Ok(path)
}

#[cfg(test)]
mod peer_tests {
    use super::*;

    #[test]
    fn only_the_client_end_of_this_connection_counts() {
        let peer: SocketAddr = "127.0.0.1:53021".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:7420".parse().unwrap();
        // Our server's end of the same connection, and an unrelated socket.
        let ours_only = "p501\nf12\nn127.0.0.1:7420->127.0.0.1:53021\np777\nf3\nn127.0.0.1:60000->1.2.3.4:443\n";
        assert!(!lsof_lists_connection(ours_only, peer, local));
        // A process of this user holds the client end: same user.
        let browser = format!("{ours_only}p888\nf40\nn127.0.0.1:53021->127.0.0.1:7420\n");
        assert!(lsof_lists_connection(&browser, peer, local));
        // Another port, or a prefix of the right one, is not it.
        assert!(!lsof_lists_connection("n127.0.0.1:5302->127.0.0.1:7420\n", peer, local));
        assert!(!lsof_lists_connection("n127.0.0.1:53021->127.0.0.1:74201\n", peer, local));
        assert!(!lsof_lists_connection("", peer, local));
    }

    #[test]
    fn the_client_row_names_the_owner_and_the_mirror_row_does_not() {
        let peer: SocketAddrV4 = "127.0.0.1:53021".parse().unwrap();
        let local: SocketAddrV4 = "127.0.0.1:7420".parse().unwrap();
        let server = TcpRow { local, remote: peer, pid: 100 };
        let other = TcpRow { local: "127.0.0.1:60000".parse().unwrap(), remote: local, pid: 300 };
        assert_eq!(owner_pid_of(&[server, other], peer, local), None);
        let client = TcpRow { local: peer, remote: local, pid: 200 };
        assert_eq!(owner_pid_of(&[server, other, client], peer, local), Some(200));
    }

    /// Mock SIDs: the same user is accepted, another user and an owner we
    /// may not open are refused, and what cannot be learned decides nothing.
    #[test]
    fn the_verdict_compares_the_owners_sid_with_ours() {
        let me = vec![1u8, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0xaa, 0xbb];
        let other = vec![1u8, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0xaa, 0xbc];
        assert_eq!(peer_verdict(&PeerOwner::Sid(me.clone()), &me), Some(true));
        assert_eq!(peer_verdict(&PeerOwner::Sid(other), &me), Some(false));
        assert_eq!(peer_verdict(&PeerOwner::Sid(me[..me.len() - 1].to_vec()), &me), Some(false));
        assert_eq!(peer_verdict(&PeerOwner::Denied, &me), Some(false));
        assert_eq!(peer_verdict(&PeerOwner::NoRow, &me), None);
        assert_eq!(peer_verdict(&PeerOwner::Unknown, &me), None);
    }

    /// A connection this very process makes to itself is this user's.
    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn a_same_user_connection_is_accepted() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(local).unwrap();
        let (_server_end, peer) = listener.accept().unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        assert_eq!(loopback_peer_is_this_user(peer, local), Some(true));
    }

    #[test]
    fn a_link_file_is_owner_only_in_an_owner_only_dir() {
        let base = std::env::temp_dir().join(format!("tl-linkfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("links");
        let p = write_private_link(&dir, "x.html", "hello").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
            // A directory of ours left loose is tightened.
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            write_private_link(&dir, "y.html", "again").unwrap();
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
