//! The Windows half of the overlay service: the pipe, the account checks,
//! the SCM query, and the Wintun session the service owns. Both ends: the
//! service (`serve`, run by the SCM as SYSTEM) and the user daemon's client
//! (`attach`, `request`).

use super::*;
use crate::l3::tun::helper::{one_line, parse, validate, Host, Refused, Request};
use anyhow::{anyhow, bail, Context, Result};
use std::ffi::c_void;
use std::net::IpAddr;
use std::os::windows::io::AsRawHandle;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// How long a connection may sit before `open`; after it the session is the
/// daemon's for as long as the overlay is up.
const OPEN_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);
/// Packets queued per direction before the sender waits.
const PACKET_QUEUE: usize = 1024;
/// Control lines queued per direction: a client that does not read its
/// replies stalls only its own session.
const CONTROL_QUEUE: usize = 64;
/// Refusals a session writes to the log; later ones are only counted.
const LOGGED_REFUSALS: u32 = 16;
/// Bytes the service writes to its log in one run.
const LOG_BUDGET: u64 = 4 << 20;

/// One line to the service's log, within [`LOG_BUDGET`].
fn note(msg: &str) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LOGGED: AtomicU64 = AtomicU64::new(0);
    let n = msg.len() as u64 + 1;
    let before = LOGGED.fetch_add(n, Ordering::Relaxed);
    if before + n <= LOG_BUDGET {
        eprintln!("{msg}");
    } else if before <= LOG_BUDGET {
        eprintln!("the log budget is spent; later lines are dropped until the service restarts");
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn from_wide(p: *const u16) -> String {
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// The user SID of a token, as `S-1-...`.
unsafe fn token_sid(tok: HANDLE) -> Option<String> {
    let mut len = 0u32;
    GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut len);
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    if GetTokenInformation(tok, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) == 0 {
        return None;
    }
    let user = &*(buf.as_ptr() as *const TOKEN_USER);
    let mut s: *mut u16 = std::ptr::null_mut();
    if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
        return None;
    }
    let out = from_wide(s);
    LocalFree(s.cast());
    Some(out)
}

/// The owner SID of the object behind `handle` (a pipe), as `S-1-...`.
fn pipe_owner_sid(handle: HANDLE) -> Option<String> {
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
    unsafe {
        let mut owner: *mut c_void = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();
        let rc = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 || owner.is_null() {
            return None;
        }
        let mut s: *mut u16 = std::ptr::null_mut();
        let out = (ConvertSidToStringSidW(owner, &mut s) != 0).then(|| from_wide(s));
        if !s.is_null() {
            LocalFree(s.cast());
        }
        LocalFree(sd);
        out
    }
}

/// The SID of the client of pipe `pipe`, read from its own token by
/// impersonating it (identification level is enough) on this thread, then
/// reverting. Call on a thread of its own (the blocking pool), after a read.
fn impersonated_sid(pipe: HANDLE) -> Option<String> {
    use windows_sys::Win32::Security::RevertToSelf;
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    unsafe {
        if ImpersonateNamedPipeClient(pipe) == 0 {
            return None;
        }
        let mut tok: HANDLE = std::ptr::null_mut();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut tok);
        if RevertToSelf() == 0 {
            // Never go on running as the client.
            std::process::abort();
        }
        if opened == 0 {
            return None;
        }
        let sid = token_sid(tok);
        CloseHandle(tok);
        sid
    }
}

/// Is `sid` a user account (not a group, alias, well-known or computer
/// account), as this machine resolves it?
pub fn sid_is_user(sid: &str) -> bool {
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{LookupAccountSidW, SidTypeUser, SID_NAME_USE};
    let w = wide(sid);
    unsafe {
        let mut psid: *mut c_void = std::ptr::null_mut();
        if ConvertStringSidToSidW(w.as_ptr(), &mut psid) == 0 {
            return false;
        }
        let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
        let (mut n, mut d) = (name.len() as u32, domain.len() as u32);
        let mut kind: SID_NAME_USE = 0;
        let ok = LookupAccountSidW(std::ptr::null(), psid, name.as_mut_ptr(), &mut n, domain.as_mut_ptr(), &mut d, &mut kind);
        LocalFree(psid);
        ok != 0 && kind == SidTypeUser
    }
}

/// This process's account SID.
pub fn current_user_sid() -> Option<String> {
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return None;
        }
        let sid = token_sid(tok);
        CloseHandle(tok);
        sid
    }
}

/// The installed service's command line, when it is installed: its
/// `ImagePath` in the SCM's registry key, which every account may read (the
/// SCM's own query is refused to a batch or service logon).
pub fn installed_image_path() -> Option<String> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RRF_NOEXPAND};
    let key = wide(&format!(r"SYSTEM\CurrentControlSet\Services\{SERVICE}"));
    let value = wide("ImagePath");
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
    unsafe {
        let mut len = 0u32;
        let rc = RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr(), flags, std::ptr::null_mut(), std::ptr::null_mut(), &mut len);
        if rc != 0 || len == 0 {
            return None;
        }
        let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
        let rc = RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr(), flags, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len);
        if rc != 0 {
            return None;
        }
        Some(from_wide(buf.as_ptr()))
    }
}

/// Is the overlay service installed for this account?
pub fn serves_this_user() -> bool {
    current_user_sid().is_some_and(|me| serves(installed_image_path().as_deref(), &me))
}

// ---- framing ---------------------------------------------------------------

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; FRAME_HEADER];
    r.read_exact(&mut h).await?;
    let (kind, len) = parse_header(h).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((kind, body))
}

async fn put_frame<W: AsyncWrite + Unpin>(w: &mut W, kind: u8, body: &[u8]) -> std::io::Result<()> {
    let h = frame_header(kind, body.len()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    w.write_all(&h).await?;
    w.write_all(body).await
}

/// One pipe's writer: control lines first, then packets, batched into
/// large writes and flushed when nothing more is queued.
async fn write_frames<W: AsyncWrite + Unpin>(
    w: W,
    mut ctrl: mpsc::Receiver<Vec<u8>>,
    mut pkts: mpsc::Receiver<Vec<u8>>,
) {
    let mut w = tokio::io::BufWriter::with_capacity(256 * 1024, w);
    loop {
        let first = tokio::select! {
            biased;
            c = ctrl.recv() => c.map(|c| (FRAME_CONTROL, c)),
            p = pkts.recv() => p.map(|p| (FRAME_PACKET, p)),
        };
        let Some((kind, body)) = first else { return };
        if put_frame(&mut w, kind, &body).await.is_err() {
            return;
        }
        loop {
            let next = match ctrl.try_recv() {
                Ok(c) => (FRAME_CONTROL, c),
                Err(_) => match pkts.try_recv() {
                    Ok(p) => (FRAME_PACKET, p),
                    Err(_) => break,
                },
            };
            if put_frame(&mut w, next.0, &next.1).await.is_err() {
                return;
            }
        }
        if w.flush().await.is_err() {
            return;
        }
    }
}

// ---- the service (SYSTEM) --------------------------------------------------

/// The pipe's security attributes for `owner` ([`pipe_sddl`]). Leaked: the
/// service keeps them for its whole life.
fn security_attributes(owner: &str) -> Result<usize> {
    let sddl = wide(&pipe_sddl(owner).map_err(|e| anyhow!(e))?);
    let mut sd: *mut c_void = std::ptr::null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
        bail!("build the pipe's security descriptor: {}", std::io::Error::last_os_error());
    }
    let sa = Box::new(SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    });
    Ok(Box::into_raw(sa) as usize)
}

fn pipe_instance(sa: usize, first: bool) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};
    let mut o = ServerOptions::new();
    o.first_pipe_instance(first).reject_remote_clients(true).pipe_mode(PipeMode::Byte);
    // SAFETY: `sa` is a leaked, valid SECURITY_ATTRIBUTES.
    unsafe { o.create_with_security_attributes_raw(PIPE, sa as *mut c_void) }
}

/// Serve `opts.owner` on [`PIPE`] until `stop` resolves; then end every
/// session (removing its adapter and names) and return. `ready` runs once
/// the pipe exists (the SCM's RUNNING).
pub async fn serve(opts: ServiceOptions, ready: impl FnOnce(), stop: impl std::future::Future<Output = ()>) -> Result<()> {
    if !crate::l3::tun::windows::process_is_elevated() {
        bail!("the overlay service must run as SYSTEM");
    }
    if !sid_is_user(&opts.owner) {
        bail!("{} is not a user account on this machine; the overlay service serves one user", opts.owner);
    }
    // Rules a service that did not get to clean up left (a crash, power loss).
    if let Err(e) = names(&opts.adapter, &[]) {
        note(&format!("could not remove leftover device-name rules: {e}"));
    }
    let sa = security_attributes(&opts.owner)?;
    // First instance: nobody else may already own this pipe name.
    let mut server = pipe_instance(sa, true).with_context(|| format!("create {PIPE} (is another copy running?)"))?;
    ready();
    note(&format!(
        "overlay service: serving {} on {PIPE}, adapter {}, allowlist {:?}, exit nodes {}",
        opts.owner,
        opts.adapter,
        opts.allow,
        if opts.exits { "allowed" } else { "not allowed" }
    ));
    let opts = Arc::new(opts);
    let slot = Arc::new(tokio::sync::Semaphore::new(1));
    let (end_tx, end_rx) = tokio::sync::watch::channel(false);
    let mut sessions = tokio::task::JoinSet::new();
    tokio::pin!(stop);
    loop {
        let connected = tokio::select! {
            () = &mut stop => None,
            c = server.connect() => Some(c),
        };
        let Some(c) = connected else { break };
        let next = pipe_instance(sa, false)?;
        let conn = std::mem::replace(&mut server, next);
        match c {
            Ok(()) => {
                sessions.spawn(session(conn, opts.clone(), slot.clone(), end_rx.clone()));
            }
            Err(e) => note(&format!("accept: {e}")),
        }
    }
    let _ = end_tx.send(true);
    while sessions.join_next().await.is_some() {}
    Ok(())
}

/// One connection's live adapter. Dropping it ends the session on the
/// machine: its names, then the adapter (Wintun deletes it with its
/// addresses and routes), whatever ended the connection, an unwind
/// included. Fail open: nothing of ours is left to capture traffic.
struct Live {
    name: String,
    index: u32,
    session: Arc<wintun::Session>,
    /// Kept so the adapter outlives the session's shutdown below.
    _adapter: Arc<wintun::Adapter>,
    reader: Option<std::thread::JoinHandle<()>>,
    addrs: Vec<IpAddr>,
    routes: Vec<Prefix>,
    dns: bool,
}

impl Drop for Live {
    fn drop(&mut self) {
        if self.dns {
            if let Err(e) = names(&self.name, &[]) {
                note(&format!("could not remove the device-name rules of {}: {e}", self.name));
            }
        }
        // The reader's receive_blocking returns once the session shuts
        // down; join it so no reference to the session outlives this.
        let _ = self.session.shutdown();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        note(&format!("session ended: {} removed", self.name));
    }
}

async fn session(
    pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    opts: Arc<ServiceOptions>,
    slot: Arc<tokio::sync::Semaphore>,
    mut end: tokio::sync::watch::Receiver<bool>,
) {
    let raw = pipe.as_raw_handle() as usize;
    let (mut rd, mut wr) = tokio::io::split(pipe);
    // One deadline for the whole time before `open`, however many frames.
    let deadline = tokio::time::Instant::now() + OPEN_WITHIN;
    // The client is identified from its token once it has written (a pipe
    // client can be impersonated only after a read).
    let Ok(Ok(first)) = tokio::time::timeout_at(deadline, read_frame(&mut rd)).await else { return };
    // SAFETY of `raw`: the pipe's halves live in this task, which awaits.
    let peer = tokio::task::spawn_blocking(move || impersonated_sid(raw as HANDLE)).await.ok().flatten();
    if !sid_allowed(peer.as_deref(), &opts.owner) {
        note(&format!("refused a connection from {}", peer.as_deref().unwrap_or("an unidentified client")));
        let _ = put_frame(&mut wr, FRAME_CONTROL, b"err not permitted").await;
        let _ = wr.flush().await;
        return;
    }
    // A daemon reopening its overlay ends its old session first; that
    // session's teardown (the name rules, the adapter) takes seconds, and
    // the new one queues behind it within its own open deadline.
    let Ok(Ok(_permit)) = tokio::time::timeout_at(deadline, slot.acquire_owned()).await else {
        note("refused a second session");
        let _ = put_frame(&mut wr, FRAME_CONTROL, b"err busy: another session holds the overlay service").await;
        return;
    };
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<Vec<u8>>(CONTROL_QUEUE);
    let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>(PACKET_QUEUE);
    let writer = tokio::spawn(write_frames(wr, ctrl_rx, pkt_rx));
    let mut live: Option<Live> = None;
    let mut refusals = 0u32;
    let mut pending = Some(first);
    loop {
        let frame = match pending.take() {
            Some(f) => Ok(f),
            None => tokio::select! {
                _ = end.changed() => break,
                f = async {
                    if live.is_none() {
                        tokio::time::timeout_at(deadline, read_frame(&mut rd)).await.unwrap_or_else(|_| {
                            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no open"))
                        })
                    } else {
                        read_frame(&mut rd).await
                    }
                } => f,
            },
        };
        match frame {
            Ok((FRAME_CONTROL, body)) => {
                let line = String::from_utf8_lossy(&body).into_owned();
                let opts = opts.clone();
                let pkts = pkt_tx.clone();
                // Adapter and netsh work blocks; the session's state moves
                // to the blocking pool and back.
                let (back, reply) = tokio::task::spawn_blocking(move || {
                    let mut live = live;
                    let r = handle(&opts, &mut live, &line, &pkts);
                    (live, r.map_err(|e| (line, e)))
                })
                .await
                .unwrap_or_else(|e| (None, Err((String::new(), format!("request task: {e}")))));
                live = back;
                let text = match reply {
                    Ok(Some(name)) => format!("ok {name}"),
                    Ok(None) => "ok".into(),
                    Err((line, e)) => {
                        refusals += 1;
                        if refusals <= LOGGED_REFUSALS {
                            note(&format!("refused {line:?}: {e}"));
                        }
                        format!("err {}", one_line(&e))
                    }
                };
                if ctrl_tx.send(text.into_bytes()).await.is_err() {
                    break;
                }
            }
            Ok((_, pkt)) => match &live {
                Some(l) => {
                    // A full ring drops the packet, as a NIC would.
                    let _ = crate::l3::tun::windows::inject(&l.session, &pkt);
                }
                None => break,
            },
            Err(_) => break,
        }
    }
    if refusals > LOGGED_REFUSALS {
        note(&format!("{} more refusals in that session", refusals - LOGGED_REFUSALS));
    }
    // The writer first: the Wintun reader may be waiting on its queue.
    writer.abort();
    let _ = writer.await;
    drop(pkt_tx);
    if let Some(l) = live {
        let _ = tokio::task::spawn_blocking(move || drop(l)).await;
    }
}

/// Validate and carry out one request for this connection. `Ok(Some(name))`:
/// the adapter `open` created.
fn handle(opts: &ServiceOptions, live: &mut Option<Live>, line: &str, pkts: &mpsc::Sender<Vec<u8>>) -> Result<Option<String>, String> {
    let req = parse(line)?;
    let e = |e: anyhow::Error| format!("{e:#}");
    let (addrs, subnets) = host_addresses().map_err(e)?;
    let routes = match req {
        Request::Route { .. } => routing_table().map_err(e)?,
        _ => Vec::new(),
    };
    let unknown = crate::l3::dns::Upstream::Unknown;
    let (resolver_domains, upstream) = match req {
        Request::Dns(Some(d)) => {
            let mut up = [unknown; 2];
            for (slot, l) in up.iter_mut().zip(d.labels()) {
                *slot = crate::l3::public_domain_check(l.as_str());
            }
            (crate::l3::names_svc::host_search_domains_beside(&opts.adapter), up)
        }
        _ => (Vec::new(), [unknown; 2]),
    };
    let own = live.as_ref().map(|l| l.addrs.clone()).unwrap_or_default();
    let own_if = live.as_ref().map(|l| l.index.to_string());
    let host = Host {
        addrs: &addrs,
        subnets: &subnets,
        routes: &routes,
        own: &own,
        own_pins: &[],
        own_if: own_if.as_deref(),
        allow: &opts.allow,
        allow_exit: opts.exits,
        resolver_domains: &resolver_domains,
        upstream,
    };
    validate(&req, live.is_some(), &host)?;
    session_rule(&req, live.as_ref().map(|l| l.routes.as_slice()).unwrap_or_default())?;
    match req {
        Request::Open { addr, mtu } => {
            let (adapter, session) =
                crate::l3::tun::windows::wintun_adapter(&opts.adapter, &format!("{addr}/128"), mtu, false).map_err(e)?;
            let index = adapter.get_adapter_index().map_err(|x| format!("adapter index: {x}"))?;
            // Wintun ring -> the pipe. Ends when the session shuts down or
            // the connection's writer is gone.
            let (rs, tx) = (session.clone(), pkts.clone());
            let reader = std::thread::spawn(move || {
                while let Ok(p) = rs.receive_blocking() {
                    if tx.blocking_send(p.bytes().to_vec()).is_err() {
                        break;
                    }
                }
            });
            *live = Some(Live {
                name: opts.adapter.clone(),
                index,
                session,
                _adapter: adapter,
                reader: Some(reader),
                addrs: vec![IpAddr::V6(addr)],
                routes: Vec::new(),
                dns: false,
            });
            Ok(Some(opts.adapter.clone()))
        }
        Request::Addr(a) => {
            let l = live.as_mut().expect("validated");
            crate::l3::tun::windows::add_addr_here(&format!("{a}/32"), &l.name).map_err(e)?;
            l.addrs.push(IpAddr::V4(a));
            Ok(None)
        }
        Request::Route { add, net } => {
            let l = live.as_mut().expect("validated");
            if add {
                crate::l3::tun::windows::netsh_route_add(&net.to_string(), &l.name).map_err(e)?;
                // netsh reports an existing route as "already exists": own it
                // only if the table now sends it to this adapter.
                let here = routing_table().map_err(e)?.iter().any(|(r, i)| *r == net && *i == l.index.to_string());
                if !here {
                    return Err(format!("{net} is not routed to {} after adding it", l.name));
                }
                l.routes.push(net);
            } else {
                crate::l3::tun::windows::netsh_route_del(&net.to_string(), &l.name).map_err(e)?;
                l.routes.retain(|r| *r != net);
            }
            Ok(None)
        }
        Request::Dns(domains) => {
            let l = live.as_mut().expect("validated");
            let labels: Vec<String> = domains.map(|d| d.labels().iter().map(|l| l.as_str().to_string()).collect()).unwrap_or_default();
            names(&l.name, &labels).map_err(e)?;
            l.dns = !labels.is_empty();
            Ok(None)
        }
        // Refused by `session_rule` above.
        Request::Exit(_) => Err(EXIT_NOT_BUILT.into()),
    }
}

/// Apply (or, empty, withdraw) the NRPT rules for `domains` on `dev`.
/// Remove the device-name rules the service set (uninstall runs this even
/// when the service is not running).
pub fn withdraw_names(dev: &str) -> Result<()> {
    names(dev, &[])
}

fn names(dev: &str, domains: &[String]) -> Result<()> {
    let out = crate::l3::tun::windows::powershell()
        .args(["-NoProfile", "-NonInteractive", "-Command", &crate::l3::nrpt_script(dev, domains)])
        .output()
        .context("exec powershell")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("{}", err.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("the DNS client settings failed"));
    }
    Ok(())
}

fn sockaddr_ip(a: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET) -> Option<IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    unsafe {
        match a.si_family {
            AF_INET => Some(IpAddr::V4(u32::from_be(a.Ipv4.sin_addr.S_un.S_addr).into())),
            AF_INET6 => Some(IpAddr::V6(a.Ipv6.sin6_addr.u.Byte.into())),
            _ => None,
        }
    }
}

/// Every unicast address on every interface, both families, and the IPv4
/// subnets they sit on. An unreadable table refuses the request.
fn host_addresses() -> Result<(Vec<IpAddr>, Vec<Prefix>)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE};
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    let (mut addrs, mut subnets) = (Vec::new(), Vec::new());
    unsafe {
        let mut t: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        let rc = GetUnicastIpAddressTable(AF_UNSPEC, &mut t);
        if rc != 0 {
            bail!("the address table is unreadable ({}), so the request is refused", std::io::Error::from_raw_os_error(rc as i32));
        }
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
        for r in rows {
            if let Some(ip) = sockaddr_ip(&r.Address) {
                addrs.push(ip);
                if ip.is_ipv4() {
                    if let Some(n) = Prefix::new(ip, r.OnLinkPrefixLength) {
                        subnets.push(n);
                    }
                }
            }
        }
        FreeMibTable(t.cast());
    }
    Ok((addrs, subnets))
}

/// The routing table, both families: each route and its interface index.
fn routing_table() -> Result<Vec<(Prefix, String)>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2};
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    let mut out = Vec::new();
    unsafe {
        let mut t: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let rc = GetIpForwardTable2(AF_UNSPEC, &mut t);
        if rc != 0 {
            bail!("the routing table is unreadable ({}), so the request is refused", std::io::Error::from_raw_os_error(rc as i32));
        }
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
        for r in rows {
            let Some(ip) = sockaddr_ip(&r.DestinationPrefix.Prefix) else { continue };
            if let Some(p) = Prefix::new(ip, r.DestinationPrefix.PrefixLength) {
                out.push((p, r.InterfaceIndex.to_string()));
            }
        }
        FreeMibTable(t.cast());
    }
    Ok(out)
}

// ---- the daemon (user) -----------------------------------------------------

/// One connection to the service, shared by the device and the requests.
struct Conn {
    ctrl: mpsc::Sender<Vec<u8>>,
    /// Replies owed, oldest first: the service answers in order.
    replies: Owed<oneshot::Sender<String>>,
    /// Sent to end this connection's tasks, which hold the pipe's halves.
    stop: tokio::sync::watch::Sender<bool>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

static CURRENT: Mutex<Option<Arc<Conn>>> = Mutex::new(None);

fn current() -> Option<Arc<Conn>> {
    CURRENT.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Is this process's overlay the service's (a session is open)?
pub fn attached() -> bool {
    current().is_some()
}

impl Conn {
    /// Queue `line`; the reply arrives on the returned receiver. A line the
    /// queue refuses is owed nothing ([`Owed::ask`]).
    fn ask(&self, line: &str) -> Result<oneshot::Receiver<String>> {
        let (tx, rx) = oneshot::channel();
        self.replies.ask(tx, || {
            self.ctrl.try_send(line.as_bytes().to_vec()).map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => anyhow!("{CONTROL_QUEUE} overlay service requests are already waiting"),
                mpsc::error::TrySendError::Closed(_) => anyhow!("the overlay service session ended"),
            })
        })?;
        Ok(rx)
    }

    /// End this connection and wait until its pipe is closed, so the
    /// service starts tearing the session down now. From a blocking-pool
    /// thread.
    fn end_blocking(&self) {
        let _ = self.stop.send(true);
        let tasks: Vec<_> = std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|p| p.into_inner()));
        tokio::runtime::Handle::current().block_on(async {
            for t in tasks {
                let _ = t.await;
            }
        });
    }
}

fn answer(line: &str, reply: std::result::Result<String, oneshot::error::RecvError>) -> Result<String> {
    let reply = reply.map_err(|_| anyhow!("the overlay service session ended"))?;
    if let Some(rest) = reply.strip_prefix("err ") {
        return Err(Refused { request: line.to_string(), reason: rest.to_string() }.into());
    }
    match reply.strip_prefix("ok") {
        Some(rest) => Ok(rest.trim().to_string()),
        None => bail!("the overlay service answered `{reply}` to `{line}`"),
    }
}

/// One request over the open session, from a thread that may block (the
/// blocking pool: every Windows route/addr/names call runs there).
pub fn request(line: &str) -> Result<()> {
    let conn = current().ok_or_else(|| anyhow!("no overlay service session"))?;
    let rx = conn.ask(line)?;
    answer(line, rx.blocking_recv()).map(|_| ())
}

/// The packet side of a session: what `KernelTun` reads and writes.
pub struct Attached {
    packets: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    out: mpsc::Sender<Vec<u8>>,
    conn: Arc<Conn>,
}

impl Attached {
    pub async fn recv(&self) -> Result<Vec<u8>> {
        self.packets.lock().await.recv().await.ok_or_else(|| anyhow!("the overlay service session ended"))
    }

    pub async fn send(&self, packet: &[u8]) -> Result<usize> {
        self.out.send(packet.to_vec()).await.map_err(|_| anyhow!("the overlay service session ended"))?;
        Ok(packet.len())
    }
}

impl Drop for Attached {
    /// The device is gone: so is the session (closing the pipe ends it at
    /// the service, which removes the adapter and the names).
    fn drop(&mut self) {
        let mut cur = CURRENT.lock().unwrap_or_else(|p| p.into_inner());
        if cur.as_ref().is_some_and(|c| Arc::ptr_eq(c, &self.conn)) {
            *cur = None;
        }
    }
}

/// Open the pipe as the daemon: read and write without
/// FILE_CREATE_PIPE_INSTANCE (the pipe grants no more), overlapped for
/// tokio, identification-only for the server. Then check the server is the
/// service (SYSTEM), not something that took the name first.
fn connect_blocking() -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{FromRawHandle, IntoRawHandle};
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const SECURITY_IDENTIFICATION: u32 = 1 << 16;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .access_mode(PIPE_OWNER_ACCESS)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(PIPE)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
            "the tunlion overlay service is installed but not running ({PIPE} is absent); start it with `sc start {SERVICE}` as Administrator"
        ),
        Err(e) => bail!("the tunlion overlay service did not accept this account at {PIPE}: {e}"),
    };
    // Only SYSTEM (or an administrator) can make SYSTEM the owner of a pipe:
    // the service does (`pipe_sddl`), a program that took the name first
    // cannot. A standard user may not open the service's process to ask
    // who it runs as, but may read the pipe's owner (READ_CONTROL).
    let owner = pipe_owner_sid(file.as_raw_handle());
    if owner.as_deref() != Some(SYSTEM_SID) {
        bail!("{PIPE} is owned by {}, not by SYSTEM as the overlay service's is; refusing it", owner.unwrap_or_else(|| "an unknown account".into()));
    }
    // SAFETY: an owned, overlapped pipe handle; tokio takes it over.
    Ok(unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(file.into_raw_handle()) }?)
}

/// Open a session for `cidr` (`<overlay v6>/128`) with `mtu`: the adapter
/// the service created, and the packet side. From a blocking-pool thread.
pub fn attach(cidr: &str, mtu: u32) -> Result<(Attached, String)> {
    // The service serves one session: end ours, and wait until its pipe is
    // closed, before asking for another (the service queues the new one
    // behind the old one's teardown).
    let old = CURRENT.lock().unwrap_or_else(|p| p.into_inner()).take();
    if let Some(old) = old {
        old.end_blocking();
    }
    let pipe = connect_blocking()?;
    let (mut rd, wr) = tokio::io::split(pipe);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<Vec<u8>>(CONTROL_QUEUE);
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(PACKET_QUEUE);
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(PACKET_QUEUE);
    let (stop, _) = tokio::sync::watch::channel(false);
    let conn = Arc::new(Conn { ctrl: ctrl_tx, replies: Owed::new(), stop, tasks: Mutex::new(Vec::new()) });
    // Owed before anything can arrive: a refusal comes at once.
    let line = format!("open {cidr} {mtu}");
    let rx = conn.ask(&line)?;
    let mut stop_w = conn.stop.subscribe();
    let writer = tokio::spawn(async move {
        tokio::select! {
            _ = stop_w.changed() => {}
            () = write_frames(wr, ctrl_rx, out_rx) => {}
        }
    });
    let reader = conn.clone();
    let mut stop_r = conn.stop.subscribe();
    let reading = tokio::spawn(async move {
        loop {
            // The device dropped its receiver, or the connection was ended:
            // end the session (the pipe closes once both halves are gone).
            let frame = tokio::select! {
                () = in_tx.closed() => break,
                _ = stop_r.changed() => break,
                f = read_frame(&mut rd) => f,
            };
            match frame {
                Ok((FRAME_CONTROL, body)) => {
                    let owed = reader.replies.answered();
                    match owed {
                        Some(tx) => {
                            let _ = tx.send(String::from_utf8_lossy(&body).into_owned());
                        }
                        None => break, // an answer nobody asked for
                    }
                }
                Ok((_, pkt)) => {
                    if in_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        // Every owed reply fails; the device's recv ends.
        reader.replies.fail_all();
    });
    conn.tasks.lock().unwrap_or_else(|p| p.into_inner()).extend([writer, reading]);
    let name = answer(&line, rx.blocking_recv())?;
    if !crate::l3::tun::overlay_svc::adapter_name_ok(&name) {
        bail!("the overlay service named its adapter `{name}`");
    }
    *CURRENT.lock().unwrap_or_else(|p| p.into_inner()) = Some(conn.clone());
    Ok((Attached { packets: tokio::sync::Mutex::new(in_rx), out: out_tx, conn }, name))
}
