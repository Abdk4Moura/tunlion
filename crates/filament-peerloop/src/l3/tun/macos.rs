//! macOS utun backend for the `tun` module: create a `utun` interface via a
//! PF_SYSTEM control socket (the same mechanism WireGuard-go uses), wrap its fd in
//! tokio's `AsyncFd`, and set addr/mtu/route through `ifconfig`/`route`.
//!
//! Creating a utun and changing addresses or routes needs root. A root daemon
//! does it in-process; an unprivileged one asks the network helper
//! (`utun_helper`, a root LaunchDaemon) for the utun's descriptor and sends it
//! its address and route changes. Everything after the descriptor (packets,
//! the inbound gate) is the same either way.
//!
//! Two macOS specifics are hidden here so `l3.rs` stays portable:
//! - utun devices are kernel-named `utunN` and cannot be renamed, so the requested
//!   name (`tunlion0`) is ignored and the real name is reported by `name()`.
//! - each packet on a utun carries a 4-byte address-family header; `recv`/`send`
//!   strip/prepend it with readv/writev so callers exchange bare IP packets.
//!
//! Dependency-light, matching the Linux backend: just `libc` plus the system CLI.

use anyhow::{bail, Context, Result};
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;

use super::utun_helper;

/// The kernel control name for the utun family (from <net/if_utun.h>).
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";
/// getsockopt option (level SYSPROTO_CONTROL) to read back the assigned ifname.
const UTUN_OPT_IFNAME: libc::c_int = 2;

pub(super) fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Create a utun (the kernel picks `utunN`) and return its descriptor and name.
/// Needs root. Shared by a root daemon and the network helper.
pub(crate) fn create_utun() -> Result<(OwnedFd, String)> {
    let raw = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if raw < 0 {
        bail!("open utun control socket: {}", std::io::Error::last_os_error());
    }
    // OwnedFd from here on, so any early return closes the fd. Close-on-exec,
    // so a command or shell child never keeps the utun alive after us.
    let owned = super::utun_helper::owned_fd_cloexec(raw).context("set FD_CLOEXEC on utun")?;

    // Resolve the utun kernel-control id by name.
    let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
    for (i, &b) in UTUN_CONTROL_NAME.iter().enumerate() {
        info.ctl_name[i] = b as libc::c_char;
    }
    if unsafe { libc::ioctl(owned.as_raw_fd(), libc::CTLIOCGINFO, &mut info) } < 0 {
        bail!("CTLIOCGINFO utun: {}", std::io::Error::last_os_error());
    }

    // connect() with sc_unit = 0 asks the kernel for the next free utunN.
    let mut addr: libc::sockaddr_ctl = unsafe { std::mem::zeroed() };
    addr.sc_len = size_of::<libc::sockaddr_ctl>() as u8;
    addr.sc_family = libc::AF_SYSTEM as u8;
    addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
    addr.sc_id = info.ctl_id;
    addr.sc_unit = 0;
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            &addr as *const libc::sockaddr_ctl as *const libc::sockaddr,
            size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        bail!("create utun: {}", std::io::Error::last_os_error());
    }

    // Read back the assigned interface name (utunN).
    let mut name_buf = [0u8; 32];
    let mut name_len = name_buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            owned.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name_buf.as_mut_ptr() as *mut libc::c_void,
            &mut name_len,
        )
    };
    if rc < 0 {
        bail!("read utun name: {}", std::io::Error::last_os_error());
    }
    let end = name_buf.iter().position(|&b| b == 0).unwrap_or(name_buf.len());
    Ok((owned, String::from_utf8_lossy(&name_buf[..end]).into_owned()))
}

/// Assign `cidr`, set `mtu` and bring `name` up. Needs root.
pub(crate) fn configure(name: &str, cidr: &str, mtu: u32) -> Result<()> {
    let (addr_str, prefixlen) = split_cidr(cidr);
    let fam = if addr_str.contains(':') { "inet6" } else { "inet" };
    ifconfig(&[name, fam, &addr_str, "prefixlen", &prefixlen, "up"])
        .with_context(|| format!("ifconfig {name} {fam} {addr_str}"))?;
    // MTU is best-effort: a utun default (1500/2000) is fine if this fails.
    let _ = ifconfig(&[name, "mtu", &mtu.to_string()]);
    Ok(())
}

/// Remove `name` (and every route on it). Needs root. An interface that is
/// already gone is success: teardown is idempotent.
pub(crate) fn destroy_utun(name: &str) -> Result<()> {
    let out = crate::l3::command("/sbin/ifconfig")
        .args([name, "destroy"])
        .output()
        .context("exec ifconfig")?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let benign = err.contains("does not exist") || err.contains("No such file") || err.contains("No such process");
    if !benign {
        bail!("ifconfig {name} destroy: {}", err.trim());
    }
    Ok(())
}

/// The addresses currently on `name`, or `None` when the interface does not
/// exist. Both IP families; the interface's link entry is enough to know it
/// exists even when it has no addresses left.
pub(crate) fn interface_addrs(name: &str) -> Result<Option<Vec<IpAddr>>, String> {
    use std::ffi::CStr;
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return Err(format!("getifaddrs: {}", std::io::Error::last_os_error()));
    }
    let mut exists = false;
    let mut addrs = Vec::new();
    let mut p = ifap;
    while !p.is_null() {
        let ifa = unsafe { &*p };
        if !ifa.ifa_name.is_null() && unsafe { CStr::from_ptr(ifa.ifa_name) }.to_bytes() == name.as_bytes() {
            exists = true;
            if !ifa.ifa_addr.is_null() {
                match i32::from(unsafe { (*ifa.ifa_addr).sa_family }) {
                    libc::AF_INET => {
                        let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                        addrs.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))));
                    }
                    libc::AF_INET6 => {
                        let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                        addrs.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
        }
        p = unsafe { (*p).ifa_next };
    }
    if !ifap.is_null() {
        unsafe { libc::freeifaddrs(ifap) };
    }
    Ok(exists.then_some(addrs))
}

/// A utun device plus an async handle on its fd. Dropping it closes the fd; the
/// kernel removes the interface once the last fd is gone.
pub struct KernelTun {
    fd: AsyncFd<OwnedFd>,
    name: String,
    /// The helper session that owns this utun; `None` for a root daemon's own.
    session_end: Option<utun_helper::SessionEnd>,
    /// The interface index of the utun this descriptor holds, read while it
    /// was held.
    index: Option<u32>,
}

impl KernelTun {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Create a utun (kernel picks `utunN`), assign `cidr`, set `mtu`, bring it up.
    /// `requested` is ignored (utun devices can't be named); use `name()` after.
    /// As root this happens here; otherwise the network helper does it and
    /// hands over the descriptor.
    pub fn open(_requested: &str, cidr: &str, mtu: u32) -> Result<KernelTun> {
        if is_root() {
            let (owned, name) = create_utun()?;
            configure(&name, cidr, mtu)?;
            return Self::finish_open(owned, name, None);
        }
        let opened = utun_helper::client_open(cidr, mtu)?;
        Self::finish_open(opened.fd, opened.name, Some(opened.session_end))
    }

    /// Async counterpart of [`KernelTun::open`] for callers inside a Tokio runtime.
    pub async fn open_async(_requested: &str, cidr: &str, mtu: u32) -> Result<KernelTun> {
        if is_root() {
            let cidr = cidr.to_string();
            let (owned, name) = tokio::task::spawn_blocking(move || {
                let (owned, name) = create_utun()?;
                configure(&name, &cidr, mtu)?;
                Ok::<_, anyhow::Error>((owned, name))
            })
            .await
            .map_err(|e| anyhow::anyhow!("utun open task failed: {e}"))??;
            return Self::finish_open(owned, name, None);
        }
        let opened = utun_helper::client_open_async(cidr, mtu).await?;
        Self::finish_open(opened.fd, opened.name, Some(opened.session_end))
    }

    fn finish_open(owned: OwnedFd, name: String, session_end: Option<utun_helper::SessionEnd>) -> Result<KernelTun> {
        // Non-blocking so AsyncFd drives readiness instead of blocking reads.
        unsafe {
            let flags = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL, 0);
            libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        // Read while this descriptor holds the utun: the name is ours now.
        let index = super::interface_index(&name);
        let fd = AsyncFd::new(owned).context("register utun fd with the reactor")?;
        Ok(KernelTun { fd, name, session_end, index })
    }

    /// Read one IP packet. utun prepends a 4-byte address-family word; readv lands
    /// the AF in a scratch and the IP packet directly in `buf`, so the caller sees
    /// a bare packet. Returns the packet length (excluding the 4-byte header).
    /// An error once the helper session that owns this utun has ended: the
    /// endpoint is gone (its addresses, routes and names went with the
    /// session) though the descriptor still reads.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let Some(end) = &self.session_end else { return self.read_packet(buf).await };
        tokio::select! {
            read = self.read_packet(buf) => read,
            () = end.ended() => Err(anyhow::anyhow!("the network helper session that owned {} ended", self.name)),
        }
    }

    async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                let mut af = [0u8; 4];
                let iov = [
                    libc::iovec { iov_base: af.as_mut_ptr() as *mut libc::c_void, iov_len: 4 },
                    libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() },
                ];
                let n = unsafe { libc::readv(inner.as_raw_fd(), iov.as_ptr(), 2) };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok((n as usize).saturating_sub(4))
                }
            }) {
                Ok(res) => return res.map_err(Into::into),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write one IP packet, prepending the 4-byte AF header (network byte order)
    /// that utun requires, chosen from the IP version. Returns bytes of packet sent.
    pub async fn send(&self, packet: &[u8]) -> Result<usize> {
        let af: u32 = match packet.first().map(|b| b >> 4) {
            Some(6) => libc::AF_INET6 as u32,
            _ => libc::AF_INET as u32,
        };
        let hdr = af.to_be_bytes();
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|inner| {
                let iov = [
                    libc::iovec { iov_base: hdr.as_ptr() as *mut libc::c_void, iov_len: 4 },
                    libc::iovec { iov_base: packet.as_ptr() as *mut libc::c_void, iov_len: packet.len() },
                ];
                let n = unsafe { libc::writev(inner.as_raw_fd(), iov.as_ptr(), 2) };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok((n as usize).saturating_sub(4))
                }
            }) {
                Ok(res) => return res.map_err(Into::into),
                Err(_would_block) => continue,
            }
        }
    }
}

// Expose the kernel utun through the overlay's device seam (fully-qualified inherent
// calls: no ambiguity with the trait methods, no accidental recursion).
#[async_trait::async_trait]
impl crate::l3::tun::TunDevice for KernelTun {
    fn name(&self) -> &str {
        KernelTun::name(self)
    }
    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        KernelTun::recv(self, buf).await
    }
    async fn send(&self, packet: &[u8]) -> Result<usize> {
        KernelTun::send(self, packet).await
    }
    fn index(&self) -> Option<u32> {
        self.index
    }
}

/// Split `addr/prefixlen`; a bare address defaults to a host route (/128 or /32).
fn split_cidr(cidr: &str) -> (String, String) {
    match cidr.split_once('/') {
        Some((a, p)) => (a.to_string(), p.to_string()),
        None => (cidr.to_string(), if cidr.contains(':') { "128".into() } else { "32".into() }),
    }
}

/// Route `cidr` at `dev` (the overlay prefix -> the utun, for per-peer demux).
/// Without root the helper installs it on the utun it created, whatever `dev` says.
pub fn add_route(cidr: &str, dev: &str) -> Result<()> {
    if !is_root() {
        return utun_helper::client_request(&format!("route add {cidr}"));
    }
    route(true, cidr, dev)
}

/// Non-blocking `add_route`: goes through the helper's dedicated blocking
/// worker channel (or `spawn_blocking` when root) so async event loops never
/// stall on helper socket I/O.
pub async fn add_route_async(cidr: &str, dev: &str) -> Result<()> {
    if !is_root() {
        return utun_helper::client().request(format!("route add {cidr}")).await;
    }
    let (cidr, dev) = (cidr.to_string(), dev.to_string());
    tokio::task::spawn_blocking(move || route(true, &cidr, &dev))
        .await
        .map_err(|e| anyhow::anyhow!("route task failed: {e}"))?
}

/// Route the mesh label and the local mesh name (at most two domains; empty
/// withdraws) to the device-name responder, through the network helper when
/// not root.
pub fn set_mesh_dns(domains: &[&str]) -> Result<()> {
    let d = (!domains.is_empty())
        .then(|| utun_helper::DnsDomains::new(domains))
        .transpose()
        .map_err(|e| anyhow::anyhow!(e))?;
    if !is_root() {
        return utun_helper::client_request(&match d {
            Some(_) => format!("dns set {}", domains.join(" ")),
            None => "dns clear".to_string(),
        });
    }
    utun_helper::apply_dns(d)
}

/// [`set_mesh_dns`] for a caller on the runtime (the names rebuild): the
/// helper request is awaited; as root the dynamic-store write runs on the
/// blocking pool.
pub async fn set_mesh_dns_async(domains: &[&str]) -> Result<()> {
    let d = (!domains.is_empty())
        .then(|| utun_helper::DnsDomains::new(domains))
        .transpose()
        .map_err(|e| anyhow::anyhow!(e))?;
    if !is_root() {
        return utun_helper::client_request_async(&match d {
            Some(_) => format!("dns set {}", domains.join(" ")),
            None => "dns clear".to_string(),
        })
        .await;
    }
    tokio::task::spawn_blocking(move || utun_helper::apply_dns(d))
        .await
        .map_err(|e| anyhow::anyhow!("dns task failed: {e}"))?
}

/// Withdraw a route previously installed by `add_route`.
pub fn del_route(cidr: &str, dev: &str) -> Result<()> {
    if !is_root() {
        return utun_helper::client_request(&format!("route del {cidr}"));
    }
    route(false, cidr, dev)
}

/// Non-blocking `del_route` via the helper's dedicated worker channel.
pub async fn del_route_async(cidr: &str, dev: &str) -> Result<()> {
    if !is_root() {
        return utun_helper::client().request(format!("route del {cidr}")).await;
    }
    let (cidr, dev) = (cidr.to_string(), dev.to_string());
    tokio::task::spawn_blocking(move || route(false, &cidr, &dev))
        .await
        .map_err(|e| anyhow::anyhow!("route task failed: {e}"))?
}

/// Add or delete the route `cidr` on `dev`. Needs root.
///
/// A pre-existing identical route ("File exists") is success, and so is
/// deleting one that is already gone: reconciliation runs on every
/// advertisement, and a peer that withdraws a prefix twice must not turn into
/// a stream of failures.
pub(crate) fn route(add: bool, cidr: &str, dev: &str) -> Result<()> {
    let fam = if cidr.contains(':') { "-inet6" } else { "-inet" };
    let verb = if add { "add" } else { "delete" };
    let out = crate::l3::command("/sbin/route")
        .args(["-q", "-n", verb, fam, cidr, "-interface", dev])
        .output()
        .context("exec route")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let benign = if add {
            err.contains("File exists")
        } else {
            err.contains("not in table") || err.contains("No such process")
        };
        if !benign {
            bail!("route {verb} {cidr} -interface {dev}: {}", err.trim());
        }
    }
    Ok(())
}

/// One `exit` request (`utun_helper` protocol 5) for this daemon's overlay,
/// from a thread that may block (the blocking pool). The split exit routes
/// and their pins belong to the helper session that owns the utun, so it
/// removes them when this daemon stops or dies; a root daemon has no such
/// owner, so it refuses rather than leave routes that outlive it.
pub fn exit_request(line: &str) -> Result<()> {
    if is_root() {
        bail!("an exit node on macOS goes through the network helper; this daemon runs as root");
    }
    utun_helper::client_request(line)
}

/// The index of the interface the system default route leaves by now (the
/// physical one): what underlay sockets are bound to while an exit route is
/// installed (`filament_transport::underlay`). Blocking.
pub fn physical_interface_index() -> Option<u32> {
    let out = crate::l3::command("/sbin/route").args(["-n", "get", "default"]).output().ok()?;
    let name = utun_helper::parse_route_interface(&String::from_utf8_lossy(&out.stdout))?;
    let c = std::ffi::CString::new(name).ok()?;
    std::num::NonZeroU32::new(unsafe { libc::if_nametoindex(c.as_ptr()) }).map(|n| n.get())
}

/// `exit status` for this daemon's overlay: what the helper has installed,
/// as the routing table holds it (`utun_helper::ExitStatus`).
pub fn exit_status() -> Result<utun_helper::ExitStatus> {
    if is_root() {
        bail!("an exit node on macOS goes through the network helper; this daemon runs as root");
    }
    utun_helper::parse_exit_status(&utun_helper::client_query("exit status")?).map_err(anyhow::Error::msg)
}

/// Assign an ADDITIONAL (alias) address `cidr` to `dev` (the node's v4 overlay
/// address alongside the primary v6 ULA). Best-effort second family for the dual-
/// stack overlay; an already-present alias is treated as success.
pub fn add_addr(cidr: &str, dev: &str) -> Result<()> {
    if !is_root() {
        return utun_helper::client_request(&format!("addr {cidr}"));
    }
    alias(cidr, dev)
}

/// Non-blocking `add_addr` via the helper's dedicated worker channel.
pub async fn add_addr_async(cidr: &str, dev: &str) -> Result<()> {
    if !is_root() {
        return utun_helper::client().request(format!("addr {cidr}")).await;
    }
    let (cidr, dev) = (cidr.to_string(), dev.to_string());
    tokio::task::spawn_blocking(move || alias(&cidr, &dev))
        .await
        .map_err(|e| anyhow::anyhow!("addr task failed: {e}"))?
}

/// Remove the exact owned address from `dev`. Needs root. Removing an address
/// that is already gone is success: teardown is idempotent.
pub(crate) fn remove_addr(addr: IpAddr, dev: &str) -> Result<()> {
    let (fam, addr) = match addr {
        IpAddr::V4(a) => ("inet", a.to_string()),
        IpAddr::V6(a) => ("inet6", format!("{a}/128")),
    };
    let out = crate::l3::command("/sbin/ifconfig")
        .args([dev, fam, &addr, "-alias"])
        .output()
        .context("exec ifconfig")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let benign = err.contains("does not exist")
            || err.contains("No such file")
            || err.contains("Can't assign requested address")
            || err.contains("No such process");
        if !benign {
            bail!("ifconfig {dev} {fam} {addr} -alias: {}", err.trim());
        }
    }
    Ok(())
}

/// The root half of `add_addr`.
pub(crate) fn alias(cidr: &str, dev: &str) -> Result<()> {
    let (addr, prefixlen) = split_cidr(cidr);
    // A utun is point-to-point, so an IPv4 alias needs a destination; give it
    // its own address (as wg-quick does), else SIOCAIFADDR refuses it.
    let with_prefix = format!("{addr}/{prefixlen}");
    let args: Vec<&str> = if addr.contains(':') {
        vec![dev, "inet6", &with_prefix, "alias"]
    } else {
        vec![dev, "inet", &with_prefix, &addr, "alias"]
    };
    let fam = args[1];
    let out = crate::l3::command("/sbin/ifconfig")
        .args(&args)
        .output()
        .context("exec ifconfig")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if !err.contains("File exists") && !err.to_lowercase().contains("already") {
            bail!("ifconfig {dev} {fam} {addr} alias: {}", err.trim());
        }
    }
    Ok(())
}

/// A root daemon creates its own utun; otherwise the network helper must be
/// installed. Report clearly.
pub fn ensure_net_admin_for_l3() -> bool {
    if is_root() || utun_helper::installed() {
        return true;
    }
    eprintln!("  L3 on macOS needs the network helper: run `tunlion up --install` to add it.");
    false
}

/// The helper is installed by `up --install`, not at `init`, so there is
/// nothing to offer there.
pub fn l3_grant_pending() -> Option<String> {
    None
}

/// Nothing on macOS blocks the kernel overlay in a way the helper could not
/// address.
pub fn l3_blocker() -> Option<String> {
    None
}

/// A root daemon creates its own utun; otherwise the installed network helper
/// is the kernel-TUN right, and its absence can be fixed by installing it.
pub fn kernel_rights() -> super::KernelRights {
    if is_root() || utun_helper::installed() {
        super::KernelRights::Present
    } else {
        super::KernelRights::Missing
    }
}


fn ifconfig(args: &[&str]) -> Result<()> {
    let out = crate::l3::command("/sbin/ifconfig")
        .args(args)
        .output()
        .context("exec ifconfig")?;
    if !out.status.success() {
        bail!("ifconfig {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}
