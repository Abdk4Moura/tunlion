//! Windows Wintun backend for the `tun` module: create a Wintun adapter (the same
//! userspace TUN driver WireGuard/Tailscale use) via `wintun.dll`, and set
//! addr/mtu/route through `netsh`.
//!
//! Wintun's ring API is blocking and Windows has no `AsyncFd`, so a dedicated
//! reader thread drains `receive_blocking()` into a channel that the async `recv`
//! awaits; `send` allocates from the ring and is effectively non-blocking. Wintun
//! packets are bare IP (no framing), like Linux with IFF_NO_PI, so callers exchange
//! plain packets. Creating the adapter needs Administrator and `wintun.dll`
//! beside tunlion.exe: a daemon running as Administrator from an
//! administrators-only folder does it itself; any other daemon asks the
//! overlay service (`overlay_svc`, installed once with an administrator's
//! approval), which owns the adapter and moves its packets over a pipe.

use anyhow::{bail, Context, Result};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

use super::{WINTUN_DLL_ABSENT, WINTUN_NOT_ELEVATED};

/// This user's profile folder, from the process token (GetUserProfileDirectoryW),
/// not from %USERPROFILE%: a user's own environment must not decide a
/// privilege check.
fn user_profile_dir() -> Option<String> {
    unsafe {
        unsafe extern "system" {
            fn GetCurrentProcess() -> isize;
            fn OpenProcessToken(h: isize, access: u32, tok: *mut isize) -> i32;
            fn CloseHandle(h: isize) -> i32;
        }
        #[link(name = "userenv")]
        unsafe extern "system" {
            fn GetUserProfileDirectoryW(tok: isize, dir: *mut u16, len: *mut u32) -> i32;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        let mut tok: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = GetUserProfileDirectoryW(tok, buf.as_mut_ptr(), &mut len);
        CloseHandle(tok);
        if ok == 0 {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }
}

/// The folder this tunlion.exe runs from, when it is inside the user's
/// profile ([`super::inside_user_profile`]). An elevated daemon refuses the
/// kernel overlay from there: wintun.dll is loaded from the same folder.
fn user_writable_install() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?.display().to_string();
    let profile = user_profile_dir()?;
    super::inside_user_profile(&dir, &profile).then_some(dir)
}

/// Is this process running with an elevated token? (Same query the CLI's
/// platform layer used; kept here so the backend is self-contained.)
pub(crate) fn process_is_elevated() -> bool {
    unsafe {
        unsafe extern "system" {
            fn GetCurrentProcess() -> isize;
            fn OpenProcessToken(h: isize, access: u32, tok: *mut isize) -> i32;
            fn GetTokenInformation(
                tok: isize,
                cls: u32,
                buf: *mut u8,
                len: u32,
                ret: *mut u32,
            ) -> i32;
            fn CloseHandle(h: isize) -> i32;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION: u32 = 20;
        let mut tok: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut ret: u32 = 0;
        let ok = GetTokenInformation(
            tok,
            TOKEN_ELEVATION,
            &mut elevated as *mut u32 as *mut u8,
            std::mem::size_of::<u32>() as u32,
            &mut ret,
        );
        CloseHandle(tok);
        ok != 0 && elevated != 0
    }
}

use super::overlay_svc::{source_from, Source};

/// [`Source`] for this process now.
pub(crate) fn source() -> Source {
    let elevated = process_is_elevated();
    let user_writable = elevated && user_writable_install().is_some();
    // The service query only matters when this process will not own Wintun.
    let service = !(elevated && !user_writable) && super::overlay_svc::serves_this_user();
    source_from(elevated, user_writable, service)
}

/// A kernel overlay device: this process's own Wintun session, or the
/// overlay service's, reached over its pipe.
pub struct KernelTun {
    name: String,
    backend: Backend,
}

enum Backend {
    Own {
        session: Arc<wintun::Session>,
        rx: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
        _reader: std::thread::JoinHandle<()>,
    },
    Service(super::overlay_svc::Attached),
}

/// Create the `name` adapter (or, with `take_existing`, open one of that
/// name), start its session with the largest ring, and give it `cidr` and
/// `mtu`. Shared by an elevated daemon and the overlay service. The service
/// never takes an existing adapter: one of that name belongs to someone else.
pub(crate) fn wintun_adapter(
    name: &str,
    cidr: &str,
    mtu: u32,
    take_existing: bool,
) -> Result<(Arc<wintun::Adapter>, Arc<wintun::Session>)> {
    // The service (which never takes an existing adapter) loads only the
    // pinned DLL.
    let wintun = load_wintun(!take_existing)?;
    // Wintun 0.5 does not surface GetLastError: every adapter/session
    // failure is "Failed to create adapter" / "WintunStartSession failed".
    // The token state is therefore the only reliable separator between the
    // not-elevated case and a genuinely unrelated adapter error.
    let elevated = process_is_elevated();
    let existing = wintun::Adapter::open(&wintun, name);
    let adapter = match existing {
        Ok(a) if take_existing => a,
        Ok(_) => bail!("a network adapter named '{name}' already exists; the overlay service creates its own"),
        Err(_) => wintun::Adapter::create(&wintun, name, "Tunlion", None)
            .map_err(|e| wintun_error(&format!("create Wintun adapter '{name}'"), &e, elevated))?,
    };
    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| wintun_error(&format!("start Wintun session on '{name}'"), &e, elevated))?,
    );
    // Configure addr/mtu via netsh (route for the overlay prefix is add_route's
    // job, called by l3.rs with the device name).
    let (addr, prefixlen) = split_cidr(cidr);
    let proto = if addr.contains(':') { "ipv6" } else { "ipv4" };
    assign_addr(&addr, &prefixlen, name)?;
    // MTU is best-effort (a Wintun default is fine if this fails).
    let _ = netsh(&["interface", proto, "set", "subinterface", name, &format!("mtu={mtu}"), "store=active"]);
    Ok((adapter, session))
}

impl KernelTun {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Open the kernel overlay device carrying `cidr` with `mtu`: this
    /// process's own Wintun adapter `name` when it may own one, else the
    /// overlay service's (which names it).
    pub fn open(name: &str, cidr: &str, mtu: u32) -> Result<KernelTun> {
        match source() {
            Source::Service => {
                let (attached, name) = super::overlay_svc::attach(cidr, mtu)?;
                return Ok(KernelTun { name, backend: Backend::Service(attached) });
            }
            Source::UserWritable => {
                let dir = user_writable_install().unwrap_or_default();
                bail!("{}", super::user_writable_refusal(&dir));
            }
            // Missing: try anyway, so the error says why (not elevated).
            Source::Own | Source::Missing => {}
        }
        let (_adapter, session) = wintun_adapter(name, cidr, mtu, true)?;

        // Blocking ring -> channel: a reader thread feeds recv() so the overlay's
        // async loop never blocks. shutdown() (on Drop) makes receive_blocking()
        // return an error, so the thread exits cleanly.
        let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let rsess = session.clone();
        let reader = std::thread::spawn(move || loop {
            match rsess.receive_blocking() {
                Ok(pkt) => {
                    if tx.send(pkt.bytes().to_vec()).is_err() {
                        break; // receiver dropped (Tun gone)
                    }
                }
                Err(_) => break, // session shut down or adapter removed
            }
        });
        Ok(KernelTun {
            name: name.to_string(),
            backend: Backend::Own { session, rx: Mutex::new(rx), _reader: reader },
        })
    }

    /// Await one IP packet from the reader thread's channel.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let pkt = match &self.backend {
            Backend::Own { rx, .. } => rx.lock().await.recv().await.ok_or_else(|| anyhow::anyhow!("wintun reader stopped"))?,
            Backend::Service(a) => a.recv().await?,
        };
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok(n)
    }

    /// Send one IP packet: allocate from the ring, copy, transmit (non-blocking).
    pub async fn send(&self, packet: &[u8]) -> Result<usize> {
        match &self.backend {
            Backend::Own { session, .. } => inject(session, packet),
            Backend::Service(a) => a.send(packet).await,
        }
    }
}

/// Put one IP packet on a Wintun session's send ring.
pub(crate) fn inject(session: &Arc<wintun::Session>, packet: &[u8]) -> Result<usize> {
    let len = packet.len();
    let mut p = session
        .allocate_send_packet(u16::try_from(len).map_err(|_| anyhow::anyhow!("packet of {len} bytes"))?)
        .map_err(|e| anyhow::anyhow!("wintun allocate_send_packet: {e}"))?;
    p.bytes_mut().copy_from_slice(packet);
    session.send_packet(p);
    Ok(len)
}

// Expose the Wintun device through the overlay's device seam (fully-qualified
// inherent calls: no ambiguity with the trait methods, no accidental recursion).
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
}

impl Drop for KernelTun {
    fn drop(&mut self) {
        // Unblock the reader thread's receive_blocking() so it exits; the adapter is
        // removed when the last Arc<Session>/Adapter drops. A service session
        // ends when its pipe closes (dropping `Attached`).
        if let Backend::Own { session, .. } = &self.backend {
            let _ = session.shutdown();
        }
    }
}

/// Load wintun.dll from an absolute path only: beside tunlion.exe, else
/// System32. System32 is admin-writable only; the folder beside tunlion.exe is
/// only when tunlion is installed there by an administrator (Program Files).
/// A per-user install (the desktop's %LOCALAPPDATA%\tunlion, the CLI
/// installers' folders under the profile) is writable by every program the
/// user runs, so `open` refuses before this when the process is elevated and
/// the exe is inside the profile (`user_writable_install`).
///
/// SECURITY: we deliberately never fall back to the loader's ambient search
/// (`wintun::load()`, which probes the CWD and PATH). This process runs elevated,
/// so honoring CWD/PATH would be a classic DLL-planting privilege-escalation
/// vector - an attacker drops a malicious `wintun.dll` and gets code execution as
/// Administrator. Refuse to run instead.
pub(crate) fn load_wintun(pinned: bool) -> Result<wintun::Wintun> {
    let exe = std::env::current_exe().context("resolve current exe")?;
    let beside = exe.parent().context("exe directory")?.join("wintun.dll");
    // From the system, never the environment (%SystemRoot% is the caller's).
    let system32 = system_dir().join("wintun.dll");
    let dll = if beside.exists() {
        beside
    } else if system32.exists() {
        system32
    } else {
        bail!(
            "{WINTUN_DLL_ABSENT}; refusing to search CWD/PATH (DLL-hijack guard)"
        );
    };
    // The overlay service runs only the wintun.dll tunlion ships, byte for
    // byte (`overlay_svc::wintun_pinned`). The file is held, shared for
    // reading only, from the check through the load: nobody can write,
    // rename or delete it between the two.
    let _held = if pinned {
        use std::io::Read;
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&dll)
            .with_context(|| format!("hold {}", dll.display()))?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes).with_context(|| format!("read {}", dll.display()))?;
        if !super::overlay_svc::wintun_pinned(&bytes) {
            bail!("{} is not the wintun.dll released with tunlion (SHA-256 differs); refusing to load it", dll.display());
        }
        Some(f)
    } else {
        None
    };
    unsafe { wintun::load_from_path(&dll) }.map_err(|e| anyhow::anyhow!("load {}: {e}", dll.display()))
}

/// Turn a Wintun adapter/session error into the text `l3` classifies.
///
/// The classifier itself (`tun::classify_wintun_failure`) lives one module up,
/// so its three-way mapping is unit-tested on every runner; this backend's job
/// is to emit the elevation marker accurately.
///
/// Wintun 0.5 discards the Win32 error behind `WintunCreateAdapter` and
/// `WintunStartSession` ("Failed to create adapter"), so an `ERROR_ACCESS_DENIED`
/// string is not available to match on. The process token is: a failure while
/// not elevated is the elevation case, and a failure while elevated keeps its
/// own text rather than being dressed up as a cause we did not identify.
fn wintun_error(context: &str, e: &dyn std::fmt::Display, elevated: bool) -> anyhow::Error {
    let text = e.to_string();
    if elevated {
        anyhow::anyhow!("{context}: {text}")
    } else {
        anyhow::anyhow!("{context}: {text}. The {WINTUN_NOT_ELEVATED}.")
    }
}

/// Split `addr/prefixlen`; a bare address defaults to a host route (/128 or /32).
pub(crate) fn split_cidr(cidr: &str) -> (String, String) {
    match cidr.split_once('/') {
        Some((a, p)) => (a.to_string(), p.to_string()),
        None => (cidr.to_string(), if cidr.contains(':') { "128".into() } else { "32".into() }),
    }
}

/// Route `cidr` at `dev` (the overlay prefix -> the Wintun adapter). An existing
/// identical route ("already exists") is treated as success.
pub fn add_route(cidr: &str, dev: &str) -> Result<()> {
    if super::overlay_svc::attached() {
        return super::overlay_svc::request(&format!("route add {cidr}"));
    }
    netsh_route_add(cidr, dev)
}

/// The netsh half of [`add_route`], also the overlay service's.
pub(crate) fn netsh_route_add(cidr: &str, dev: &str) -> Result<()> {
    let proto = if cidr.contains(':') { "ipv6" } else { "ipv4" };
    let out = netsh_command()
        .args(["interface", proto, "add", "route", cidr, &format!("interface={dev}"), "store=active"])
        .output()
        .context("exec netsh")?;
    if !out.status.success() {
        // netsh writes diagnostics to stdout, so check both streams.
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !msg.to_lowercase().contains("already exists") {
            bail!("netsh add route {cidr} interface={dev}: {}", msg.trim());
        }
    }
    Ok(())
}

/// Withdraw a route previously installed by `add_route`.
///
/// A route that is already gone is SUCCESS, not an error: reconciliation runs on
/// every advertisement, and a peer that withdraws a prefix twice must not turn
/// into a stream of failures.
pub fn del_route(cidr: &str, dev: &str) -> Result<()> {
    if super::overlay_svc::attached() {
        return super::overlay_svc::request(&format!("route del {cidr}"));
    }
    netsh_route_del(cidr, dev)
}

/// The netsh half of [`del_route`], also the overlay service's.
pub(crate) fn netsh_route_del(cidr: &str, dev: &str) -> Result<()> {
    let proto = if cidr.contains(':') { "ipv6" } else { "ipv4" };
    let out = netsh_command()
        .args(["interface", proto, "delete", "route", cidr, &format!("interface={dev}")])
        .output()
        .context("exec netsh delete route")?;
    if !out.status.success() {
        // netsh writes diagnostics to stdout, so check both streams.
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !msg.contains("Element not found") && !msg.contains("not found") {
            bail!("netsh {proto} delete route {cidr}: {}", msg.trim());
        }
    }
    Ok(())
}

/// Assign an ADDITIONAL address `cidr` to `dev` (the node's v4 overlay address
/// alongside the primary v6 ULA). `set` first (idempotent for an existing adapter),
/// then `add`, mirroring `open`.
pub fn add_addr(cidr: &str, dev: &str) -> Result<()> {
    if super::overlay_svc::attached() {
        return super::overlay_svc::request(&format!("addr {cidr}"));
    }
    add_addr_here(cidr, dev)
}

/// The netsh half of [`add_addr`], also the overlay service's.
pub(crate) fn add_addr_here(cidr: &str, dev: &str) -> Result<()> {
    let (addr, prefixlen) = split_cidr(cidr);
    assign_addr(&addr, &prefixlen, dev)
}

/// Put `addr/prefixlen` on `dev` and PROVE it is there.
///
/// IPv4 is configured STATICALLY with its own syntax (`name=`, `source=static`,
/// an explicit mask). The old shared form, `ipv4 set|add address interface=X
/// address=A/32`, is a syntax error for IPv4 (`interface` is IPv6's tag), and
/// netsh reports that error with exit status 0: observed on a real Windows
/// runner with the released commands. So no address was ever set, Windows put
/// an APIPA 169.254.x address on the adapter, native IPv4 failed, and the v4
/// prefix route (installed only after this returned Ok) made it look
/// configured (incident: a Windows device, 0.9.0 d7d62d3). IPv6 keeps its form, which
/// works.
///
/// Success is the address actually listed on the adapter, never netsh's exit
/// status (which is 0 even for a rejected command): the listing is read back
/// (briefly waiting for readiness) and a missing address is an error carrying
/// the captured output.
pub(crate) fn assign_addr(addr: &str, prefixlen: &str, dev: &str) -> Result<()> {
    let v6 = addr.contains(':');
    let proto = if v6 { "ipv6" } else { "ipv4" };
    if v6 {
        let addr_spec = format!("address={addr}/{prefixlen}");
        let iface = format!("interface={dev}");
        netsh(&["interface", proto, "set", "address", &iface, &addr_spec])
            .or_else(|_| netsh(&["interface", proto, "add", "address", &iface, &addr_spec]))
            .with_context(|| format!("netsh set address {addr}/{prefixlen} on {dev}"))?;
    } else {
        let set = ipv4_static_args("set", dev, addr, prefixlen)?;
        let add = ipv4_static_args("add", dev, addr, prefixlen)?;
        let set_ref: Vec<&str> = set.iter().map(String::as_str).collect();
        let add_ref: Vec<&str> = add.iter().map(String::as_str).collect();
        netsh(&set_ref)
            .or_else(|_| netsh(&add_ref))
            .with_context(|| format!("netsh static IPv4 {addr}/{prefixlen} on {dev}"))?;
    }
    verify_listed(proto, dev, addr)
}

/// Read `dev`'s address list back until `addr` appears (DAD/readiness can lag
/// the configuration call), or fail with what the adapter actually shows.
fn verify_listed(proto: &str, dev: &str, addr: &str) -> Result<()> {
    let mut last = String::new();
    for attempt in 0..20 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        let out = netsh_command()
            // Positional name: ipv4 takes `name=` and ipv6 `interface=`, but
            // both accept the bare adapter name.
            .args(["interface", proto, "show", "addresses", dev])
            .output()
            .context("exec netsh show addresses")?;
        last = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        if address_listed(&last, addr) {
            return Ok(());
        }
    }
    bail!(
        "{proto} address {addr} is not on {dev} after configuration (netsh reported success). Adapter shows: {}",
        last.split_whitespace().collect::<Vec<_>>().join(" ")
    )
}

/// The netsh arguments that make `addr/prefixlen` the adapter's STATIC IPv4.
/// `verb` is `set` (replaces the v4 config of OUR adapter and disables DHCP) or
/// `add` (fallback). Pure, so the exact command is pinned by tests.
fn ipv4_static_args(verb: &str, dev: &str, addr: &str, prefixlen: &str) -> Result<Vec<String>> {
    let mask = prefix_to_mask(prefixlen)?;
    let mut args = vec![
        "interface".to_string(),
        "ipv4".to_string(),
        verb.to_string(),
        "address".to_string(),
        format!("name={dev}"),
    ];
    if verb == "set" {
        args.push("source=static".to_string());
    }
    args.push(format!("address={addr}"));
    args.push(format!("mask={mask}"));
    Ok(args)
}

/// `32` -> `255.255.255.255`, `15` -> `255.254.0.0`. Pure.
fn prefix_to_mask(prefixlen: &str) -> Result<String> {
    let bits: u32 = prefixlen
        .trim()
        .parse()
        .ok()
        .filter(|b| *b <= 32)
        .ok_or_else(|| anyhow::anyhow!("invalid IPv4 prefix length '{prefixlen}'"))?;
    let mask: u32 = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Ok(std::net::Ipv4Addr::from(mask).to_string())
}

/// Is `addr` one of the addresses in a netsh listing? Whole-token match, so
/// 198.18.194.14 is not mistaken for 198.18.194.149. Language-independent: it
/// looks for the address itself, not for a localized label. Pure.
fn address_listed(listing: &str, addr: &str) -> bool {
    let want = addr.trim().to_ascii_lowercase();
    listing
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '"' | '%'))
        .map(|t| t.trim_end_matches(|c| c == '.' || c == ':').to_ascii_lowercase())
        .map(|t| t.split('/').next().unwrap_or_default().to_string())
        .any(|t| t == want)
}

/// Windows has no capability model: the kernel overlay is an elevated
/// daemon's own Wintun adapter or the overlay service's. Guide; the real
/// check is the open.
pub fn ensure_net_admin_for_l3() -> bool {
    if matches!(source(), Source::Own | Source::Service) {
        return true;
    }
    eprintln!(
        "  L3 on Windows needs {}.",
        super::kernel_overlay_how(super::OverlayPlatform::Windows)
    );
    true
}

/// The service is offered by `up --install` and the desktop installer, not
/// at `init`, so there is nothing to offer there.
pub fn l3_grant_pending() -> Option<String> {
    None
}

/// What blocks the kernel overlay whatever is granted: an elevated daemon
/// running from a folder the user can change, with no overlay service to
/// ask (`open` refuses it there).
pub fn l3_blocker() -> Option<String> {
    match source() {
        Source::UserWritable => user_writable_install().map(|dir| super::user_writable_refusal(&dir)),
        _ => None,
    }
}

/// The kernel-TUN right ([`source`]): an elevated daemon outside the user's
/// folders, or the overlay service installed for this user, has it; a
/// standard user without the service can get it with one approval.
pub fn kernel_rights() -> super::KernelRights {
    match source() {
        Source::Own | Source::Service => super::KernelRights::Present,
        Source::UserWritable => super::KernelRights::Unavailable,
        Source::Missing => super::KernelRights::Missing,
    }
}

/// The System32 folder, from the system (never PATH or the environment):
/// every program the overlay service or an elevated daemon runs comes from
/// here, so a planted `netsh.exe` or `powershell.exe` on PATH is never run.
pub(crate) fn system_dir() -> std::path::PathBuf {
    unsafe extern "system" {
        fn GetSystemDirectoryW(buf: *mut u16, len: u32) -> u32;
    }
    let mut buf = [0u16; 512];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let dir = if n > 0 && n < buf.len() { String::from_utf16_lossy(&buf[..n]) } else { r"C:\Windows\System32".to_string() };
    std::path::PathBuf::from(dir)
}

/// `netsh`, by its absolute System32 path.
pub(crate) fn netsh_command() -> std::process::Command {
    crate::l3::command(system_dir().join("netsh.exe"))
}

/// Windows PowerShell, by its absolute System32 path.
pub(crate) fn powershell() -> std::process::Command {
    crate::l3::command(system_dir().join(r"WindowsPowerShell\v1.0\powershell.exe"))
}

fn netsh(args: &[&str]) -> Result<()> {
    let out = netsh_command().args(args).output().context("exec netsh")?;
    if !out.status.success() {
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        bail!("netsh {}: {}", args.join(" "), msg.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l3::tun::{classify_wintun_failure, WintunFailure};

    /// The backend has to emit the marker the cross-platform classifier keys
    /// on. Wintun gives no Win32 detail, so the token state is the signal.
    #[test]
    fn a_non_elevated_process_emits_the_not_elevated_marker() {
        let denied = wintun_error(
            "create Wintun adapter 'tunlion0'",
            &"Failed to create adapter",
            false,
        );
        assert_eq!(
            classify_wintun_failure(&denied.to_string()),
            Some(WintunFailure::NotElevated),
            "{denied}"
        );
        assert!(denied.to_string().contains(WINTUN_NOT_ELEVATED), "{denied}");
    }

    /// An elevated process that still fails is NOT an elevation problem: the
    /// OS text is what the operator needs, even when it is only Wintun's
    /// unhelpful "Failed to create adapter".
    #[test]
    fn an_elevated_adapter_error_stays_other() {
        let e = wintun_error(
            "create Wintun adapter 'tunlion0'",
            &"Failed to create adapter",
            true,
        );
        assert_eq!(classify_wintun_failure(&e.to_string()), Some(WintunFailure::Other));
        assert!(!e.to_string().contains(WINTUN_NOT_ELEVATED), "{e}");
    }

    /// The absent-DLL error text is the marker itself.
    #[test]
    fn a_missing_dll_is_classified_as_absent() {
        let raw = format!("{WINTUN_DLL_ABSENT}; refusing to search CWD/PATH (DLL-hijack guard)");
        assert_eq!(classify_wintun_failure(&raw), Some(WintunFailure::DllAbsent));
    }
}

#[cfg(test)]
mod v4_assignment_tests {
    use super::{address_listed, ipv4_static_args, prefix_to_mask};

    #[test]
    fn masks_are_exact() {
        assert_eq!(prefix_to_mask("32").unwrap(), "255.255.255.255");
        assert_eq!(prefix_to_mask("15").unwrap(), "255.254.0.0");
        assert_eq!(prefix_to_mask("0").unwrap(), "0.0.0.0");
        assert!(prefix_to_mask("33").is_err());
        assert!(prefix_to_mask("x").is_err());
    }

    #[test]
    fn ipv4_is_configured_statically_with_an_explicit_mask() {
        assert_eq!(
            ipv4_static_args("set", "tunlion0", "198.18.194.149", "32").unwrap(),
            ["interface", "ipv4", "set", "address", "name=tunlion0", "source=static", "address=198.18.194.149", "mask=255.255.255.255"]
        );
        // the fallback adds the same address without touching the source mode
        assert_eq!(
            ipv4_static_args("add", "tunlion0", "198.18.194.149", "32").unwrap(),
            ["interface", "ipv4", "add", "address", "name=tunlion0", "address=198.18.194.149", "mask=255.255.255.255"]
        );
        // never the old form. Observed on a real windows-latest runner with the
        // released 0.9.1 commands: `netsh interface ipv4 set|add address
        // interface=tunlion0 address=A/32` prints "'interface' is not a valid
        // argument for this command" and still EXITS 0, so nothing was set and
        // nothing failed. IPv4 takes `name=`; `interface=` is IPv6's tag.
        for verb in ["set", "add"] {
            let args = ipv4_static_args(verb, "tunlion0", "198.18.194.149", "32").unwrap();
            assert!(!args.iter().any(|a| a.starts_with("interface=")), "{args:?}");
            assert!(!args.iter().any(|a| a.contains('/')), "{args:?}");
        }
    }

    #[test]
    fn a_listing_proves_the_exact_address_only() {
        let listing = "Configuration for interface \"tunlion0\"\n    DHCP enabled: No\n    IP Address: 198.18.194.149\n    Subnet Prefix: 198.18.194.149/32 (mask 255.255.255.255)\n";
        assert!(address_listed(listing, "198.18.194.149"));
        assert!(!address_listed(listing, "198.18.194.14"), "a prefix of the real address must not match");
        // the incident's state: only an APIPA address is present
        assert!(!address_listed("IP Address: 169.254.9.236", "198.18.194.149"));
        // IPv6 listings carry a zone or prefix suffix
        assert!(address_listed("Address fdf1:1af7:c30d:b813:b4f2:4f9d:b10b:8f34 Parameters", "fdf1:1af7:c30d:b813:b4f2:4f9d:b10b:8f34"));
        assert!(address_listed("fe80::1%48", "fe80::1"));
    }
}

