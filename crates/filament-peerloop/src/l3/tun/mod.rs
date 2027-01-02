//! Cross-platform L3 TUN device + privilege/route helpers.
//!
//! The overlay data plane (`l3.rs`) is written against one small surface and never
//! sees OS specifics: the `Tun` type (`open`/`name`/`recv`/`send`, moving raw IP
//! packets), `add_route` (point the overlay prefix at the device), and the
//! privilege helpers (`ensure_net_admin_for_l3`). Each OS
//! supplies a backend that implements exactly that surface:
//!
//! - Linux (`linux`):  `/dev/net/tun` + `TUNSETIFF` ioctl, iproute2, CAP_NET_ADMIN.
//! - macOS (`macos`):  `utun` via a PF_SYSTEM control socket, `ifconfig`/`route`, root
//!   or the network helper (`utun_helper`).
//! - Windows (`windows`): Wintun (`wintun.dll`), the IP Helper API, Administrator.
//!
//! `recv`/`send` always exchange bare IP packets with `l3.rs`; any per-OS framing
//! (macOS prepends a 4-byte address-family header, Linux with IFF_NO_PI does not)
//! is added/stripped inside the backend so the overlay logic stays portable.

/// The overlay's packet endpoint, abstracted so `l3.rs` is agnostic to HOW bare IP
/// packets reach the wire. `KernelTun` (below) is the privileged backend that hands
/// packets to the OS stack via a kernel TUN; a userspace smoltcp `NetstackTun`
/// (added later) implements the same surface with ZERO privilege. `recv` yields an
/// OUTBOUND packet the local stack wants sent to a peer (l3.rs routes it by dest IP
/// to that peer's datagram transport); `send` injects a peer's INBOUND packet into
/// the local stack. Byte-exact bare IP in both directions (per-OS framing, e.g.
/// macOS's 4-byte AF header, is added/stripped inside the backend).
#[async_trait::async_trait]
pub trait TunDevice: Send + Sync {
    /// The interface name (Linux honors `tunlion0`; macOS assigns `utunN`).
    fn name(&self) -> &str;
    /// Await the next OUTBOUND bare IP packet the local stack wants on the wire.
    async fn recv(&self, buf: &mut [u8]) -> anyhow::Result<usize>;
    /// Inject one INBOUND bare IP packet (received from a peer) into the local stack.
    async fn send(&self, packet: &[u8]) -> anyhow::Result<usize>;
    /// The kernel interface index of the device this process opened, read
    /// while its descriptor was held: what makes an interface of this name
    /// ours rather than another process's. `None` where the backend has no
    /// kernel interface it can name by index.
    fn index(&self) -> Option<u32> {
        None
    }
}

/// The kernel's index for interface `name` now, or `None` if there is none.
#[cfg(unix)]
pub fn interface_index(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: if_nametoindex reads a NUL-terminated interface name.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// Why the Windows Wintun backend could not start.
///
/// Classified from the backend's error text only, so the mapping is pure and
/// unit-tested on every runner rather than only on windows-latest. The Windows
/// backend (`tun::windows`) emits [`WINTUN_DLL_ABSENT`] or
/// [`WINTUN_NOT_ELEVATED`]; `l3::diagnose_tun_failure` turns the variant into
/// the operator's next command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WintunFailure {
    /// No wintun.dll beside tunlion.exe and none in System32.
    DllAbsent,
    /// The DLL is present, but adapter creation/session start was denied
    /// because the process is not elevated.
    NotElevated,
    /// Refused before loading Wintun: the daemon runs as Administrator from a
    /// folder this user can change ([`user_writable_refusal`]).
    UserWritable,
    /// Wintun failed for some other reason. Its own error text is the whole
    /// story and must be kept verbatim.
    Other,
}

pub use crate::mesh::{
    host_overlay_mode, kernel_overlay_how, overlay_mode, KernelRights, OverlayPlatform,
    OverlayPreference,
};

/// Marker in the load error: neither trusted location has a wintun.dll.
pub const WINTUN_DLL_ABSENT: &str = "wintun.dll not found next to tunlion.exe or in System32";
/// Marker in the adapter error: Windows refused because the process is not
/// elevated. Matched case-insensitively by [`classify_wintun_failure`].
pub const WINTUN_NOT_ELEVATED: &str = "process is not elevated";
/// Marker in the refusal [`user_writable_refusal`] builds.
pub const WINTUN_USER_WRITABLE: &str = "is in a folder this Windows user can change";

/// One Windows path, for comparing: lowercase, `\\` separators, no `\\?\`
/// prefix, no trailing separator. Pure.
fn win_path_key(p: &str) -> String {
    let p = p.replace('/', "\\").to_lowercase();
    let p = p.strip_prefix("\\\\?\\unc\\").map(|r| format!("\\\\{r}")).unwrap_or(p);
    let p = p.strip_prefix("\\\\?\\").map(str::to_string).unwrap_or(p);
    p.trim_end_matches('\\').to_string()
}

/// Is `dir` the user's profile folder or inside it? Everything under the
/// profile (AppData\Local, where the desktop and the CLI installers put
/// tunlion, AppData\Roaming, the default TEMP, %USERPROFILE%\bin) is writable by
/// every program the user runs without elevation. Pure.
pub fn inside_user_profile(dir: &str, profile: &str) -> bool {
    let (d, p) = (win_path_key(dir), win_path_key(profile));
    !p.is_empty() && (d == p || d.starts_with(&format!("{p}\\")))
}

/// Why an elevated daemon refuses the kernel overlay when its tunlion.exe
/// (and the wintun.dll beside it) live in `dir`, a folder the user can change:
/// any program the user runs could replace either file and so run as
/// Administrator. The one sentence; `kernel_overlay_how` says what is safe.
pub fn user_writable_refusal(dir: &str) -> String {
    format!(
        "tunlion.exe {WINTUN_USER_WRITABLE} ({dir}); run as Administrator from there, any program \
         you run could replace it or wintun.dll and act as Administrator, so the kernel overlay \
         is refused"
    )
}

impl WintunFailure {
    /// What went wrong, without advice.
    pub fn cause(self) -> &'static str {
        match self {
            Self::DllAbsent => {
                "wintun.dll is missing: it is not beside tunlion.exe and not in System32"
            }
            Self::NotElevated => {
                "wintun.dll is present, but Windows refused to create the adapter because the \
                 process is not elevated"
            }
            Self::UserWritable => {
                "tunlion.exe runs as Administrator from a folder this user can change, so it does \
                 not load wintun.dll"
            }
            Self::Other => "Wintun could not create the adapter",
        }
    }

    /// The exact next step. `Other` has none: the OS error is the actionable
    /// text, and inventing a cause we did not identify would be worse.
    pub fn advice(self) -> String {
        match self {
            Self::DllAbsent => format!(
                "Place WireGuard's signed wintun.dll beside tunlion.exe, or reinstall from the \
                 official release: {}",
                self.command().unwrap_or("")
            ),
            Self::NotElevated | Self::UserWritable => format!(
                "The kernel overlay on Windows needs {}",
                kernel_overlay_how(OverlayPlatform::Windows)
            ),
            Self::Other => String::new(),
        }
    }

    /// The copyable command from [`advice`](Self::advice), when the fix is one
    /// command. `NotElevated`'s fix is two steps, said by [`kernel_overlay_how`].
    pub fn command(self) -> Option<&'static str> {
        match self {
            Self::DllAbsent => Some("irm https://tunlion.autumated.com/install.ps1 | iex"),
            Self::NotElevated | Self::UserWritable | Self::Other => None,
        }
    }
}

/// Classify a Windows kernel-backend error from its text. Returns `None` for
/// errors that are not Wintun failures, so the other platform diagnoses in
/// `l3::diagnose_tun_failure` are untouched.
pub fn classify_wintun_failure(err: &str) -> Option<WintunFailure> {
    let e = err.to_ascii_lowercase();
    if !e.contains("wintun") {
        return None;
    }
    if e.contains(&WINTUN_DLL_ABSENT.to_ascii_lowercase()) {
        Some(WintunFailure::DllAbsent)
    } else if e.contains(&WINTUN_USER_WRITABLE.to_ascii_lowercase()) {
        Some(WintunFailure::UserWritable)
    } else if e.contains(&WINTUN_NOT_ELEVATED.to_ascii_lowercase()) {
        Some(WintunFailure::NotElevated)
    } else {
        Some(WintunFailure::Other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Case (a): no DLL in either trusted location. The fix is a file, not a
    /// privilege, so the command is the official reinstall.
    #[test]
    fn a_missing_dll_points_at_the_signed_dll_or_reinstall() {
        let raw = format!(
            "load wintun.dll: {WINTUN_DLL_ABSENT}; refusing to search CWD/PATH (DLL-hijack guard)"
        );
        let w = classify_wintun_failure(&raw).expect("a wintun error");
        assert_eq!(w, WintunFailure::DllAbsent);
        assert!(w.cause().contains("not beside tunlion.exe"), "{}", w.cause());
        assert_eq!(
            w.command(),
            Some("irm https://tunlion.autumated.com/install.ps1 | iex")
        );
        assert!(w.advice().contains("signed wintun.dll"), "{}", w.advice());
        assert!(w.advice().contains("install.ps1"), "{}", w.advice());
    }

    /// Case (b): the DLL is there, adapter creation was denied. Bundling the
    /// DLL again would not help; the operator needs the overlay service.
    #[test]
    fn a_denied_adapter_points_at_the_service_or_an_admin_shell() {
        let raw = format!(
            "create Wintun adapter 'tunlion0': Failed to create adapter. The \
             {WINTUN_NOT_ELEVATED}."
        );
        let w = classify_wintun_failure(&raw).expect("a wintun error");
        assert_eq!(w, WintunFailure::NotElevated);
        assert!(w.cause().contains("not elevated"), "{}", w.cause());
        assert_eq!(w.command(), None);
        assert!(w.advice().contains(kernel_overlay_how(OverlayPlatform::Windows)), "{}", w.advice());
        assert!(w.advice().contains("overlay service") && w.advice().contains("tunlion up --install"), "{}", w.advice());
        // The one thing it must NOT say is "the DLL is missing".
        assert!(!w.advice().contains("wintun.dll is missing"), "{}", w.advice());
    }

    /// Case (c): an unrelated adapter error. Keep the OS text and invent no fix.
    #[test]
    fn an_unrelated_adapter_error_keeps_its_os_text() {
        let raw = "create Wintun adapter 'tunlion0': Failed to create adapter";
        let w = classify_wintun_failure(raw).expect("a wintun error");
        assert_eq!(w, WintunFailure::Other);
        assert_eq!(w.command(), None);
        assert_eq!(w.advice(), "");
    }

    /// An elevated daemon in the user's profile (the desktop's per-user
    /// install, the CLI installers) is refused; Program Files is not.
    #[test]
    fn an_install_inside_the_user_profile_is_user_writable() {
        let profile = r"C:\Users\Ann";
        for dir in [
            r"C:\Users\Ann\AppData\Local\tunlion",
            r"\\?\C:\Users\ann\AppData\Local\Programs\bin",
            r"c:/users/ANN/bin/",
            r"C:\Users\Ann",
        ] {
            assert!(inside_user_profile(dir, profile), "{dir}");
        }
        for dir in [r"C:\Program Files\tunlion", r"C:\Users\Anne\bin", r"C:\Users", r"D:\a\_temp\bin"] {
            assert!(!inside_user_profile(dir, profile), "{dir}");
        }
        assert!(!inside_user_profile(r"C:\Users\Ann\x", ""), "no profile known: nothing matches");
    }

    /// The refusal classifies as its own case, names the folder, and its
    /// advice is the one Windows hint (the overlay service).
    #[test]
    fn a_user_writable_refusal_says_why_and_what_is_safe() {
        let raw = user_writable_refusal(r"C:\Users\Ann\AppData\Local\tunlion");
        let w = classify_wintun_failure(&raw).expect("a wintun error");
        assert_eq!(w, WintunFailure::UserWritable);
        assert!(raw.contains(r"C:\Users\Ann\AppData\Local\tunlion") && raw.contains("replace it or wintun.dll"), "{raw}");
        assert!(w.advice().contains(kernel_overlay_how(OverlayPlatform::Windows)), "{}", w.advice());
        assert!(kernel_overlay_how(OverlayPlatform::Windows).contains("overlay service"));
    }

    /// The classifier is also called from the non-Windows diagnosis path, so a
    /// Linux error must never be claimed as a Wintun failure.
    #[test]
    fn a_non_wintun_error_is_not_classified() {
        assert_eq!(
            classify_wintun_failure("open /dev/net/tun: No such file or directory"),
            None
        );
        assert_eq!(classify_wintun_failure("TUNSETIFF: Operation not permitted"), None);
    }

}

// Adopt an already-open TUN descriptor (Android VpnService, and testable on
// any Unix host). Platform-independent bare-IP framing on top of AsyncFd.
#[cfg(unix)]
mod fd;

// Userspace (zero-privilege) overlay backend. Platform-independent (pure smoltcp,
// no OS device). Selected by l3.rs when there is no kernel TUN.
mod netstack;
pub use netstack::{NetstackListener, NetstackStream, NetstackTun};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{add_addr, add_route, del_route, ensure_net_admin_for_l3, kernel_rights, l3_blocker, l3_grant_pending, KernelTun};
#[cfg(target_os = "linux")]
pub(crate) use linux::raise_net_admin_ambient;

#[cfg(target_os = "macos")]
mod macos;
// The macOS network helper's protocol and policy. Pure parts compile (and are
// tested) everywhere; the socket and utun shell is macOS-only.
pub mod utun_helper;
// The protocol, policy and staleness wording both privileged helpers share
// (the macOS network helper above, the Windows overlay service below).
pub mod helper;
#[cfg(unix)]
pub mod label_record;
#[cfg(target_os = "macos")]
pub use macos::{add_addr, add_addr_async, add_route, add_route_async, del_route, del_route_async, ensure_net_admin_for_l3, exit_request, exit_status, kernel_rights, physical_interface_index, l3_blocker, l3_grant_pending, set_mesh_dns, set_mesh_dns_async, KernelTun};

#[cfg(target_os = "macos")]
pub async fn open_kernel_tun_async(requested: &str, cidr: &str, mtu: u32) -> anyhow::Result<KernelTun> {
    KernelTun::open_async(requested, cidr, mtu).await
}

#[cfg(not(target_os = "macos"))]
pub async fn open_kernel_tun_async(requested: &str, cidr: &str, mtu: u32) -> anyhow::Result<KernelTun> {
    let (requested, cidr) = (requested.to_string(), cidr.to_string());
    tokio::task::spawn_blocking(move || KernelTun::open(&requested, &cidr, mtu))
        .await
        .map_err(|e| anyhow::anyhow!("tun open task failed: {e}"))?
}

#[cfg(not(target_os = "macos"))]
pub async fn add_route_async(cidr: &str, dev: &str) -> anyhow::Result<()> {
    let (cidr, dev) = (cidr.to_string(), dev.to_string());
    tokio::task::spawn_blocking(move || add_route(&cidr, &dev))
        .await
        .map_err(|e| anyhow::anyhow!("route task failed: {e}"))?
}

#[cfg(not(target_os = "macos"))]
pub async fn del_route_async(cidr: &str, dev: &str) -> anyhow::Result<()> {
    let (cidr, dev) = (cidr.to_string(), dev.to_string());
    tokio::task::spawn_blocking(move || del_route(&cidr, &dev))
        .await
        .map_err(|e| anyhow::anyhow!("route task failed: {e}"))?
}

#[cfg(not(target_os = "macos"))]
pub async fn add_addr_async(cidr: &str, dev: &str) -> anyhow::Result<()> {
    let (cidr, dev) = (cidr.to_string(), dev.to_string());
    tokio::task::spawn_blocking(move || add_addr(&cidr, &dev))
        .await
        .map_err(|e| anyhow::anyhow!("addr task failed: {e}"))?
}

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub use android::{add_addr, add_route, clear_vpn_fd, del_route, ensure_net_admin_for_l3, install_vpn_fd, kernel_rights, l3_blocker, l3_grant_pending, KernelTun};

#[cfg(target_os = "windows")]
pub(crate) mod windows;
// The Windows overlay service's protocol, framing and access rules. Pure
// parts compile (and are tested) everywhere; the pipe and Wintun shell is
// Windows-only.
pub mod overlay_svc;
#[cfg(target_os = "windows")]
pub use windows::{add_addr, add_route, del_route, ensure_net_admin_for_l3, kernel_rights, l3_blocker, l3_grant_pending, KernelTun};

/// Does a separate process (the macOS network helper) hand this daemon its
/// kernel device, rather than the daemon creating it with its own rights?
#[cfg(target_os = "macos")]
pub fn device_from_helper() -> bool {
    !macos::is_root()
}

#[cfg(not(target_os = "macos"))]
pub fn device_from_helper() -> bool {
    false
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "android", target_os = "windows")))]
pub fn kernel_rights() -> KernelRights {
    KernelRights::Unavailable
}
