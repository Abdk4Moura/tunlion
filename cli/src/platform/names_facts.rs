//! What `tunlion doctor` and `tunlion status` read about device names on
//! this host: whether the system resolver can be told about the mesh at all,
//! and whether the running daemon's registration is in place now (read from
//! the OS, never assumed). Both arms of every platform branch are here.

/// What decides whether device names resolve system-wide here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Resolver {
    /// Linux: systemd-resolved runs. Elsewhere true.
    pub resolved: bool,
    /// Linux: the host's lookups go through it with its search list:
    /// /etc/resolv.conf IS resolved's stub file (a static copy that merely
    /// lists 127.0.0.53 keeps a stale search list, so bare names never reach
    /// us), or nsswitch asks resolved. Elsewhere true.
    pub in_path: bool,
    /// The OS holds our registration now: the responder on tunlion0 (Linux),
    /// our NRPT rule (Windows), a resolver at the responder (macOS).
    pub registered: bool,
}

/// The responder's address as the OS tools print it.
const RESPONDER: &str = "fdf1:1af7:c30d::53";

pub(crate) fn resolver() -> Resolver {
    #[cfg(target_os = "linux")]
    {
        let resolved = std::path::Path::new("/run/systemd/resolve/resolv.conf").exists();
        let stub_file = std::fs::read_to_string("/run/systemd/resolve/stub-resolv.conf").unwrap_or_default();
        let stub = !stub_file.is_empty() && std::fs::read_to_string("/etc/resolv.conf").ok().as_deref() == Some(stub_file.as_str());
        let nss = std::fs::read_to_string("/etc/nsswitch.conf")
            .map(|t| t.lines().any(|l| l.trim_start().starts_with("hosts:") && l.split_whitespace().any(|w| w == "resolve")))
            .unwrap_or(false);
        let registered = super::command("resolvectl")
            .args(["dns", filament_peerloop::mesh::IFNAME])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(RESPONDER))
            .unwrap_or(false);
        Resolver { resolved, in_path: stub || nss, registered }
    }
    #[cfg(windows)]
    {
        let registered = super::command("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", "@(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'tunlion' }).Count"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().unwrap_or(0) > 0)
            .unwrap_or(false);
        Resolver { resolved: true, in_path: true, registered }
    }
    #[cfg(target_os = "macos")]
    {
        let registered = super::command("/usr/sbin/scutil")
            .arg("--dns")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(RESPONDER))
            .unwrap_or(false);
        Resolver { resolved: true, in_path: true, registered }
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    Resolver::default()
}
