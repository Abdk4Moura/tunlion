//! Whether device names resolve system-wide on this host: the one decision
//! `tunlion doctor`, `tunlion status` and the daemon's own startup line all
//! read, so no two of them can disagree (a host whose /etc/resolv.conf is not
//! systemd-resolved's stub file had the daemon say "`<device>` ... resolve on
//! this host" while `status` and `doctor` said bare names never reach it).
//!
//! The facts are read by the caller (the daemon from its registration, the CLI
//! from the OS); [`reach`] is pure, and so is [`lookups_use_resolved`].

/// What decides whether device names resolve system-wide here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostResolver {
    /// Linux: systemd-resolved runs. Elsewhere true.
    pub resolved: bool,
    /// Linux: the host's lookups go through it with its search list:
    /// /etc/resolv.conf IS resolved's stub file (a static copy that merely
    /// lists 127.0.0.53 keeps a stale search list, so bare names never reach
    /// us), or nsswitch asks resolved. Elsewhere true.
    pub in_path: bool,
    /// The OS holds our registration now.
    pub registered: bool,
}

/// How far device names reach on this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Linux without systemd-resolved: only tunlion's own commands.
    ToolsOnly,
    /// Registered, but the host's lookups bypass systemd-resolved's search
    /// list: full names may resolve, bare names never do.
    Partial,
    /// The OS does not hold the registration.
    NotRegistered,
    /// `<device>` and `<device>.<mesh>` resolve for every program here.
    SystemWide,
}

/// The verdict for `os` (`std::env::consts::OS`). Pure.
pub fn reach(os: &str, r: &HostResolver) -> Reach {
    if os == "linux" && !r.resolved {
        return Reach::ToolsOnly;
    }
    if os == "linux" && !r.in_path {
        return Reach::Partial;
    }
    if !r.registered {
        return Reach::NotRegistered;
    }
    Reach::SystemWide
}

/// Do the host's lookups go through systemd-resolved with its search list?
/// `etc_resolv` is /etc/resolv.conf, `stub` resolved's stub file, `nsswitch`
/// /etc/nsswitch.conf (each `None` when unreadable). Pure.
pub fn lookups_use_resolved(etc_resolv: Option<&str>, stub: Option<&str>, nsswitch: Option<&str>) -> bool {
    let stub_file = stub.is_some_and(|s| !s.is_empty() && etc_resolv == Some(s));
    let nss = nsswitch.is_some_and(|t| {
        t.lines().any(|l| l.trim_start().starts_with("hosts:") && l.split_whitespace().any(|w| w == "resolve"))
    });
    stub_file || nss
}

/// Linux: (systemd-resolved runs, the host's lookups go through it), read
/// from the files. Blocking: call it off the async workers.
#[cfg(target_os = "linux")]
pub fn linux_lookup_path_blocking() -> (bool, bool) {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let resolved = std::path::Path::new("/run/systemd/resolve/resolv.conf").exists();
    let in_path = lookups_use_resolved(
        read("/etc/resolv.conf").as_deref(),
        read("/run/systemd/resolve/stub-resolv.conf").as_deref(),
        read("/etc/nsswitch.conf").as_deref(),
    );
    (resolved, in_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resolv_conf_that_is_not_the_stub_keeps_bare_names_out() {
        let stub = "nameserver 127.0.0.53\nsearch b.lion\n";
        // The runner image that wrote resolv.conf for an egress proxy.
        let proxy = "nameserver 127.0.0.100\nnameserver 127.0.0.53\nsearch x.internal.cloudapp.net\n";
        assert!(lookups_use_resolved(Some(stub), Some(stub), Some("hosts: files dns")));
        assert!(!lookups_use_resolved(Some(proxy), Some(stub), Some("hosts: files dns")));
        assert!(lookups_use_resolved(Some(proxy), Some(stub), Some("hosts: files resolve [!UNAVAIL=return] dns")));
        assert!(!lookups_use_resolved(None, None, None));
        assert!(!lookups_use_resolved(Some(""), Some(""), None), "an empty stub is not resolved's");
    }

    #[test]
    fn system_wide_needs_every_fact_on_linux_and_the_registration_elsewhere() {
        let all = HostResolver { resolved: true, in_path: true, registered: true };
        assert_eq!(reach("linux", &all), Reach::SystemWide);
        assert_eq!(reach("linux", &HostResolver { resolved: false, ..all }), Reach::ToolsOnly);
        assert_eq!(reach("linux", &HostResolver { in_path: false, ..all }), Reach::Partial);
        assert_eq!(reach("linux", &HostResolver { registered: false, ..all }), Reach::NotRegistered);
        for os in ["macos", "windows"] {
            assert_eq!(reach(os, &HostResolver { resolved: false, in_path: false, ..all }), Reach::SystemWide);
            assert_eq!(reach(os, &HostResolver { registered: false, ..all }), Reach::NotRegistered);
        }
    }
}
