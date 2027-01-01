//! What `tunlion doctor` and `tunlion status` read about device names on
//! this host: whether the system resolver can be told about the mesh at all,
//! and whether the running daemon's registration is in place now (read from
//! the OS, never assumed). Both arms of every platform branch are here.

/// What decides whether device names resolve system-wide here: the facts
/// the one verdict ([`filament_peerloop::names_reach::reach`]) reads.
pub(crate) type Resolver = filament_peerloop::names_reach::HostResolver;

/// The responder's address as the OS tools print it.
#[cfg(target_os = "macos")]
const RESPONDER: &str = "fdf1:1af7:c30d::53";

/// Where Windows keeps local NRPT rules, one subkey per rule.
#[cfg_attr(not(windows), allow(dead_code))]
const NRPT_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

/// Does `reg query ... /f tunlion /d` list a rule whose Comment is ours
/// (`l3::nrpt_comment_is_ours`)?
/// Matches the value line itself, not the localized summary. Pure.
#[cfg_attr(not(windows), allow(dead_code))]
fn reg_has_our_rule(out: &str) -> bool {
    out.lines().any(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        w.len() == 3 && w[0].eq_ignore_ascii_case("Comment") && w[1] == "REG_SZ" && filament_peerloop::l3::nrpt_comment_is_ours(w[2])
    })
}

pub(crate) async fn resolver() -> Resolver {
    #[cfg(target_os = "linux")]
    {
        // The resolver's files read on a blocking thread, never this worker.
        let (resolved, in_path) =
            tokio::task::spawn_blocking(filament_peerloop::names_reach::linux_lookup_path_blocking).await.unwrap_or((false, false));
        let registered = filament_peerloop::l3::resolve1::has_dns(filament_peerloop::mesh::IFNAME, filament_peerloop::dns::RESPONDER_V6).await;
        Resolver { resolved, in_path, registered }
    }
    #[cfg(windows)]
    {
        // The NRPT rules live in the registry: one `reg query` (no
        // PowerShell start-up on every `status`).
        let registered = super::command("reg")
            .args(["query", NRPT_KEY, "/s", "/f", filament_peerloop::l3::NRPT_COMMENT, "/d"])
            .output()
            .map(|o| reg_has_our_rule(&String::from_utf8_lossy(&o.stdout)))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_nrpt_comment_counts() {
        let ours = "\r\nHKEY_LOCAL_MACHINE\\...\\DnsPolicyConfig\\{13227D08}\r\n    Comment    REG_SZ    tunlion\r\n\r\nEnd of search: 1 match(es) found.\r\n";
        assert!(reg_has_our_rule(ours));
        assert!(!reg_has_our_rule("\r\nEnd of search: 0 match(es) found.\r\n"));
        assert!(!reg_has_our_rule("    Comment    REG_SZ    tunlion-other\r\n"));
        assert!(!reg_has_our_rule("    Name    REG_SZ    tunlion\r\n"));
        // Per-adapter comments (an elevated daemon's, the overlay service's).
        assert!(reg_has_our_rule("    Comment    REG_SZ    tunlion:tlsvc0\r\n"));
    }
}
