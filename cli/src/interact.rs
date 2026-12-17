//! The local network interfaces, as the `set` menu offers them for the
//! prefer/avoid/only lists. The editors themselves live in `set_menu.rs`.

use std::net::IpAddr;

// ------------------------------------------------------ interface enumeration

pub struct InterfaceInfo {
    pub name: String,
    pub ips: Vec<IpAddr>,
    pub group: String,
}

fn classify_interface(name: &str, flags: &tunlion_lan::iface::Flags) -> &'static str {
    // The loopback is a flag, not a name (`lo`, `lo0`, `Loopback Pseudo-Interface 1`).
    if flags.loopback {
        return "loopback";
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("wl") || lower.starts_with("wlan") || lower.starts_with("wi-fi") { "wifi" }
    else if lower.starts_with("eth") || lower.starts_with("en") || lower.starts_with("ens") { "ethernet" }
    else if lower.contains("tailscale") || lower == "ts0" { "tailscale" }
    else if lower.contains("docker") || lower.starts_with("br-") { "docker" }
    else { "other" }
}

pub fn enumerate_interfaces() -> Vec<InterfaceInfo> {
    let mut out: Vec<InterfaceInfo> = filament_transport::lan::interfaces()
        .into_iter()
        .filter_map(|i| {
            let ips: Vec<IpAddr> = i.addrs.iter().map(|a| a.ip).filter(IpAddr::is_ipv4).collect();
            (!ips.is_empty()).then(|| {
                let group = classify_interface(&i.name, &i.flags).to_string();
                InterfaceInfo { name: i.name, ips, group }
            })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[cfg(test)]
mod tests {
    /// The daemon asks "which interface carries this address" from its async
    /// workers (the route words of every link it reports). It answered by
    /// spawning `ip` and waiting for it, on a worker, every time: on dovm that
    /// was ~2.5 forks a second of a 1 GB process for 20 hours. The local
    /// interfaces are read from the kernel in-process (`getifaddrs`, the one
    /// enumerator `filament_transport::lan::interfaces`), never by running a
    /// program.
    #[test]
    fn no_interface_listing_spawns_a_program() {
        for (file, src) in [
            ("interact.rs", tunlion_source_scan::source!("interact.rs")),
            ("doctor.rs", tunlion_source_scan::source!("doctor.rs")),
        ] {
            let production = tunlion_source_scan::production(&src);
            for banned in ["command(\"ip\")", "Command::new(\"ip\")", "command(\"ifconfig\")"] {
                assert!(!production.contains(banned), "{file} lists interfaces by spawning a program: {banned}");
            }
        }
    }

    #[test]
    fn the_loopback_is_listed_with_its_address() {
        let ifs = super::enumerate_interfaces();
        let lo = ifs.iter().find(|i| i.group == "loopback").expect("the loopback interface is listed");
        assert!(lo.ips.iter().any(|ip| ip.is_loopback()), "{:?}", lo.ips);
    }
}
