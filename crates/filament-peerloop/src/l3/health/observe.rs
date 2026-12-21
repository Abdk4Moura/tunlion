//! Live OS facts for the kernel overlay: whether the device, its address and
//! its route are really present, and whether another interface owns an
//! overlapping address or route. Synchronous; callers run it off the loop.

use std::net::IpAddr;

use anyhow::{anyhow, bail, Context, Result};
use tunlion_access::Prefix;

/// The host's live interface, address and routing tables.
#[derive(Debug, Default)]
struct Observed {
    devs: Vec<String>,
    addrs: Vec<(String, IpAddr)>,
    routes: Vec<(Prefix, String)>,
}

impl Observed {
    /// `(device present, address on dev, prefix routed via dev, foreign conflict)`.
    fn inspect(&self, dev: &str, address: IpAddr, prefix: Prefix) -> (bool, bool, bool, bool) {
        let device = self.devs.iter().any(|d| d == dev);
        let installed = self.addrs.iter().any(|(d, a)| d == dev && *a == address);
        let routed = self.routes.iter().any(|(r, d)| d == dev && *r == prefix);
        let foreign_address = self
            .addrs
            .iter()
            .any(|(d, a)| d != dev && (*a == address || prefix.contains(*a)));
        let foreign_route = self.routes.iter().any(|(r, d)| {
            let own_loopback_host_route = matches!(d.as_str(), "lo" | "lo0")
                && r.len == host_len(address)
                && r.addr == address;
            d != dev && r.len > 0 && overlaps(*r, prefix) && !own_loopback_host_route
        });
        (device, installed, routed, foreign_address || foreign_route)
    }
}

/// Inspect live OS state for `dev`, `address` and `prefix`.
pub(in crate::l3) fn inspect(
    dev: &str,
    address: IpAddr,
    prefix: &str,
) -> Result<(bool, bool, bool, bool)> {
    let prefix: Prefix = prefix
        .parse()
        .map_err(|e: String| anyhow!("bad prefix {prefix:?}: {e}"))?;
    Ok(observe(dev)?.inspect(dev, address, prefix))
}

/// Families never overlap.
fn overlaps(a: Prefix, b: Prefix) -> bool {
    a.addr.is_ipv4() == b.addr.is_ipv4() && (a.contains(b.addr) || b.contains(a.addr))
}

fn host_len(address: IpAddr) -> u8 {
    if address.is_ipv4() {
        32
    } else {
        128
    }
}

type InterfaceTable = (Vec<String>, Vec<(String, IpAddr)>);

/// The shared interface listing supplies addresses; existence covers a device
/// that is down or has no address yet.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn interface_state(dev: &str) -> InterfaceTable {
    let mut devs = Vec::new();
    let mut addrs = Vec::new();
    for iface in filament_transport::lan::interfaces() {
        if !devs.contains(&iface.name) {
            devs.push(iface.name.clone());
        }
        for addr in iface.addrs {
            addrs.push((iface.name.clone(), addr.ip));
        }
    }
    let exists = std::ffi::CString::new(dev).is_ok_and(|name| {
        // SAFETY: if_nametoindex reads a NUL-terminated interface name.
        unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
    });
    if exists && !devs.iter().any(|d| d == dev) {
        devs.push(dev.to_string());
    }
    (devs, addrs)
}

#[cfg(target_os = "linux")]
fn observe(dev: &str) -> Result<Observed> {
    let (devs, addrs) = interface_state(dev);
    let mut routes = Vec::new();
    for (flag, v4) in [("-4", true), ("-6", false)] {
        let out = crate::l3::command("ip")
            .args([flag, "route", "show"])
            .output()
            .context("exec ip route show")?;
        if !out.status.success() {
            bail!(
                "ip {flag} route show: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        routes.extend(parse_ip_routes(&String::from_utf8_lossy(&out.stdout), v4)?);
    }
    Ok(Observed {
        devs,
        addrs,
        routes,
    })
}

#[cfg(any(target_os = "linux", test))]
fn route_prefix(dest: &str, v4: bool) -> Option<Prefix> {
    let dest = match dest {
        "default" if v4 => "0.0.0.0/0",
        "default" => "::/0",
        other => other,
    };
    dest.parse::<Prefix>().ok().or_else(|| {
        dest.parse::<IpAddr>()
            .ok()
            .and_then(|a| Prefix::new(a, host_len(a)))
    })
}

#[cfg(any(target_os = "linux", test))]
fn parse_ip_routes(text: &str, v4: bool) -> Result<Vec<(Prefix, String)>> {
    let mut routes = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(dev_at) = tokens.iter().position(|t| *t == "dev") else {
            continue;
        };
        if tokens.first() == Some(&"nexthop") {
            continue;
        }
        let dest = if matches!(
            tokens.first().copied(),
            Some(
                "unreachable"
                    | "blackhole"
                    | "prohibit"
                    | "throw"
                    | "nat"
                    | "local"
                    | "broadcast"
                    | "anycast"
                    | "multicast"
            )
        ) {
            tokens.get(1).copied()
        } else {
            tokens.first().copied()
        }
        .ok_or_else(|| anyhow!("route without a destination: {line:?}"))?;
        let prefix =
            route_prefix(dest, v4).ok_or_else(|| anyhow!("route {line:?}: bad destination"))?;
        let dev = tokens
            .get(dev_at + 1)
            .ok_or_else(|| anyhow!("route without an interface: {line:?}"))?;
        routes.push((prefix, (*dev).to_string()));
    }
    Ok(routes)
}

#[cfg(target_os = "macos")]
fn observe(dev: &str) -> Result<Observed> {
    let (devs, addrs) = interface_state(dev);
    let out = crate::l3::command("/usr/sbin/netstat")
        .arg("-rnW")
        .output()
        .context("exec netstat")?;
    if !out.status.success() {
        bail!(
            "netstat -rnW: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let routes = crate::l3::tun::utun_helper::parse_routes(&String::from_utf8_lossy(&out.stdout))
        .map_err(|e| anyhow!("routing table unreadable: {e}"))?;
    Ok(Observed {
        devs,
        addrs,
        routes,
    })
}

#[cfg(windows)]
fn observe(_dev: &str) -> Result<Observed> {
    const SCRIPT: &str = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
        $ErrorActionPreference = 'Stop'; \
        Get-NetAdapter -IncludeHidden | ForEach-Object { 'dev ' + $_.ifIndex + ' ' + $_.Name }; \
        Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { 'addr ' + $_.InterfaceIndex + ' ' + $_.IPAddress }; \
        Get-NetIPAddress -AddressFamily IPv6 | ForEach-Object { 'addr ' + $_.InterfaceIndex + ' ' + $_.IPAddress }; \
        Get-NetRoute -AddressFamily IPv4 | ForEach-Object { 'route ' + $_.InterfaceIndex + ' ' + $_.DestinationPrefix }; \
        Get-NetRoute -AddressFamily IPv6 | ForEach-Object { 'route ' + $_.InterfaceIndex + ' ' + $_.DestinationPrefix }";
    let out = crate::l3::command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .output()
        .context("exec powershell")?;
    if !out.status.success() {
        bail!(
            "powershell network state: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    parse_windows_state(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(any(windows, test))]
fn parse_windows_state(text: &str) -> Result<Observed> {
    fn index(field: Option<&str>, line: &str) -> Result<u32> {
        field
            .and_then(|i| i.parse().ok())
            .ok_or_else(|| anyhow!("bad adapter index in {line:?}"))
    }
    let mut index_names = std::collections::HashMap::new();
    let mut devs = Vec::new();
    let (mut raw_addrs, mut raw_routes) = (Vec::new(), Vec::new());
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let (kind, rest) = line
            .split_once(' ')
            .ok_or_else(|| anyhow!("bad Windows state line: {line:?}"))?;
        match kind {
            "dev" => {
                let (i, name) = rest
                    .split_once(' ')
                    .ok_or_else(|| anyhow!("bad adapter line: {line:?}"))?;
                let name = name.to_string();
                if !devs.contains(&name) {
                    devs.push(name.clone());
                }
                index_names.insert(index(Some(i), line)?, name);
            }
            "addr" => {
                let mut fields = rest.split_whitespace();
                let i = index(fields.next(), line)?;
                let ip = fields
                    .next()
                    .and_then(|ip| ip.split('%').next())
                    .and_then(|ip| ip.parse::<IpAddr>().ok())
                    .ok_or_else(|| anyhow!("bad address line: {line:?}"))?;
                raw_addrs.push((i, ip));
            }
            "route" => {
                let mut fields = rest.split_whitespace();
                let i = index(fields.next(), line)?;
                let dest = fields
                    .next()
                    .ok_or_else(|| anyhow!("bad route line: {line:?}"))?;
                let prefix: Prefix = dest
                    .parse()
                    .map_err(|e: String| anyhow!("route {line:?}: {e}"))?;
                raw_routes.push((i, prefix));
            }
            _ => bail!("unexpected Windows state line: {line:?}"),
        }
    }
    let addrs = raw_addrs
        .into_iter()
        .filter_map(|(i, ip)| index_names.get(&i).map(|d| (d.clone(), ip)))
        .collect();
    let routes = raw_routes
        .into_iter()
        .filter_map(|(i, r)| index_names.get(&i).map(|d| (r, d.clone())))
        .collect();
    Ok(Observed {
        devs,
        addrs,
        routes,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn observe(_dev: &str) -> Result<Observed> {
    bail!("live overlay observation is not supported on this platform")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().expect("prefix")
    }

    fn a(s: &str) -> IpAddr {
        s.parse().expect("address")
    }

    #[test]
    fn own_state_is_exact_and_has_no_foreign_conflict() {
        let facts = Observed {
            devs: vec!["tunlion0".into()],
            addrs: vec![("tunlion0".into(), a("198.18.7.9"))],
            routes: vec![(p("198.18.0.0/15"), "tunlion0".into())],
        };
        assert_eq!(
            facts.inspect("tunlion0", a("198.18.7.9"), p("198.18.0.0/15")),
            (true, true, true, false)
        );
    }

    #[test]
    fn members_are_exact_not_substring_or_other_prefixes() {
        let facts = Observed {
            devs: vec!["tunlion0".into(), "tunlion00".into()],
            addrs: vec![
                ("tunlion0".into(), a("198.18.7.90")),
                ("other".into(), a("198.18.7.9")),
            ],
            routes: vec![(p("198.18.0.0/16"), "tunlion0".into())],
        };
        let (dev, addr, route, conflict) =
            facts.inspect("tunlion0", a("198.18.7.9"), p("198.18.0.0/15"));
        assert!(dev);
        assert!(!addr, "198.18.7.90 is not 198.18.7.9");
        assert!(!route, "/16 is not /15");
        assert!(
            conflict,
            "another interface owns a foreign address and /15 route"
        );
    }

    #[test]
    fn foreign_conflicts_are_overlaps_but_not_defaults_or_own_host_routes() {
        let own6 = a("fdf1:1af7:c30d:1:2:3:4:5");
        let base = || Observed {
            devs: vec!["utun4".into(), "en0".into(), "lo0".into()],
            addrs: vec![
                ("utun4".into(), own6),
                ("en0".into(), a("192.168.1.20")),
                ("lo0".into(), a("127.0.0.1")),
            ],
            routes: vec![
                (p("0.0.0.0/0"), "en0".into()),
                (p("::/0"), "en0".into()),
                (p("fdf1:1af7:c30d::/48"), "utun4".into()),
                (p("fdf1:1af7:c30d:1:2:3:4:5/128"), "lo0".into()),
            ],
        };
        assert_eq!(
            base().inspect("utun4", own6, p("fdf1:1af7:c30d::/48")),
            (true, true, true, false)
        );

        let mut routed = base();
        routed
            .routes
            .push((p("fdf1:1af7:c30d:beef::/64"), "wg0".into()));
        assert!(routed.inspect("utun4", own6, p("fdf1:1af7:c30d::/48")).3);

        let mut addressed = base();
        addressed
            .addrs
            .push(("wg0".into(), a("fdf1:1af7:c30d:beef::1")));
        assert!(addressed.inspect("utun4", own6, p("fdf1:1af7:c30d::/48")).3);

        let mut wg_host = base();
        wg_host
            .routes
            .push((p("fdf1:1af7:c30d:1:2:3:4:5/128"), "wg0".into()));
        assert!(
            wg_host.inspect("utun4", own6, p("fdf1:1af7:c30d::/48")).3,
            "a host route to our address via wg0 is a foreign conflict"
        );
    }

    #[test]
    fn linux_routes_parse_both_families_and_skip_no_device_routes() {
        let v4 = "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n\
                  198.18.0.0/15 dev tunlion0 scope link\n\
                  192.168.1.50 dev eth0 scope link\n\
                  unreachable 10.0.0.0/8\n";
        assert_eq!(
            parse_ip_routes(v4, true).unwrap(),
            vec![
                (p("0.0.0.0/0"), "eth0".into()),
                (p("198.18.0.0/15"), "tunlion0".into()),
                (p("192.168.1.50/32"), "eth0".into()),
            ]
        );
        let v6 = "::/0 via fe80::1 dev eth0 metric 1024 pref medium\n\
                  fdf1:1af7:c30d::/48 dev utun4 metric 256 pref medium\n\
                  fdf1:1af7:c30d:9::1 dev utun4 proto kernel metric 256 pref medium\n";
        assert_eq!(
            parse_ip_routes(v6, false).unwrap(),
            vec![
                (p("::/0"), "eth0".into()),
                (p("fdf1:1af7:c30d::/48"), "utun4".into()),
                (p("fdf1:1af7:c30d:9::1/128"), "utun4".into()),
            ]
        );
    }

    #[test]
    fn windows_state_keeps_multiword_adapter_names_exact() {
        let facts = parse_windows_state(
            "dev 7 tunlion0\r\n\
             dev 12 Wi-Fi corp\r\n\
             addr 7 198.18.7.9\r\n\
             addr 12 192.168.1.20\r\n\
             route 7 198.18.0.0/15\r\n\
             route 12 192.168.1.0/24\r\n\
             route 12 0.0.0.0/0\r\n",
        )
        .unwrap();
        assert_eq!(
            facts.inspect("tunlion0", a("198.18.7.9"), p("198.18.0.0/15")),
            (true, true, true, false)
        );
        assert_eq!(
            facts.inspect("Wi-Fi corp", a("192.168.1.20"), p("192.168.1.0/24")),
            (true, true, true, false)
        );
        assert!(
            !facts
                .inspect("Wi-Fi", a("192.168.1.20"), p("192.168.1.0/24"))
                .0
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn macos_routes_go_through_the_existing_netstat_parser() {
        let netstat = "Routing tables\n\n\
Internet:\n\
Destination Gateway Flags Netif Expire\n\
default 192.168.1.1 UGScg en0\n\
198.18/15 link#18 UCS utun4\n\
198.18.7.9 198.18.7.9 UH lo0\n\
127 127.0.0.1 UCS lo0\n\
127.0.0.1 127.0.0.1 UH lo0\n\n\
Internet6:\n\
Destination Gateway Flags Netif Expire\n\
default fe80::%utun0 UGcIg utun0\n\
::1 ::1 UHL lo0\n\
fdf1:1af7:c30d::/48 utun4 USc utun4\n\
fdf1:1af7:c30d:1:2:3:4:5 link#18 UHL lo0\n";
        let routes = crate::l3::tun::utun_helper::parse_routes(netstat).unwrap();
        let facts = Observed {
            devs: vec!["utun4".into()],
            addrs: vec![("utun4".into(), a("198.18.7.9"))],
            routes,
        };
        assert_eq!(
            facts.inspect("utun4", a("198.18.7.9"), p("198.18.0.0/15")),
            (true, true, true, false)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_loopback_is_present_and_holds_its_address() {
        let (dev, addr, _, _) =
            inspect("lo", "127.0.0.1".parse().unwrap(), "203.0.113.0/24").unwrap();
        assert!(dev, "lo is present");
        assert!(addr, "127.0.0.1 is on lo");
        let (dev, addr, route, _) = inspect(
            "tunlion-health-absent",
            "203.0.113.254".parse().unwrap(),
            "203.0.113.0/24",
        )
        .unwrap();
        assert!(!dev && !addr && !route);
    }
}
