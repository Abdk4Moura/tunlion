//! The one resolver adapter on Linux: systemd-resolved over D-Bus
//! (`org.freedesktop.resolve1`), the rule book's `dns_register` decision.
//!
//! No subprocess: `resolvectl`'s flags differ between systemd versions (the
//! `--no-ask-password` it needed on one machine is unknown to another). The
//! bus interface is the stable one. A non-root caller is allowed by the
//! polkit rule `tunlion up --install --system` writes, for the four actions
//! these calls map to (set-dns-servers, set-domains, set-default-route,
//! revert).

use std::net::Ipv6Addr;

const AF_INET6: i32 = 10;

/// What one link is given, in the order it is applied. Pure.
#[derive(Debug, PartialEq, Eq)]
pub struct LinkPlan {
    /// Never a default DNS route: only the listed domains reach the server.
    pub default_route: bool,
    /// `(family, address bytes)`.
    pub dns: Vec<(i32, Vec<u8>)>,
    /// `(domain, routing_only)`: the mesh names route here, the bare search
    /// domain (`b.<mesh>`) is searched.
    pub domains: Vec<(String, bool)>,
}

/// The link's settings for the mesh `domains` (the first one's bare domain is
/// the search domain). `None` for no domains: the link is reverted.
pub fn plan(server: Ipv6Addr, domains: &[String]) -> Option<LinkPlan> {
    let first = domains.first()?;
    let mut d: Vec<(String, bool)> = domains.iter().map(|d| (d.clone(), true)).collect();
    d.push((crate::dns::bare_domain(first), false));
    Some(LinkPlan { default_route: false, dns: vec![(AF_INET6, server.octets().to_vec())], domains: d })
}

#[cfg(all(target_os = "linux", feature = "l3"))]
mod bus {
    use super::*;
    use zbus::blocking::{Connection, Proxy};

    fn manager() -> Result<Proxy<'static>, String> {
        let c = Connection::system().map_err(|e| format!("the system bus: {e}"))?;
        Proxy::new(&c, "org.freedesktop.resolve1", "/org/freedesktop/resolve1", "org.freedesktop.resolve1.Manager")
            .map_err(|e| format!("systemd-resolved: {e}"))
    }

    /// The link's index as systemd-resolved knows it. Never our own
    /// `if_nametoindex`: a daemon in another network namespace than resolved
    /// (a container) has its own numbering, and resolved would change whatever
    /// link of its namespace has that number.
    pub fn link_index(dev: &str) -> Result<i32, String> {
        let (i, _path): (i32, zbus::zvariant::OwnedObjectPath) = manager()?
            .call("GetLinkByName", &(dev,))
            .map_err(|e| format!("systemd-resolved does not know the link {dev}: {e}"))?;
        Ok(i)
    }

    fn call<B: serde::Serialize + zbus::zvariant::DynamicType>(m: &Proxy<'_>, name: &str, what: &str, body: &B) -> Result<(), String> {
        m.call_method(name, body).map(|_| ()).map_err(|e| format!("systemd-resolved {what}: {e}"))
    }

    /// Apply (`Some`) or revert (`None`) one link.
    pub fn apply(dev: &str, plan: Option<&LinkPlan>) -> Result<(), String> {
        let m = manager()?;
        let i = link_index(dev)?;
        let Some(p) = plan else { return call(&m, "RevertLink", "RevertLink", &(i,)) };
        let r = (|| {
            // Default route false FIRST, so the link is never a default DNS
            // route in between.
            call(&m, "SetLinkDefaultRoute", "SetLinkDefaultRoute", &(i, p.default_route))?;
            call(&m, "SetLinkDNS", "SetLinkDNS", &(i, p.dns.clone()))?;
            call(&m, "SetLinkDomains", "SetLinkDomains", &(i, p.domains.clone()))
        })();
        if r.is_err() {
            let _ = call(&m, "RevertLink", "RevertLink", &(i,));
        }
        r
    }

    /// Every domain resolved holds, as `(ifindex, domain, routing_only)`.
    pub fn domains() -> Result<Vec<(i32, String, bool)>, String> {
        manager()?.get_property("Domains").map_err(|e| format!("systemd-resolved Domains: {e}"))
    }

    /// Does `dev` have `server` as a DNS server?
    pub fn has_dns(dev: &str, server: Ipv6Addr) -> bool {
        let (Ok(m), Ok(i)) = (manager(), link_index(dev)) else { return false };
        let rows: Vec<(i32, i32, Vec<u8>)> = m.get_property("DNS").unwrap_or_default();
        rows.iter().any(|(l, f, a)| *l == i && *f == AF_INET6 && a[..] == server.octets()[..])
    }
}

#[cfg(all(target_os = "linux", feature = "l3"))]
pub use bus::{apply, domains, has_dns, link_index};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_link_routes_the_mesh_names_and_searches_the_bare_one() {
        let p = plan(crate::dns::RESPONDER_V6, &["lion".into(), "home".into()]).unwrap();
        assert!(!p.default_route);
        assert_eq!(p.dns, vec![(10, crate::dns::RESPONDER_V6.octets().to_vec())]);
        assert_eq!(p.domains, vec![("lion".into(), true), ("home".into(), true), ("b.lion".into(), false)]);
        assert_eq!(plan(crate::dns::RESPONDER_V6, &[]), None, "no domains is a revert");
    }

    /// The guard: nothing in the tree spawns the resolver's command-line
    /// tool. A mention in a comment is fine; any other line is a spawn (or
    /// parse of its output) and fails here.
    #[test]
    fn no_code_spawns_the_resolver_cli() {
        fn scan(dir: &std::path::Path, needle: &str, hits: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    if p.file_name().is_some_and(|n| n != "target") {
                        scan(&p, needle, hits);
                    }
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let text = std::fs::read_to_string(&p).unwrap_or_default();
                    for (n, l) in text.lines().enumerate() {
                        if l.contains(needle) && !l.trim_start().starts_with("//") {
                            hits.push(format!("{}:{}", p.display(), n + 1));
                        }
                    }
                }
            }
        }
        let needle = concat!("resolve", "ctl");
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut hits = Vec::new();
        for d in ["crates", "cli/src"] {
            scan(&root.join(d), needle, &mut hits);
        }
        assert!(hits.is_empty(), "{needle} is spawned or parsed at: {hits:#?}");
    }
}
