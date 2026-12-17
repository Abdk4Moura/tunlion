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
    use zbus::{Connection, Proxy};

    // The bus calls are async (zbus on tokio) and run on the caller's
    // runtime: no runtime of their own, no thread per call. A sync caller
    // awaits them from its own async code.

    async fn manager() -> Result<Proxy<'static>, String> {
        let c = Connection::system().await.map_err(|e| format!("the system bus: {e}"))?;
        Proxy::new(&c, "org.freedesktop.resolve1", "/org/freedesktop/resolve1", "org.freedesktop.resolve1.Manager")
            .await
            .map_err(|e| format!("systemd-resolved: {e}"))
    }

    pub fn ifindex(dev: &str) -> Result<i32, String> {
        let c = std::ffi::CString::new(dev).map_err(|e| e.to_string())?;
        match unsafe { libc::if_nametoindex(c.as_ptr()) } {
            0 => Err(format!("no link {dev}")),
            i => Ok(i as i32),
        }
    }

    async fn call<B: serde::Serialize + zbus::zvariant::DynamicType>(m: &Proxy<'_>, name: &str, body: &B) -> Result<(), String> {
        m.call_method(name, body).await.map(|_| ()).map_err(|e| format!("systemd-resolved {name}: {e}"))
    }

    /// Apply (`Some`) or revert (`None`) one link.
    pub async fn apply(dev: &str, plan: Option<&LinkPlan>) -> Result<(), String> {
        let m = manager().await?;
        let i = ifindex(dev)?;
        let Some(p) = plan else { return call(&m, "RevertLink", &(i,)).await };
        let r = async {
            // Default route false FIRST, so the link is never a default DNS
            // route in between.
            call(&m, "SetLinkDefaultRoute", &(i, p.default_route)).await?;
            call(&m, "SetLinkDNS", &(i, p.dns.clone())).await?;
            call(&m, "SetLinkDomains", &(i, p.domains.clone())).await
        }
        .await;
        if r.is_err() {
            let _ = call(&m, "RevertLink", &(i,)).await;
        }
        r
    }

    /// Every domain resolved holds, as `(ifindex, domain, routing_only)`.
    pub async fn domains() -> Result<Vec<(i32, String, bool)>, String> {
        manager().await?.get_property("Domains").await.map_err(|e| format!("systemd-resolved Domains: {e}"))
    }

    /// Does `dev` have `server` as a DNS server?
    pub async fn has_dns(dev: &str, server: Ipv6Addr) -> bool {
        let (Ok(m), Ok(i)) = (manager().await, ifindex(dev)) else { return false };
        let rows: Vec<(i32, i32, Vec<u8>)> = m.get_property("DNS").await.unwrap_or_default();
        rows.iter().any(|(l, f, a)| *l == i && *f == AF_INET6 && a[..] == server.octets()[..])
    }
}

#[cfg(all(target_os = "linux", feature = "l3"))]
pub use bus::{apply, domains, has_dns, ifindex};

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

    /// `tunlion status` asks has_dns from its async code, and the daemon's
    /// names rebuild from its runtime: the bus calls run on the caller's
    /// runtime, either flavour. Without a system bus it answers false, never
    /// panics.
    #[cfg(all(target_os = "linux", feature = "l3"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn has_dns_answers_inside_a_multi_thread_runtime() {
        assert!(!has_dns("lo", crate::dns::RESPONDER_V6).await);
        let _ = domains().await;
    }

    #[cfg(all(target_os = "linux", feature = "l3"))]
    #[tokio::test(flavor = "current_thread")]
    async fn has_dns_answers_inside_a_current_thread_runtime() {
        assert!(!has_dns("lo", crate::dns::RESPONDER_V6).await);
        let _ = domains().await;
    }

    /// The bus calls reach systemd-resolved from the runtime. Needs a system
    /// bus with systemd-resolved, so it runs only when asked (`--ignored`).
    #[cfg(all(target_os = "linux", feature = "l3"))]
    #[tokio::test]
    #[ignore]
    async fn resolved_answers_on_the_runtime() {
        let got = domains().await;
        assert!(got.is_ok(), "{got:?}");
        assert!(!has_dns("lo", crate::dns::RESPONDER_V6).await);
    }
}
