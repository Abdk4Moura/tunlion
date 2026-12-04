//! What is left of the retired capability layer (docs/design-access.md
//! section 17): the capability words an invitation ceiling still names, CIDR
//! containment for a route ceiling, and the identity facts a link carries.
//! Nothing here decides access; the access engine (`tunlion-access`) does.
use anyhow::{Result, bail};

/// The only capability names understood by the enforcement layer.
///
/// Keep this list in the capability crate so command and UX layers cannot
/// silently grow names that the gates do not enforce.
pub const CAP_SHELL: &str = "shell";
pub const CAP_TRANSFER: &str = "transfer";
pub const CAP_MOUNT: &str = "mount";
/// Advertise a subnet route. Unlike the others this is meaningless without its
/// RESOURCE: `route` alone authorizes nothing, because the whole question is
/// *which prefix*. See `route_resource_id`.
pub const CAP_ROUTE: &str = "route";

/// The wire reason a live session is closed with when the peer's certificate is
/// revoked mid-session (#235/#235-shape). The initiator keys its remedy on this
/// exact string, so it must be one shared value, never a substring sniff.
pub const REVOKED_REASON: &str = "access revoked";

pub const CANONICAL_CAPABILITIES: &[&str] = &[CAP_SHELL, CAP_TRANSFER, CAP_MOUNT, CAP_ROUTE];

/// Normalize and validate a capability name at an API boundary.
pub fn canonical_capability(name: &str) -> Result<String> {
    let normalized = name.trim().to_ascii_lowercase();
    if matches!(normalized.as_str(), "send" | "inbox") {
        bail!(
            "capability '{normalized}' is not currently grantable; use 'transfer', which covers both directions"
        )
    }
    if CANONICAL_CAPABILITIES.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        bail!(
            "unknown capability '{name}' (valid: {})",
            CANONICAL_CAPABILITIES.join(", ")
        )
    }
}

pub fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Is `candidate` contained within any of `allowed`?
///
/// CONTAINMENT, not equality, and the direction matters more than anything else
/// in this file. A ceiling of `10.0.0.0/8` permits advertising `10.66.0.0/24`,
/// because the narrower prefix carries strictly less traffic. The reverse must
/// be refused: a ceiling of `10.66.0.0/24` must NOT permit `10.0.0.0/8`, and a
/// ceiling of anything must not permit `0.0.0.0/0`. Getting that backwards would
/// let a member widen its own grant into an exit node, which is the exact hole
/// this scoping exists to close.
///
/// Family-crossing never matches: a v4 ceiling cannot authorise a v6 prefix.
pub fn cidr_within_any(candidate: &str, allowed: &[String]) -> bool {
    let Some((c_net, c_len)) = parse_cidr(candidate) else {
        return false;
    };
    allowed.iter().any(|a| {
        let Some((a_net, a_len)) = parse_cidr(a) else {
            return false;
        };
        // The candidate must be at least as SPECIFIC as the allowance, and sit
        // inside it. `c_len >= a_len` is what refuses widening.
        c_len >= a_len && same_family(&c_net, &a_net) && masked_eq(&c_net, &a_net, a_len)
    })
}

fn parse_cidr(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let (net, len) = s.trim().split_once('/')?;
    let net: std::net::IpAddr = net.trim().parse().ok()?;
    let len: u8 = len.trim().parse().ok()?;
    let max = if net.is_ipv4() { 32 } else { 128 };
    if len > max {
        return None;
    }
    Some((net, len))
}

fn same_family(a: &std::net::IpAddr, b: &std::net::IpAddr) -> bool {
    a.is_ipv4() == b.is_ipv4()
}

/// Compare the first `len` bits of two addresses of the same family.
fn masked_eq(a: &std::net::IpAddr, b: &std::net::IpAddr, len: u8) -> bool {
    // A zero-length prefix matches everything in its family, and shifting by the
    // full width is undefined, so it is handled before any shift happens.
    if len == 0 {
        return true;
    }
    match (a, b) {
        (std::net::IpAddr::V4(x), std::net::IpAddr::V4(y)) => {
            let mask = u32::MAX << (32 - len);
            (u32::from(*x) & mask) == (u32::from(*y) & mask)
        }
        (std::net::IpAddr::V6(x), std::net::IpAddr::V6(y)) => {
            let mask = u128::MAX << (128 - len);
            (u128::from(*x) & mask) == (u128::from(*y) & mask)
        }
        _ => false,
    }
}

pub fn normalize_cidr(cidr: &str) -> Result<String> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let t = cidr.trim();
    let (addr, len) = t
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("'{t}' is not a CIDR: expected ADDRESS/LENGTH"))?;
    let len: u8 = len
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("'{t}': prefix length is not a number"))?;
    let ip: IpAddr = addr
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("'{t}': '{addr}' is not an IP address"))?;
    match ip {
        IpAddr::V4(a) => {
            if len > 32 {
                anyhow::bail!("'{t}': /{len} is not valid for IPv4 (max 32)");
            }
            let bits = u32::from(a);
            let masked = if len == 0 {
                0
            } else {
                bits & (u32::MAX << (32 - len))
            };
            Ok(format!("{}/{len}", Ipv4Addr::from(masked)))
        }
        IpAddr::V6(a) => {
            if len > 128 {
                anyhow::bail!("'{t}': /{len} is not valid for IPv6 (max 128)");
            }
            let bits = u128::from(a);
            let masked = if len == 0 {
                0
            } else {
                bits & (u128::MAX << (128 - len))
            };
            Ok(format!("{}/{len}", Ipv6Addr::from(masked)))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingStrength {
    None,
    Proven,
    Inferred,
}

/// The identity fact a link carries at gate time.
///
/// `Pending` and `Resolved` are the ordering states the #161 probe guards: a
/// legacy-trusted open must never be decided while identity resolution is
/// merely unfinished. `ExplicitlyUnavailableAnonymous` is different in kind:
/// the peer answered our possession challenge with `identity-unavailable`
/// AFTER a one-time code ceremony or an explicit local transfer consent
/// (`-y`/daemon room acceptance) selected it, so the absence of a certificate
/// is a fact, not a race. Only a transfer consents to that class; every other
/// action remains denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IdentityState {
    /// Not resolved yet, or the peer never answered. Fail closed: hold, then
    /// deny, rather than decide with revocation unknowable.
    #[default]
    Pending,
    /// The link carries a device certificate (Inferred or Proven).
    Resolved,
    /// The peer explicitly said it holds no certificate, after the one-time
    /// code ceremony or the operator's explicit room consent selected it. That
    /// consent is the authority; revocation cannot be consulted because there
    /// is no device identity to consult.
    ExplicitlyUnavailableAnonymous,
}

/// A delegated principal CANNOT exist without its caps ceiling — the compiler
/// enforces what convention previously did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalKind {
    OwnerDevice,
    Delegated {
        caps: Vec<String>,
    },
    /// A same-owner fleet SIBLING: "your device", not owner-equivalent.
    ///
    /// Identity proven by its own owner-signed `DeviceCert`, bound to the live
    /// link (a verified `fleet-hello`, or a meeting place a verified sibling
    /// brokered). Never paired with this machine. What the kind implies is
    /// exactly `fleet_grants::FLEET_SIBLING_DEFAULT` (file transfer into the
    /// receiving directory); shell, exec, forward, mount and routes, including
    /// the scoped defaults a paired same-owner device gets, each need an
    /// explicit grant (the receiver's own, or an owner-signed grant about this
    /// device). A local deny, revocation (local, or the owner's roster dropping
    /// it) or certificate expiry ends everything at once. The mapping into the
    /// gate is `fleet_grants::fleet_sibling_inputs`; its laws live there.
    ///
    /// Distinct from both neighbours on purpose:
    ///   - not `Delegated`, whose auth-key CEILING is unconditional and purely
    ///     restrictive and which means "ephemeral, drop on disconnect";
    ///   - not `OwnerDevice`, so nothing reads it as the local primary.
    ///
    /// Replaces the filament-era `FleetDevice`, which carried every scoped
    /// default a paired same-owner device has.
    FleetSibling,
}

impl PrincipalKind {
    /// Extract auth_key_caps for evaluate. Delegated always has caps; OwnerDevice has None.
    pub fn auth_key_caps(&self) -> Option<&[String]> {
        match self {
            PrincipalKind::OwnerDevice => None,
            // No auth-key ceiling: its bound is the kind itself, applied by
            // `fleet_grants::fleet_sibling_inputs` before the shared gate.
            PrincipalKind::FleetSibling => None,
            PrincipalKind::Delegated { caps } => Some(caps),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_containment_never_widens() {
        let allowed = vec!["10.0.0.0/8".to_string()];
        assert!(cidr_within_any("10.66.0.0/24", &allowed));
        assert!(!cidr_within_any("0.0.0.0/0", &allowed));
        assert!(!cidr_within_any("10.0.0.0/8", &["10.66.0.0/24".to_string()]));
        assert!(!cidr_within_any("fd00::/64", &allowed), "family-crossing never matches");
        assert_eq!(normalize_cidr(" 10.0.0.5/24 ").unwrap(), "10.0.0.0/24");
    }

    #[test]
    fn only_canonical_capabilities_parse() {
        assert_eq!(canonical_capability(" Shell ").unwrap(), "shell");
        assert!(canonical_capability("send").is_err());
        assert!(canonical_capability("admin").is_err());
    }
}
