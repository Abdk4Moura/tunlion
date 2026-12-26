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

/// A route ceiling must name its prefixes, and prefixes without the capability
/// are meaningless: the two halves of one rule, said once for every place that
/// mints or previews an invitation.
pub fn check_route_scope(wants_route: bool, has_prefixes: bool) -> Result<()> {
    if wants_route && !has_prefixes {
        bail!("a 'route' invitation must name the prefixes it allows, e.g. --allow route:10.0.0.0/24");
    }
    if has_prefixes && !wants_route {
        bail!("route prefixes were given without the 'route' capability");
    }
    Ok(())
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
    /// A same-owner fleet SIBLING: identity proven by its own owner-signed
    /// `DeviceCert`, bound to the live link (a verified `fleet-hello`, or a
    /// meeting place a verified sibling brokered), never paired with this
    /// machine. The kind names how the link was admitted; what the device may
    /// do is the access engine's decision.
    FleetSibling,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Route containment is the access engine's (`Engine::route_prefix_allowed`
    /// and the ROUTEPREFIX vectors); this crate only normalizes a prefix.
    #[test]
    fn a_prefix_normalizes_to_its_network() {
        assert_eq!(normalize_cidr(" 10.0.0.5/24 ").unwrap(), "10.0.0.0/24");
    }

    /// One prefix, one spelling (route grants compare the normalized form):
    /// full-length prefixes are kept as they are, and v6 host bits are masked.
    /// Pins what the deleted `cidr_normalization_handles_full_length_and_v6_masks`
    /// pinned.
    #[test]
    fn normalization_keeps_full_length_prefixes_and_masks_v6_host_bits() {
        assert_eq!(normalize_cidr("10.1.2.3/32").unwrap(), "10.1.2.3/32");
        assert_eq!(normalize_cidr("fd7a:115c:a1e0::5/128").unwrap(), "fd7a:115c:a1e0::5/128");
        assert_eq!(normalize_cidr("fd7a:115c:a1e0:ab12::5/48").unwrap(), "fd7a:115c:a1e0::/48");
        assert_eq!(normalize_cidr("2001:db8::1/0").unwrap(), "::/0");
        assert!(normalize_cidr("10.0.0.0/33").is_err());
        assert!(normalize_cidr("fd00::/129").is_err());
    }

    #[test]
    fn only_canonical_capabilities_parse() {
        assert_eq!(canonical_capability(" Shell ").unwrap(), "shell");
        assert!(canonical_capability("send").is_err());
        assert!(canonical_capability("admin").is_err());
    }
}
