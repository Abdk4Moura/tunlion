//! Pure subnet-route acceptance, not signature verification or installation.
//!
//! The caller supplies host snapshots and applies the full result, including an
//! empty withdrawal. Packet endpoints, OS routes and their lifetime stay outside
//! this module. This extraction does not repair replay or route-table teardown.

use filament_cap::capability as cap;

/// Host-resolved inputs to the receiver-consent and route-grant gates.
pub struct RoutePolicy<'a> {
    /// Receiver's per-peer consent; no grant overrides false.
    pub accept_routes: bool,
    /// Persisted enrolment ceiling, in stored `route:<cidr>` form. Bare `route`
    /// and entries for other capabilities authorize nothing here.
    pub ceiling: &'a [String],
    /// Does a route grant on the advertising device, from this device,
    /// contain this prefix? The access engine's answer
    /// ([`crate::access_gate::route_via`]).
    pub granted: &'a dyn Fn(&str) -> bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteAcceptance {
    /// Accepted strings, unchanged and in advertisement order. Empty is a
    /// withdrawal: the caller must still restate the peer's subnet set.
    pub accepted: Vec<String>,
    /// Always `advertised.len() - accepted.len()` (duplicates count).
    pub declined: usize,
}

/// Apply receiver consent AND (persisted ceiling OR a route grant).
///
/// The caller must first verify the base announce/channel binding, refuse
/// revoked/expired peers, accept its fresh sequence, and complete identity and
/// transport admission. `advertised` must be the output of
/// `filament_overlay::Announce::verify_routes` for that same announce/binding.
pub fn accept_advertised(advertised: &[String], policy: RoutePolicy<'_>) -> RouteAcceptance {
    let ceiling: Vec<String> = policy
        .ceiling
        .iter()
        .filter_map(|c| c.strip_prefix("route:").map(str::to_string))
        .collect();
    let accepted = super::installable_routes(advertised, policy.accept_routes, |cidr| {
        cap::cidr_within_any(cidr, &ceiling) || (policy.granted)(cidr)
    });
    RouteAcceptance {
        declined: advertised.len() - accepted.len(),
        accepted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn consent_and_a_grant_or_ceiling_are_both_needed() {
        let advertised = strings(&["10.66.0.0/24", "192.168.1.0/24"]);
        let granted = |c: &str| c == "10.66.0.0/24";
        let none: Vec<String> = Vec::new();
        let r = accept_advertised(&advertised, RoutePolicy { accept_routes: true, ceiling: &none, granted: &granted });
        assert_eq!(r.accepted, strings(&["10.66.0.0/24"]));
        assert_eq!(r.declined, 1);
        let r = accept_advertised(&advertised, RoutePolicy { accept_routes: false, ceiling: &none, granted: &granted });
        assert!(r.accepted.is_empty(), "no consent, no route, whatever is granted");
        let ceiling = strings(&["route:192.168.0.0/16"]);
        let never = |_: &str| false;
        let r = accept_advertised(&advertised, RoutePolicy { accept_routes: true, ceiling: &ceiling, granted: &never });
        assert_eq!(r.accepted, strings(&["192.168.1.0/24"]));
    }
}
