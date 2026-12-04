//! Pure subnet-route acceptance, not signature verification or installation.
//!
//! The caller supplies host snapshots and applies the full result, including an
//! empty withdrawal. Packet endpoints, OS routes and their lifetime stay outside
//! this module. This extraction does not repair replay or route-table teardown.

/// Host-resolved inputs to the receiver-consent and route-grant gates.
pub struct RoutePolicy<'a> {
    /// Receiver's per-peer consent; no grant overrides false.
    pub accept_routes: bool,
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

/// Apply receiver consent AND a route grant. Nothing else installs a route.
///
/// The caller must first verify the base announce/channel binding, refuse
/// revoked/expired peers, accept its fresh sequence, and complete identity and
/// transport admission. `advertised` must be the output of
/// `filament_overlay::Announce::verify_routes` for that same announce/binding.
pub fn accept_advertised(advertised: &[String], policy: RoutePolicy<'_>) -> RouteAcceptance {
    let accepted = super::installable_routes(advertised, policy.accept_routes, policy.granted);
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
    fn consent_and_a_grant_are_both_needed() {
        let advertised = strings(&["10.66.0.0/24", "192.168.1.0/24"]);
        let granted = |c: &str| c == "10.66.0.0/24";
        let r = accept_advertised(&advertised, RoutePolicy { accept_routes: true, granted: &granted });
        assert_eq!(r.accepted, strings(&["10.66.0.0/24"]));
        assert_eq!(r.declined, 1);
        let r = accept_advertised(&advertised, RoutePolicy { accept_routes: false, granted: &granted });
        assert!(r.accepted.is_empty(), "no consent, no route, whatever is granted");
    }

    /// An enrolment ceiling (here `route:10.0.0.0/8`, as an invitation once
    /// carried) is not an input: with no route grant nothing is installed.
    #[test]
    fn no_route_grant_installs_nothing_whatever_a_ceiling_said() {
        let advertised = strings(&["10.1.0.0/16", "10.0.0.0/8"]);
        let never = |_: &str| false;
        let r = accept_advertised(&advertised, RoutePolicy { accept_routes: true, granted: &never });
        assert!(r.accepted.is_empty());
        assert_eq!(r.declined, 2);
    }
}
