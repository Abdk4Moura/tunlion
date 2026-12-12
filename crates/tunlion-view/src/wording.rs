//! The one wording table every surface renders from
//! (docs/design-view-model.md): person-facing words for the model's
//! identifiers. Surfaces never write these strings themselves; a
//! surface that needs a word it cannot get here is missing a table
//! entry, not license to coin one.

use crate::{DeviceRefView, DeviceState, RouteKind, RouteView};

/// The display name for a reference: its verified label, or the
/// unnamed word when the resolver produced none. The only place the
/// unnamed word exists in code.
pub fn unnamed_word() -> &'static str {
    "(unnamed)"
}

pub fn name_word(device_ref: &DeviceRefView) -> String {
    device_ref.label.clone().unwrap_or_else(|| unnamed_word().to_string())
}

/// The word for a device state.
pub fn state_word(state: &DeviceState) -> &'static str {
    match state {
        DeviceState::Online => "online",
        DeviceState::Connecting => "connecting",
        DeviceState::Reconnecting => "reconnecting",
        DeviceState::Offline => "offline",
        DeviceState::NotReachedYet => "not reached yet",
    }
}

/// The word for a route kind alone (the `devices --json` vocabulary).
pub fn route_kind_word(kind: &RouteKind) -> &'static str {
    match kind {
        RouteKind::Lan => "lan",
        RouteKind::Direct => "direct",
        RouteKind::Relay => "relay",
        RouteKind::Unknown => "unknown",
    }
}

/// The word for a whole route: a direct route names its interface
/// when one was observed.
pub fn route_word(route: &RouteView) -> String {
    match (&route.kind, &route.interface) {
        (RouteKind::Direct, Some(iface)) => format!("direct over {iface}"),
        (kind, _) => route_kind_word(kind).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceRefView, NameKind};

    fn ref_view(label: Option<&str>) -> DeviceRefView {
        DeviceRefView {
            label: label.map(str::to_string),
            name_kind: if label.is_some() { NameKind::Verified } else { NameKind::Unnamed },
            key: "00".repeat(32),
        }
    }

    #[test]
    fn words_are_the_whole_vocabulary() {
        assert_eq!(name_word(&ref_view(Some("Pixel"))), "Pixel");
        assert_eq!(name_word(&ref_view(None)), "(unnamed)");
        assert_eq!(state_word(&DeviceState::Online), "online");
        assert_eq!(state_word(&DeviceState::Connecting), "connecting");
        assert_eq!(state_word(&DeviceState::Reconnecting), "reconnecting");
        assert_eq!(state_word(&DeviceState::Offline), "offline");
        assert_eq!(state_word(&DeviceState::NotReachedYet), "not reached yet");
        assert_eq!(route_kind_word(&RouteKind::Lan), "lan");
        assert_eq!(route_kind_word(&RouteKind::Direct), "direct");
        assert_eq!(route_kind_word(&RouteKind::Relay), "relay");
        assert_eq!(route_kind_word(&RouteKind::Unknown), "unknown");
        assert_eq!(
            route_word(&RouteView { kind: RouteKind::Direct, interface: Some("eth0".into()) }),
            "direct over eth0"
        );
        assert_eq!(route_word(&RouteView { kind: RouteKind::Direct, interface: None }), "direct");
        assert_eq!(route_word(&RouteView { kind: RouteKind::Lan, interface: None }), "lan");
    }
}
