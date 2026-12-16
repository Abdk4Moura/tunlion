//! Owner-signed mesh roster, as the CLI's process adapter.
//!
//! Verification, minting and storage moved to `filament_peerloop::recv::roster`
//! with the explicit-root device store. This module only resolves the process
//! config/self key and forwards; there is no second accept rule.

use anyhow::Result;
use filament_id::RosterDevice;
use serde_json::Value;

pub(crate) use filament_peerloop::recv::roster::{RosterStaleness, roster_is_newer};

/// Short on purpose (amendment 3): the roster authorizes nothing, so a spoke
/// whose roster expires loses nothing functional. The env read is a CLI
/// adapter; the library takes the TTL explicitly.
pub fn roster_ttl_secs() -> u64 {
    std::env::var("TUNLION_ROSTER_TTL_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(15 * 60)
}

fn store() -> filament_peerloop::recv::store::DeviceStore {
    crate::devices_store::store()
}

/// This device's key if it has one: a read of the roster never makes it.
fn self_pub() -> Option<[u8; 32]> {
    crate::overlay::existing_pubkey_bytes()
}

pub fn owner_snapshot(owner_pub: &[u8; 32]) -> Vec<RosterDevice> {
    filament_peerloop::recv::roster::owner_snapshot(
        &store(),
        owner_pub,
        self_pub().as_ref(),
        crate::identity::now_secs(),
    )
}

pub fn mint_roster(owner: &ring::signature::Ed25519KeyPair, now: u64) -> Result<(Value, bool)> {
    filament_peerloop::recv::roster::mint_roster(
        &store(),
        owner,
        now,
        self_pub().as_ref(),
        roster_ttl_secs(),
    )
}

pub fn verify_and_store_roster(blob: &Value, owner_pub: &[u8; 32], now: u64) -> Result<bool> {
    filament_peerloop::recv::roster::verify_and_store_roster(&store(), blob, owner_pub, now)
}

pub fn stored_roster() -> Option<Value> {
    filament_peerloop::recv::roster::stored_roster(&store())
}

pub fn roster_device_names() -> Vec<String> {
    filament_peerloop::recv::roster::roster_device_names(&store(), self_pub().as_ref())
}

pub fn roster_staleness(now: u64) -> RosterStaleness {
    filament_peerloop::recv::roster::roster_staleness(&store(), now)
}

/// The heading of the MESH section of `devices`. An owner device (one that
/// holds an owner key) is the source of the roster, never a reader of it: it
/// says "your other devices" and never tells itself to reconnect to the owner.
/// A device that only reads the owner's roster shows its epoch and when it was
/// received, never "current", and says so once it has expired. Pure.
pub(crate) fn mesh_heading(owner_here: bool, staleness: RosterStaleness, now: u64) -> Option<String> {
    let ago = |received_at: u64| {
        let s = now.saturating_sub(received_at);
        if s < 60 { "just now".to_string() } else if s < 3600 { format!("{}m ago", s / 60) } else { format!("{}h ago", s / 3600) }
    };
    match (owner_here, staleness) {
        (_, RosterStaleness::None) => None,
        (true, _) => Some("MESH  /  your other devices".to_string()),
        (false, RosterStaleness::Fresh { epoch, received_at }) => {
            Some(format!("MESH  /  your owner's other devices (epoch {epoch}, received {})", ago(received_at)))
        }
        (false, RosterStaleness::Expired) => {
            Some("MESH  /  your owner's other devices (roster expired; reconnect to the owner to refresh)".to_string())
        }
    }
}

#[cfg(test)]
mod mesh_heading_tests {
    use super::*;

    #[test]
    fn an_owner_device_never_tells_itself_to_reconnect_to_the_owner() {
        for s in [RosterStaleness::Expired, RosterStaleness::Fresh { epoch: 3, received_at: 10 }] {
            let h = mesh_heading(true, s, 1000).unwrap();
            assert!(!h.contains("reconnect") && !h.contains("expired") && !h.contains("owner's"), "{h}");
        }
        assert_eq!(mesh_heading(true, RosterStaleness::None, 1000), None);
        // A device that only reads the roster still says so.
        let h = mesh_heading(false, RosterStaleness::Expired, 1000).unwrap();
        assert!(h.contains("reconnect to the owner"), "{h}");
        let h = mesh_heading(false, RosterStaleness::Fresh { epoch: 3, received_at: 940 }, 1000).unwrap();
        assert!(h.contains("epoch 3") && h.contains("1m ago"), "{h}");
    }
}
