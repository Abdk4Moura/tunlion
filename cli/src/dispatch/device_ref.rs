//! DeviceRef: the resolver-owned display identity for pairing and
//! enrolment screens. Listing surfaces do not use it: they render the
//! published model's reference (`tunlion_view::DeviceRefView`) through
//! `crate::view_adapter`. Kept here (not deleted) for the screens that
//! resolve a key to a label outside a listing.

use serde_json::{Value, json};

type DeviceKey = [u8; 32];

/// A key's short form for a label: "key 55f0 0019". Pure.
pub(crate) fn short_key(device: &DeviceKey) -> String {
    let h = hex::encode(device);
    format!("key {} {}", &h[..4], &h[4..8])
}

/// One device as every surface names it: the verified label a person reads,
/// the short key form, the full key, and the key name that addresses it.
/// Resolved in one place so no surface formats a raw key itself or falls
/// back to a key name as a display label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeviceRef {
    pub key: DeviceKey,
    pub key_name: String,
    pub label: String,
}

impl DeviceRef {
    pub fn resolve(
        key: &DeviceKey,
        labels: &std::collections::HashMap<DeviceKey, String>,
    ) -> Self {
        Self {
            key: *key,
            key_name: filament_peerloop::petname::key_name(key),
            label: labels.get(key).cloned().unwrap_or_else(|| short_key(key)),
        }
    }

    pub fn key_hex(&self) -> String {
        hex::encode(self.key)
    }

    pub fn short_key(&self) -> String {
        short_key(&self.key)
    }

    /// The JSON form: `key` is the only field carrying the full key.
    pub fn to_json(&self) -> Value {
        json!({
            "label": self.label,
            "shortKey": self.short_key(),
            "key": self.key_hex(),
            "keyName": self.key_name,
        })
    }
}
