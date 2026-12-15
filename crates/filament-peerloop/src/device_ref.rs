//! Single owner of device identity formatting and key/name resolution.
//!
//! Every surface that displays a device's label, short key, or key name, or
//! matches a user-supplied name or key prefix against a device key, goes
//! through `DeviceRef`.

use std::collections::HashMap;

use serde_json::{json, Value};
use tunlion_objects::DeviceKey;

use crate::petname::{is_key_name, key_name, key_name_matches, typed_key_matches};

/// A key's short form for a label: `"key 55f0 0019"`. Pure.
pub fn short_key(device: &DeviceKey) -> String {
    let h = hex::encode(device);
    format!("key {} {}", &h[..4], &h[4..8])
}

/// One device as every surface names it: the verified label a person reads,
/// the short key form, the full key, and the key name that addresses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRef {
    pub key: DeviceKey,
    pub key_name: String,
    pub label: String,
}

impl DeviceRef {
    /// Resolve a device key against a map of known display labels, falling back
    /// to [`short_key`] (never to `key_name`).
    pub fn resolve(key: &DeviceKey, labels: &HashMap<DeviceKey, String>) -> Self {
        Self {
            key: *key,
            key_name: key_name(key),
            label: labels.get(key).cloned().unwrap_or_else(|| short_key(key)),
        }
    }

    /// Construct a `DeviceRef` for `key` with an optional known petname/label.
    pub fn for_key(key: &DeviceKey, label: Option<&str>) -> Self {
        Self {
            key: *key,
            key_name: key_name(key),
            label: label
                .map(str::to_string)
                .unwrap_or_else(|| short_key(key)),
        }
    }

    /// True when `input` is a valid key name or longer hex prefix matching `key`.
    pub fn matches_key(input: &str, key: &DeviceKey) -> bool {
        key_name_matches(input, key)
    }

    /// True when what a PERSON typed names `key`: the listing's own label
    /// (`key 3d0d 9df3`), its unspaced form, or any hex prefix of at least 4
    /// characters. Only for typed arguments; the daemon and the wire keep
    /// [`DeviceRef::matches_key`] (20 hex or more).
    pub fn typed_matches_key(input: &str, key: &DeviceKey) -> bool {
        typed_key_matches(input, key)
    }

    /// True when `name` is a 20-to-64-hex key name / prefix.
    pub fn is_key_name(name: &str) -> bool {
        is_key_name(name)
    }

    /// True when `input` matches this device's key prefix.
    pub fn matches(&self, input: &str) -> bool {
        key_name_matches(input, &self.key)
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
