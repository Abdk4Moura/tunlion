//! The CLI adapter for the shared view model (step 3 of
//! docs/design-view-model.md): the only CLI module that parses the
//! published model. Devices and status render from it; everything
//! they used to derive locally (presence pings, stamp freshness,
//! route words, label fallbacks) is deleted, not reimplemented here.
//! Authorization facts (caps, tiers, expiries) stay records-side and
//! join by device key, never by name. When no daemon answers, the
//! snapshot is `None` and rows degrade exactly as the no-warm path
//! did: online unknown, nothing derived locally.

use std::collections::HashMap;

use tunlion_view::{DeviceKey, DeviceState, DeviceView, ViewModel};

/// One published snapshot as the adapter hands it to the listings.
pub struct ViewSnapshot {
    pub generation: String,
    pub revision: u64,
    pub model: ViewModel,
}

/// Fetch the daemon's published model, one shot. `None` when no
/// daemon answers, answers without `ok`, or the model does not parse.
pub(crate) async fn try_view_snapshot() -> Option<ViewSnapshot> {
    let v = crate::ctl::try_view_snapshot().await?;
    if v["ok"].as_bool() != Some(true) {
        return None;
    }
    Some(ViewSnapshot {
        generation: v["generation"].as_str()?.to_string(),
        revision: v["revision"].as_u64()?,
        model: serde_json::from_value(v["model"].clone()).ok()?,
    })
}

/// The model indexed by device key (the join key for records).
pub(crate) fn by_key(model: &ViewModel) -> HashMap<DeviceKey, &DeviceView> {
    let mut out = HashMap::new();
    for d in &model.devices {
        if let Ok(bytes) = hex::decode(&d.device_ref.key) {
            if let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice()) {
                out.insert(key, d);
            }
        }
    }
    out
}

/// The device key of a model row, parsed from its machine-identity hex.
pub(crate) fn key_of(view: &DeviceView) -> Option<DeviceKey> {
    let bytes = hex::decode(&view.device_ref.key).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// Whether a model row puts the device online: only state `online`.
pub(crate) fn online_of(view: &DeviceView) -> bool {
    view.state == DeviceState::Online
}

/// The names of devices the model puts online, for `status`'s linked
/// list: display names through the wording table, never keys.
pub(crate) fn online_names(model: &ViewModel) -> Vec<String> {
    model
        .devices
        .iter()
        .filter(|d| online_of(d))
        .map(|d| tunlion_view::wording::name_word(&d.device_ref))
        .collect()
}
