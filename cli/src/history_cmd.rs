//! `tunlion history [device]`: what a device recorded about who used it
//! (docs/design-access.md sections 6 and 13). Metadata only.
//!
//! Nothing is shown as fact before it is verified here: the entries are
//! walked by their hash chain and checked against the head this device held
//! from an earlier exchange ([`filament_peerloop::access_store::history_view`],
//! the model's `history_view`). On a break, a fork or a lost head the screen
//! says the history was changed, and lists nothing as verified.

use anyhow::Result;
use filament_peerloop::access_store::{device_id, history_view};
use serde_json::json;
use tunlion_objects::Object;
use tunlion_owner_proof::OwnerVerifier;

use crate::access_target::{label, resolve_device, shown};
use crate::owner_proof::open_initialized_store;
use crate::ui;

pub(crate) fn history_cmd(device: Option<String>, json_out: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let dev = match device.as_deref() {
        Some(d) => resolve_device(d, ps.store())?,
        None => me,
    };
    let id = device_id(&dev);
    let held = if dev == me { None } else { ps.local_state().held_heads.get(&id).and_then(|h| h.to_head()) };
    let links = ps.store().history(&dev);
    let view = history_view(&links, held);
    let entry = |i: usize| -> Option<(u64, u64, String, String, String)> {
        let s = ps.store().get(&links[i].hash)?;
        match &s.object {
            Object::History { seq, at, subject, verb, outcome, .. } => {
                Some((*seq, *at, label(subject), shown(verb), shown(outcome)))
            }
            _ => None,
        }
    };
    let verified: Vec<_> = view.counted.iter().filter_map(|&i| entry(i)).collect();
    let last_ok = verified.last().map(|e| e.1);
    let name = if dev == me { "this device".to_string() } else { label(&dev) };
    if json_out {
        ui::json_out(&json!({
            "ok": view.alert.is_none(),
            "device": id,
            "held_head": held.map(|h| json!({"len": h.len, "hash": hex::encode(h.hash)})),
            "entries": verified.iter().map(|(seq, at, subject, verb, outcome)| json!({
                "seq": seq, "at": at, "subject": subject, "verb": verb, "outcome": outcome,
            })).collect::<Vec<_>>(),
            "alert": view.alert.map(|(kind, seq)| json!({"kind": kind, "seq": seq})),
            "unverified_entries": if view.alert.is_some() { links.len() } else { 0 },
        }));
        return Ok(());
    }
    if let Some((kind, seq)) = view.alert {
        let after = links
            .iter()
            .filter(|l| l.seq < seq)
            .filter_map(|l| match ps.store().get(&l.hash).map(|s| &s.object) {
                Some(Object::History { at, .. }) => Some(*at),
                _ => None,
            })
            .max();
        ui::say(&format!(
            "{} {name}'s history was changed{} ({kind} at entry {seq}).",
            ui::paint(ui::Tone::Warn, "!"),
            after.map(|t| [" after ", crate::ask_window::end_text(t).as_str()].concat()).unwrap_or_default()
        ));
        ui::say(&format!(
            "  {} entries are held, none verified. Nothing is frozen automatically: check {name}, then decide.",
            links.len()
        ));
        return Ok(());
    }
    if verified.is_empty() {
        ui::say(&format!("No history from {name} here yet."));
        return Ok(());
    }
    ui::say(&format!(
        "History of {name} ({} entries, chain verified{}):",
        verified.len(),
        if held.is_some() { " against the head held here" } else { "" }
    ));
    for (_, at, subject, verb, outcome) in &verified {
        ui::say(&format!("  {}  {subject:<16} {verb:<8} {outcome}", crate::ask_window::end_text(*at)));
    }
    if let Some(t) = last_ok {
        ui::say(&format!("  latest: {}", crate::ask_window::end_text(t)));
    }
    Ok(())
}
