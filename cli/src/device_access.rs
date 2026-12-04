//! The device view, CLI (design section 7): `tunlion devices <device>` on a
//! device with an access store. What others may do on that device, which
//! switch stops a verb, its groups, and its recent history.
//!
//! Every line is `Engine::view` (whose agreement with `decide` the model's
//! VIEW invariant pins); this module only names and prints it.

use anyhow::Result;
use filament_peerloop::access_store::{device_id, parse_device_id};
use serde_json::{Value, json};
use tunlion_access::{Grantee as AGrantee, Line, LineState, Subject, Verb as AVerb};
use tunlion_objects::Object;

use crate::access_cli::Snapshot;
use crate::ui;

fn subject_text(s: &Subject) -> String {
    match s {
        Subject::Verb(AVerb::Files) => "Send files".into(),
        Subject::Verb(AVerb::Folders) => "Open folders".into(),
        Subject::Verb(AVerb::Shell) => "Open a shell".into(),
        Subject::Service(n) => n.clone(),
    }
}

fn subject_key(s: &Subject) -> String {
    match s {
        Subject::Verb(AVerb::Files) => "files".into(),
        Subject::Verb(AVerb::Folders) => "folders".into(),
        Subject::Verb(AVerb::Shell) => "shell".into(),
        Subject::Service(n) => format!("service:{n}"),
    }
}

fn who_text(snap: &Snapshot, g: &AGrantee) -> String {
    match g {
        AGrantee::All => "everyone".into(),
        AGrantee::Device(d) => snap.name_of_id(d),
        AGrantee::Group(n) => n.clone(),
        AGrantee::Mesh(m) => format!("{} (mesh)", &m[..m.len().min(12)]),
    }
}

fn end_text(u: i64) -> String {
    if u == tunlion_access::FOREVER {
        String::new()
    } else {
        format!(" · until {}", crate::ask_window::end_text(u.max(0) as u64))
    }
}

/// One line as a person reads it.
fn line_text(snap: &Snapshot, l: &Line, owner: bool, here: bool) -> String {
    let what = subject_text(&l.subject);
    let who = match l.state {
        LineState::Never => "off on this device".to_string(),
        LineState::OwnerClosed => "nobody · owner devices are closed to shell".to_string(),
        LineState::On if l.who.is_empty() => "nobody".to_string(),
        LineState::On => l.who.iter().map(|(g, u)| format!("{}{}", who_text(snap, g), end_text(*u))).collect::<Vec<_>>().join(", "),
    };
    let mut s = format!("  {what:<14} {who}");
    for (subj, u) in &l.exceptions {
        s.push_str(&format!("\n  {:<14} + {} (passkey exception){}", "", snap.name_of_id(subj), end_text(*u)));
    }
    if l.state == LineState::OwnerClosed {
        s.push_str(&format!("\n  {:<14} (allow on {} with admin rights)", "", if here { "this device" } else { "that device" }));
    }
    let _ = owner;
    s
}

fn line_json(snap: &Snapshot, l: &Line) -> Value {
    json!({
        "subject": subject_key(&l.subject),
        "state": l.state.as_str(),
        "who": l.who.iter().map(|(g, u)| json!({
            "grantee": who_text(snap, g),
            "until": (*u != tunlion_access::FOREVER).then_some(*u),
        })).collect::<Vec<_>>(),
        "exceptions": l.exceptions.iter().map(|(s, u)| json!({"subject": snap.name_of_id(s), "until": u})).collect::<Vec<_>>(),
    })
}

/// The device's latest history entries it signed (newest first).
fn recent(snap: &Snapshot, dk: &[u8; 32], n: usize) -> Vec<(u64, String, String, String)> {
    let mut out: Vec<(u64, u64, String, String, String)> = snap
        .ps
        .store()
        .iter()
        .filter_map(|(_, s)| match &s.object {
            Object::History { seq, at, subject, verb, outcome, .. } if s.signer.device_key().as_ref() == Some(dk) => {
                Some((*at, *seq, snap.name_of(subject), verb.clone(), outcome.clone()))
            }
            _ => None,
        })
        .collect();
    out.sort_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)));
    out.into_iter().take(n).map(|(at, _, s, v, o)| (at, s, v, o)).collect()
}

/// `tunlion devices <device>` with an access store here.
pub(crate) fn device_view_cmd(device: &str, json_out: bool) -> Result<()> {
    let snap = Snapshot::open()?;
    let dk = snap.device_or_err(device)?;
    let id = device_id(&dk);
    let e = snap.engine();
    let name = snap.name_of(&dk);
    let here = dk == snap.me;
    let owner = snap.b.world.owner_devices.contains(&id);
    let mut groups: Vec<String> = e.groups(&id).into_iter().collect();
    groups.sort();
    let lines = e.view(&id);
    let explicit = e.explicit_only(&id);
    let paused = here && !e.heard_recently(&id);
    let recent = recent(&snap, &dk, 3);
    let member = if e.owner_enrolled(&id) {
        "your device"
    } else if e.in_mesh(&id) {
        "joined by auth key"
    } else {
        "not in your mesh"
    };
    if json_out {
        ui::json_out(&json!({
            "ok": true,
            "device": name,
            "device_key": id,
            "this_device": here,
            "membership": member,
            "owner_device": owner,
            "groups": groups,
            "lines": lines.iter().map(|l| line_json(&snap, l)).collect::<Vec<_>>(),
            "ports": if explicit { "explicit" } else { "lan" },
            "outsiders_paused": paused,
            "recent": recent.iter().map(|(at, s, v, o)| json!({"at": at, "subject": s, "verb": v, "outcome": o})).collect::<Vec<_>>(),
        }));
        return Ok(());
    }
    let gtext = if groups.is_empty() { String::new() } else { format!("  · groups: {}", groups.join(", ")) };
    ui::say(&format!("{}  {member}{gtext}", ui::paint(ui::Tone::Brand, &name)));
    if paused {
        ui::say(&format!(
            "  Outsiders paused since {} (not heard from your devices)",
            crate::ask_window::end_text(snap.ps.local_state().last_heard + snap.b.world.window.max(0) as u64)
        ));
    }
    ui::say("On this device, others can");
    for l in &lines {
        ui::say(&line_text(&snap, l, owner, here));
    }
    ui::say(&format!(
        "  {:<14} {}",
        "Ports",
        if explicit {
            if owner { "only what you share (owner devices default to explicit)" } else { "only what you share" }
        } else {
            "anything listening, for your own devices"
        }
    ));
    if !recent.is_empty() {
        ui::say("Recent");
        for (at, s, v, o) in &recent {
            ui::say(&format!("  {}  {s} {v} ({o})", crate::ask_window::end_text(*at)));
        }
    }
    ui::say(&format!(
        "Change: `tunlion block {name} shell` · `tunlion unblock {name} shell` · `tunlion allow <who> <verb> {name}` · `tunlion tag {name} <group>`"
    ));
    Ok(())
}

/// Whether `tunlion devices <device>` should show the access view: an access
/// store exists here and the name is a device it knows.
pub(crate) fn applies(device: &str) -> bool {
    let config_dir = crate::settings::config_dir();
    if !filament_peerloop::access_store::PersistentAccessStore::exists(&config_dir) {
        return false;
    }
    Snapshot::open().map(|s| s.device(device).is_some()).unwrap_or(false) || parse_device_id(device).is_some()
}
