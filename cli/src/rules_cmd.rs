//! `tunlion tag`, `tunlion allow`, `tunlion block` and `tunlion unblock`
//! (design sections 3, 5 and 7).
//!
//! - `tag <device> <group>`: a `Tag` (owner proof).
//! - `allow <from> <verb> <target>`: a `Grant`. On this device it is device
//!   layer and signed by this device; anything wider is fleet and needs owner
//!   proof. `--exception` makes a passkey `Exception` instead: one subject, one
//!   verb, one device, past its never switch, for an hour by default.
//! - `block <device> <verb>`: on this device, its own never switch; anywhere
//!   else a remote `Never` (owner proof, only narrows).
//! - `unblock`: this device's own switch only.
//!
//! The typing of a rule, and every decision the notes report, come from the
//! engine (`tunlion_access::rules`, `Engine::never`).

use anyhow::Result;
use filament_peerloop::access_store::{convert_grantee, convert_target, device_id};
use serde_json::json;
use tunlion_access::rules::{GroupKind, group_kinds, rule_ok};
use tunlion_objects::{Grant, GrantVerb, Grantee, Object, Target, Verb};

use crate::access_cli::{Fleet, Snapshot, fleet_change, fleet_text, group_name, sign_as_device, sync, until};
use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{ExitKind, err};
use crate::owner_proof::{parse_grant_verb, parse_use_verb};
use crate::policy::interactive_allowed;
use crate::ui;

/// How a verb reads in a sentence.
pub(crate) fn verb_text(v: &GrantVerb) -> String {
    match v {
        GrantVerb::Use(Verb::Files) => "send files".into(),
        GrantVerb::Use(Verb::Folders) => "open folders".into(),
        GrantVerb::Use(Verb::Shell) => "open a shell".into(),
        GrantVerb::Connect => "connect".into(),
        GrantVerb::Route(p) => format!("route {}/{}", p.addr(), p.len()),
    }
}

pub(crate) fn verb_word(v: Verb) -> &'static str {
    match v {
        Verb::Files => "files",
        Verb::Folders => "folders",
        Verb::Shell => "shell",
    }
}

fn access_verb(v: Verb) -> tunlion_access::Verb {
    filament_peerloop::access_store::convert_verb(v)
}

pub(crate) fn until_text(u: Option<u64>) -> String {
    match u {
        None => "until revoked".into(),
        Some(t) => format!("until {}", crate::ask_window::end_text(t)),
    }
}

/// `tunlion tag <device> <group>`.
pub(crate) async fn tag_cmd(device: String, group: String, queue: bool, auth: OwnerAuthArgs, json_out: bool) -> Result<()> {
    let snap = Snapshot::open()?;
    let dk = snap.device_or_err(&device)?;
    let group = group_name(&group)?;
    if group_kinds(&snap.b.objects).get(&group) == Some(&GroupKind::Services) {
        crate::bail_usage!("{group} is a group of services; a device goes in a group of devices");
    }
    let name = snap.name_of(&dk);
    if snap.engine().groups(&device_id(&dk)).contains(&group) {
        if json_out {
            ui::json_out(&json!({"ok": true, "action": "tag", "device": name, "group": group, "status": "already"}));
        } else {
            ui::say(&format!("{name} is already in {group}."));
        }
        return Ok(());
    }
    drop(snap);
    let done = fleet_change(vec![Object::Tag { device: dk, group: group.clone() }], &auth, queue, false)?;
    sync().await;
    if json_out {
        let mut v = json!({"ok": true, "action": "tag", "device": name, "group": group});
        merge(&mut v, done.json());
        ui::json_out(&v);
    } else {
        ui::say(&format!("{name} in {group}: {}", fleet_text(&done)));
    }
    Ok(())
}

fn merge(v: &mut serde_json::Value, extra: serde_json::Value) {
    if let (Some(a), serde_json::Value::Object(b)) = (v.as_object_mut(), extra) {
        a.extend(b);
    }
}

/// The device a target names, when it names exactly one.
fn target_device(t: &Target) -> Option<[u8; 32]> {
    match t {
        Target::Device(d) | Target::Service(d, _) => Some(*d),
        _ => None,
    }
}

/// `tunlion allow <from> <verb> <target>`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn allow_cmd(
    from: String,
    verb: String,
    target: String,
    until_raw: Option<String>,
    exception: bool,
    queue: bool,
    yes: bool,
    auth: OwnerAuthArgs,
    json_out: bool,
) -> Result<()> {
    let mut snap = Snapshot::open()?;
    let gverb = parse_grant_verb(&verb)?;
    let grantee = snap.grantee(&from)?;
    let tgt = snap.target(&target, gverb == GrantVerb::Connect)?;
    let kinds = group_kinds(&snap.b.objects);
    let averb = match &gverb {
        GrantVerb::Use(v) => tunlion_access::GrantVerb::Use(access_verb(*v)),
        GrantVerb::Connect => tunlion_access::GrantVerb::Connect,
        GrantVerb::Route(p) => tunlion_access::GrantVerb::Route(
            tunlion_access::Prefix::new(p.addr(), p.len()).ok_or_else(|| err(ExitKind::Usage, "invalid route prefix"))?,
        ),
    };
    if let Some(why) = rule_ok(&convert_grantee(&grantee), &averb, &convert_target(&tgt), &kinds) {
        return Err(err(ExitKind::Usage, format!("refused: {why}")));
    }
    let who = snap.grantee_text(&grantee);
    let on = snap.target_text(&tgt);

    if exception {
        return exception_cmd(snap, grantee, gverb, tgt, until_raw, queue, auth, json_out).await;
    }

    let end = until(until_raw.as_deref(), snap.now)?;
    let grant = Grant { from: grantee, verb: gverb.clone(), target: tgt.clone(), until: end };
    let here = target_device(&tgt) == Some(snap.me) && !queue;
    let sentence = format!("{who} may {} on {on} {}", verb_text(&gverb), until_text(end));
    let (layer, done) = if here {
        // Device layer: whoever has access to this device may grant on it.
        if !yes {
            if !interactive_allowed() {
                return Err(err(ExitKind::Usage, "refused: needs --yes (or run in a terminal)"));
            }
            if !crate::owner_proof::confirm_yes_no(&format!("  Allow: {sentence}? [Y/n]: "), true)? {
                anyhow::bail!("cancelled");
            }
        }
        let h = sign_as_device(&mut snap, Object::Grant(grant))?;
        ("device", Fleet::Signed(h))
    } else {
        drop(snap);
        ("fleet", fleet_change(vec![Object::Grant(grant)], &auth, queue, false)?)
    };
    sync().await;
    // What would still stop it on the target device, from the engine.
    let notes = match (target_device(&tgt), &gverb) {
        (Some(t), GrantVerb::Use(v)) => stopped_by(&Snapshot::open()?, &t, *v),
        _ => Vec::new(),
    };
    if json_out {
        let mut v = json!({
            "ok": true, "action": "allow", "layer": layer, "rule": sentence,
            "until": end, "stopped_by": notes,
        });
        merge(&mut v, done.json());
        ui::json_out(&v);
    } else {
        let how = if layer == "device" { crate::access_cli::device_text() } else { fleet_text(&done) };
        ui::say(&format!("{sentence}: {how}"));
        for n in notes {
            ui::say(&format!("  note: {n}"));
        }
    }
    Ok(())
}

/// What switches on `t` refuse `v` whatever the rules say, as sentences.
fn stopped_by(snap: &Snapshot, t: &[u8; 32], v: Verb) -> Vec<String> {
    let e = snap.engine();
    let id = device_id(t);
    let name = snap.name_of(t);
    let mut out = Vec::new();
    if e.never(&id, access_verb(v)) {
        out.push(format!(
            "{name} has {} switched off; it stays refused until switched on there (or allow it anyway with --exception)",
            verb_word(v)
        ));
    } else if v == Verb::Shell && snap.b.world.owner_devices.contains(&id) {
        out.push(format!("{name} is an owner device: closed to shell unless admin rights open it there"));
    }
    out
}

/// `allow ... --exception`: a passkey exception past a never switch (or an
/// owner device's shell closure). One subject, one verb, one device; inside
/// the mesh only; one hour unless `--until` says otherwise.
#[allow(clippy::too_many_arguments)]
async fn exception_cmd(
    snap: Snapshot,
    grantee: Grantee,
    gverb: GrantVerb,
    tgt: Target,
    until_raw: Option<String>,
    queue: bool,
    auth: OwnerAuthArgs,
    json_out: bool,
) -> Result<()> {
    let (Grantee::Device(subject), GrantVerb::Use(v), Target::Device(device)) = (&grantee, &gverb, &tgt) else {
        crate::bail_usage!("an exception names one device, one verb (files, folders or shell) and one device: tunlion allow <device> shell <device> --exception");
    };
    if auth.owner_device {
        return Err(err(ExitKind::Denied, "an exception needs a passkey or the recovery phrase (rank 2), not an owner-device key"));
    }
    let end = match until(until_raw.as_deref().or(Some("1h")), snap.now)? {
        Some(e) => e,
        None => crate::bail_usage!("an exception always ends: give --until a duration or a time"),
    };
    let sentence = format!(
        "{} may {} on {} {} (a passkey exception)",
        snap.name_of(subject),
        verb_text(&gverb),
        snap.name_of(device),
        until_text(Some(end))
    );
    let object = Object::Exception { device: *device, subject: *subject, verb: *v, until: end };
    drop(snap);
    let done = fleet_change(vec![object], &auth, queue, true)?;
    sync().await;
    if json_out {
        let mut j = json!({"ok": true, "action": "exception", "rule": sentence, "until": end});
        merge(&mut j, done.json());
        ui::json_out(&j);
    } else {
        ui::say(&format!("{sentence}: {}", fleet_text(&done)));
    }
    Ok(())
}

/// `tunlion block <device> <verb>` and `tunlion unblock <device> <verb>`.
pub(crate) async fn block_cmd(
    device: String,
    verb: String,
    off: bool,
    queue: bool,
    auth: OwnerAuthArgs,
    json_out: bool,
) -> Result<()> {
    let mut snap = Snapshot::open()?;
    let dk = snap.device_or_err(&device)?;
    let v = parse_use_verb(&verb)?;
    let name = snap.name_of(&dk);
    let word = verb_word(v);
    let action = if off { "block" } else { "unblock" };
    if dk == snap.me && !queue {
        // This device's own switch: a local setting, never signed or sent.
        snap.ps.update_local_settings(|ls| {
            if off {
                ls.never.insert(word.to_string());
            } else {
                ls.never.remove(word);
            }
        })?;
        sync().await;
        // A remote never (owner proof) is an object; the local switch does not lift it.
        let still = !off && Snapshot::open()?.engine().never(&device_id(&dk), access_verb(v));
        if json_out {
            ui::json_out(&json!({"ok": true, "action": action, "device": name, "verb": word, "layer": "device", "status": "set", "still_off": still}));
        } else if off {
            ui::say(&format!("{} {word} is off on this device ({name}); no rule opens it, only a passkey exception for an hour.", ui::paint(ui::Tone::Ok, "ok")));
        } else if still {
            ui::say(&format!("{name}'s own {word} switch is on again, but a never set with owner proof still keeps {word} off here."));
        } else {
            ui::say(&format!("{} {word} is switched on again on this device; rules decide it.", ui::paint(ui::Tone::Ok, "ok")));
        }
        return Ok(());
    }
    if !off {
        return Err(err(
            ExitKind::Denied,
            format!("only {name} switches its own {word} back on: run `tunlion unblock {name} {word}` on {name}"),
        ));
    }
    drop(snap);
    let done = fleet_change(vec![Object::Never { device: dk, verb: v }], &auth, queue, false)?;
    sync().await;
    if json_out {
        let mut j = json!({"ok": true, "action": action, "device": name, "verb": word, "layer": "fleet"});
        merge(&mut j, done.json());
        ui::json_out(&j);
    } else {
        ui::say(&format!("{word} off on {name}: {}", fleet_text(&done)));
    }
    Ok(())
}
