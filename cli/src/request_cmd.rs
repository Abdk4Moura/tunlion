//! Requests on signed objects (design section 10): `tunlion ask`, and the
//! signed half of `tunlion requests` (list, approve, deny).
//!
//! A request is a `Request` object the asker signs and gossip carries; an
//! answer is an `Answer` object that grants exactly the scope it shows. Which
//! requests are open, and whether an answer counts, are the engine's
//! (`tunlion_access::requests`); this module builds, signs and prints.

use anyhow::Result;
use filament_peerloop::access_store::{convert_target, device_id, hash_id};
use serde_json::{Value, json};
use tunlion_access::requests::{AskRefusal, request_device};
use tunlion_objects::{Grant, GrantVerb, Grantee, Hash, Object, Target};

use crate::access_cli::{Fleet, Snapshot, fleet_change, fleet_text, sign_as_device, sync, until};
use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{ExitKind, err};
use crate::owner_proof::parse_use_verb;
use crate::policy::interactive_allowed;
use crate::rules_cmd::{until_text, verb_text};
use crate::ui;

/// A note is one short line, shown quoted as the asker's words.
pub(crate) fn clean_note(raw: Option<&str>) -> Result<Option<String>> {
    let Some(n) = raw.map(str::trim).filter(|n| !n.is_empty()) else { return Ok(None) };
    if n.chars().any(char::is_control) || n.chars().count() > 100 {
        crate::bail_usage!("--note is one short line (at most 100 characters, no line breaks)");
    }
    Ok(Some(n.to_string()))
}

fn engine_grant_verb(v: &GrantVerb) -> tunlion_access::GrantVerb {
    match v {
        GrantVerb::Use(x) => tunlion_access::GrantVerb::Use(filament_peerloop::access_store::convert_verb(*x)),
        _ => tunlion_access::GrantVerb::Connect,
    }
}

fn refusal_text(r: AskRefusal, target: &str) -> String {
    match r {
        AskRefusal::Shape => "ask for a verb on one device (files, folders or shell) or to connect to one service (<device>/<service>)".into(),
        AskRefusal::Frozen => format!("{target} or this device is frozen or removed"),
        AskRefusal::NotIntroduced => format!("{target} does not know this device: pair first (only introduced parties ask)"),
        AskRefusal::AlreadyAllowed => "that is already allowed: nothing to ask".into(),
        AskRefusal::RateLimited => "five requests in the last hour: wait before asking again".into(),
    }
}

/// `tunlion ask <device> <verb>` or `tunlion ask <device>/<service>`.
pub(crate) async fn ask_cmd(target: String, verb: Option<String>, for_: Option<String>, note: Option<String>, json_out: bool) -> Result<()> {
    let mut snap = Snapshot::open()?;
    let (gverb, tgt) = if target.contains('/') {
        if verb.as_deref().is_some_and(|v| v != "connect") {
            crate::bail_usage!("a service is asked to connect to: tunlion ask <device>/<service>");
        }
        (GrantVerb::Connect, snap.target(&target, true)?)
    } else {
        let v = verb.ok_or_else(|| err(ExitKind::Usage, "what for? `tunlion ask <device> shell` (or files, or folders), or `tunlion ask <device>/<service>`"))?;
        (GrantVerb::Use(parse_use_verb(&v)?), Target::Device(snap.device_or_err(&target)?))
    };
    let note = clean_note(note.as_deref())?;
    let end = until(for_.as_deref().or(Some("1h")), snap.now)?;
    let Some(end) = end else { crate::bail_usage!("a request always ends: --for 2h, --for 1d, or a date") };
    let t = match &tgt {
        Target::Device(d) | Target::Service(d, _) => *d,
        _ => unreachable!("ask targets one device"),
    };
    let tname = snap.name_of(&t);
    if let Some(r) = snap.engine().ask_refusal(&device_id(&t), &snap.me_id(), &engine_grant_verb(&gverb), &convert_target(&tgt)) {
        return Err(err(
            if r == AskRefusal::NotIntroduced { ExitKind::UnknownDevice } else { ExitKind::Usage },
            format!("refused: {}", refusal_text(r, &tname)),
        ));
    }
    let grant = Grant { from: Grantee::Device(snap.me), verb: gverb.clone(), target: tgt.clone(), until: Some(end) };
    let at = snap.now;
    let h = sign_as_device(&mut snap, Object::Request { grant, at, note: note.clone() })?;
    sync().await;
    let id = hash_id(&h);
    if json_out {
        ui::json_out(&json!({
            "ok": true, "action": "ask", "request_id": id, "target": snap.target_text(&tgt),
            "verb": verb_text(&gverb), "until": end, "note": note,
        }));
    } else {
        ui::say(&format!(
            "{} asked {tname} to let you {} on {} {} (request {})",
            ui::paint(ui::Tone::Ok, "ok"),
            verb_text(&gverb),
            snap.target_text(&tgt),
            until_text(Some(end)),
            &id[..12]
        ));
        ui::say(&format!("  {tname} (or your passkey) answers with `tunlion requests approve {}`", &id[..12]));
    }
    Ok(())
}

/// One open request, as this device sees it.
struct Open {
    hash: Hash,
    asker: [u8; 32],
    grant: Grant,
    note: Option<String>,
    target: [u8; 32],
}

fn open_requests(snap: &Snapshot) -> Vec<Open> {
    let e = snap.engine();
    let mut targets: Vec<String> = Vec::new();
    for o in &snap.b.objects {
        if let tunlion_access::Object::Request { target, .. } = o {
            if let Some(d) = request_device(target) {
                if !targets.contains(d) {
                    targets.push(d.clone());
                }
            }
        }
    }
    let ids: Vec<String> = targets.iter().flat_map(|t| e.open_requests(t)).collect();
    let mut out = Vec::new();
    for (h, s) in snap.ps.store().iter() {
        let Object::Request { grant, note, .. } = &s.object else { continue };
        if !ids.contains(&hash_id(h)) {
            continue;
        }
        let (Grantee::Device(asker), Some(target)) = (&grant.from, match &grant.target {
            Target::Device(d) | Target::Service(d, _) => Some(*d),
            _ => None,
        }) else {
            continue;
        };
        out.push(Open { hash: *h, asker: *asker, grant: grant.clone(), note: note.clone(), target });
    }
    out
}

fn open_json(snap: &Snapshot, r: &Open) -> Value {
    json!({
        "id": hash_id(&r.hash),
        "asker": snap.name_of(&r.asker),
        "verb": verb_text(&r.grant.verb),
        "target": snap.target_text(&r.grant.target),
        "until": r.grant.until,
        "note": r.note,
        "answer_here": r.target == snap.me,
    })
}

/// The signed requests for `tunlion requests --json`, when this device has an
/// access store.
pub(crate) fn access_requests_json() -> Option<Value> {
    let config_dir = crate::settings::config_dir();
    if !filament_peerloop::access_store::PersistentAccessStore::exists(&config_dir) {
        return None;
    }
    let snap = Snapshot::open().ok()?;
    Some(Value::Array(open_requests(&snap).iter().map(|r| open_json(&snap, r)).collect()))
}

/// The signed half of `tunlion requests`, printed for a person. Nothing when
/// this device has no access store.
pub(crate) fn print_open() -> Result<()> {
    let config_dir = crate::settings::config_dir();
    if !filament_peerloop::access_store::PersistentAccessStore::exists(&config_dir) {
        return Ok(());
    }
    let snap = Snapshot::open()?;
    let open = open_requests(&snap);
    if open.is_empty() {
        ui::say("No access requests.");
        return Ok(());
    }
    ui::say(&format!("Access requests ({}):", open.len()));
    for r in &open {
        let note = r.note.as_deref().map(|n| format!(" · \"{n}\"")).unwrap_or_default();
        let how = if r.target == snap.me { "" } else { "  (answer with your passkey)" };
        ui::say(&format!(
            "  {}  {} asks to {} on {} {}{note}{how}",
            &hash_id(&r.hash)[..12],
            snap.name_of(&r.asker),
            verb_text(&r.grant.verb),
            snap.target_text(&r.grant.target),
            until_text(r.grant.until),
        ));
    }
    ui::say("  tunlion requests approve <id> [--for 1h]  ·  tunlion requests deny <id>");
    Ok(())
}

/// Whether a request id is a signed request's (hex) rather than the old
/// numeric consent store's.
pub(crate) fn is_object_id(id: &str) -> bool {
    // consent ids count up from 1; a signed request is named by at least 8
    // hex digits of its hash
    id.len() >= 8 && id.chars().all(|c| c.is_ascii_hexdigit())
}

/// `tunlion requests approve <id>` / `deny <id>` for a signed request.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn answer_cmd(
    id: String,
    allow: bool,
    for_: Option<String>,
    widen: bool,
    queue: bool,
    yes: bool,
    auth: OwnerAuthArgs,
    json_out: bool,
) -> Result<()> {
    let mut snap = Snapshot::open()?;
    let open = open_requests(&snap);
    let hits: Vec<&Open> = open.iter().filter(|r| hash_id(&r.hash).starts_with(&id.to_ascii_lowercase())).collect();
    let r = match hits.as_slice() {
        [r] => *r,
        [] => {
            return Err(err(
                ExitKind::Usage,
                format!("no open request {id}: it was answered, replaced by a newer one, or expired (`tunlion requests` lists the open ones)"),
            ));
        }
        _ => crate::bail_usage!("{id} matches {} requests: give more of its id", hits.len()),
    };
    let asked = r.grant.until;
    let scope = if allow {
        let end = match for_.as_deref() {
            Some(f) => until(Some(f), snap.now)?,
            None => asked,
        };
        let wider = match (end, asked) {
            (None, Some(_)) => true,
            (Some(e), Some(a)) => e > a,
            _ => false,
        };
        if wider && !widen {
            let shown = format!("{} (asked {})", until_text(end), until_text(asked));
            if !interactive_allowed() {
                return Err(err(ExitKind::Usage, format!("refused: {shown} is longer than asked: pass --widen to grant it")));
            }
            if !crate::owner_proof::confirm_yes_no(&format!("  That is longer than asked: {shown}. Grant the longer time? [y/N]: "), false)? {
                anyhow::bail!("cancelled");
            }
        }
        Some(Grant { from: r.grant.from.clone(), verb: r.grant.verb.clone(), target: r.grant.target.clone(), until: end })
    } else {
        None
    };
    let sentence = match &scope {
        Some(g) => format!(
            "{} may {} on {} {}",
            snap.name_of(&r.asker),
            verb_text(&g.verb),
            snap.target_text(&g.target),
            until_text(g.until)
        ),
        None => format!("declined {}'s request", snap.name_of(&r.asker)),
    };
    let answer = Object::Answer { request: r.hash, scope, at: snap.now };
    let (target, request_hash) = (r.target, r.hash);
    let here = target == snap.me && !queue;
    let (layer, done) = if here {
        if !yes {
            if !interactive_allowed() {
                return Err(err(ExitKind::Usage, "refused: needs --yes (or run in a terminal)"));
            }
            if !crate::owner_proof::confirm_yes_no(&format!("  {sentence}? [Y/n]: "), true)? {
                anyhow::bail!("cancelled");
            }
        }
        let h = sign_as_device(&mut snap, answer)?;
        ("device", Fleet::Signed(h))
    } else {
        drop(snap);
        ("fleet", fleet_change(vec![answer], &auth, queue, false)?)
    };
    sync().await;
    if json_out {
        let mut v = json!({"ok": true, "action": if allow { "approve" } else { "deny" }, "request_id": hash_id(&request_hash), "layer": layer, "answer": sentence});
        if let (Some(a), Value::Object(b)) = (v.as_object_mut(), done.json()) {
            a.extend(b);
        }
        ui::json_out(&v);
    } else {
        let how = if layer == "device" { crate::access_cli::device_text() } else { fleet_text(&done) };
        ui::say(&format!("{sentence}: {how}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_is_one_short_line() {
        assert_eq!(clean_note(Some("  movie night ")).unwrap().as_deref(), Some("movie night"));
        assert_eq!(clean_note(Some("   ")).unwrap(), None);
        assert!(clean_note(Some("two\nlines")).is_err());
        assert!(clean_note(Some(&"x".repeat(101))).is_err());
    }

    #[test]
    fn signed_request_ids_are_told_from_consent_ids() {
        assert!(is_object_id("3f9a1c2b"));
        assert!(is_object_id("12345678"));
        assert!(!is_object_id("7"));
        assert!(!is_object_id("3f9a1c"));
        assert!(!is_object_id("3f9a1c2z"));
    }
}
