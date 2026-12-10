//! `tunlion requests --json`: what waits on this device, in one line.
//!
//! The asks the daemon's `list-pending` answer gives, plus
//! the device counts and whose access ends soon, read straight from this
//! device's stores (requests.json, the device store, the capability store).
//! No control socket, so it answers on Windows and with no daemon, and it
//! writes nothing: an expired or barred ask is left out of the answer, not
//! rewritten in the store.

use std::collections::BTreeMap;

use serde_json::Value;

use filament_peerloop::access_store::{request_rows, PersistentAccessStore, RequestRow};

use crate::api_types as api;
use crate::request_flow;

/// Access that ends within this window is "ending soon".
const SOON_SECS: u64 = 7 * 86400;

/// How long ago, in the words `tunlion requests` uses.
fn ago(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then);
    if s < 60 {
        format!("{s}s ago")
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else {
        format!("{}h ago", s / 3600)
    }
}

/// The devices the counts are about: your own (tier FLEET), never a
/// temporary box (a CI lease, a borrowed machine). "3 devices online" counted
/// three CI leases and read on the owner's Mac as "it only finds one device".
/// A device that holds no devices of its own (paired by code only) counts what
/// it has paired, temporary boxes still left out. Pure.
pub(crate) fn own_devices<'a>(active: &[&'a Value], perms: &[Value]) -> Vec<&'a Value> {
    // The row's own tier (`devices --json` `tier`), else the perms row's.
    let tier = |d: &Value| {
        d["tier"]
            .as_str()
            .or_else(|| perms.iter().find(|p| p["name"] == d["name"]).and_then(|p| p["tier"].as_str()))
            .unwrap_or("")
            .to_string()
    };
    let temporary = |d: &Value| d["ephemeral"].as_bool() == Some(true) || tier(d) == "EPHEMERAL";
    // MESH: one of your devices known from your owner's roster, not yet in
    // contact here. Still yours.
    let mine: Vec<&Value> =
        active.iter().copied().filter(|d| !temporary(d) && matches!(tier(d).as_str(), "FLEET" | "MESH")).collect();
    if !mine.is_empty() {
        return mine;
    }
    active.iter().copied().filter(|d| !temporary(d)).collect()
}

/// Each capability `name` holds here that ends, with its end, from its
/// `device_perms` rows (`caps[].{action, resource, valid_until, effective}`).
/// A capability held twice ends at the LATER end, and not at all when any
/// live row has no end; an end already past is no end here. Pure.
pub(crate) fn cap_ends(perms: &[Value], name: &str, now: u64) -> Vec<(String, u64)> {
    let Some(rows) = perms.iter().find(|p| p["name"].as_str() == Some(name)).and_then(|p| p["caps"].as_array()) else {
        return Vec::new();
    };
    let live: Vec<&Value> = rows
        .iter()
        .filter(|c| c["resource"].as_str() == Some("self") && c["effective"].as_bool() != Some(false))
        .filter(|c| c["valid_until"].as_u64().is_none_or(|t| t > now))
        .collect();
    let mut out: Vec<(String, u64)> = Vec::new();
    for action in live.iter().filter_map(|c| c["action"].as_str()) {
        if out.iter().any(|(a, _)| a == action) {
            continue;
        }
        let ends: Vec<Option<u64>> =
            live.iter().filter(|c| c["action"].as_str() == Some(action)).map(|c| c["valid_until"].as_u64()).collect();
        if ends.iter().all(Option::is_some) {
            if let Some(t) = ends.iter().flatten().max() {
                out.push((action.to_string(), *t));
            }
        }
    }
    out
}

/// The report from already-read stores. Pure, so it is tested with no files.
///
/// - `requests`: requests.json as stored.
/// - `store`: the device store's records (None when unreadable: then no ask is
///   judged barred, as the daemon does).
/// - `devices`: `devices --json` rows (`name`, `state`, `online`, `caps`,
///   `accessUntil`).
/// - `perms`: device_perms rows (`name`, `caps[].{resource, valid_until, effective}`).
pub(crate) fn report(
    requests: &[crate::PendingRequest],
    store: Option<&[Value]>,
    devices: &[Value],
    perms: &[Value],
    now: u64,
    access_requests: Vec<api::AccessRequest>,
) -> api::RequestsReport {
    let asks = requests
        .iter()
        .filter(|r| r.status == "pending")
        .filter(|r| now.saturating_sub(r.timestamp) <= crate::REQUEST_TTL_SECS)
        .filter(|r| store.and_then(|s| crate::request_bar_in(s, &r.peer, now)).is_none())
        .map(|r| api::Ask::new(ago(now, r.timestamp), r.capability.clone(), r.id, r.peer.clone(), r.ask().map(crate::ask_window::wire_word)))
        .collect();

    let active: Vec<&Value> = devices.iter().filter(|d| d["state"].as_str().unwrap_or("active") == "active").collect();
    let counted = own_devices(&active, perms);
    // Online is known only when the daemon answered for at least one device.
    let known = counted.iter().any(|d| d["online"].is_boolean());
    let online = known.then(|| counted.iter().filter(|d| d["online"].as_bool() == Some(true)).count() as u32);

    let mut ending_soon: Vec<api::EndingSoon> = active
        .iter()
        .filter_map(|d| {
            let name = d["name"].as_str()?;
            // The earliest end: the end of all its access (an invitation's
            // deadline) or a capability's own end, whichever comes first.
            // It used to be the invitation's deadline when there was one,
            // which hid a 1 hour grant behind a deadline months away (#881).
            let all = d["accessUntil"].as_u64().filter(|t| *t > now).map(|t| (t, None));
            let caps = cap_ends(perms, name, now).into_iter().map(|(c, t)| (t, Some(c)));
            let (until, cap) = all.into_iter().chain(caps).min_by_key(|(t, _)| *t)?;
            (until - now < SOON_SECS).then(|| api::EndingSoon {
                cap,
                caps: d["caps"].as_array().map(|a| a.iter().filter_map(|c| c.as_str().map(str::to_string)).collect()).unwrap_or_default(),
                ends: until,
                name: name.to_string(),
            })
        })
        .collect();
    ending_soon.sort_by_key(|e| e.ends);

    api::RequestsReport {
        access_requests,
        api_version: api::API_VERSION,
        asks,
        devices: api::DeviceCounts { online, total: counted.len() as u32 },
        ending_soon,
        ok: true,
        verb: "requests".to_string(),
    }
}

/// Read the stores and print the report as one line on stdout.
pub(crate) async fn requests_json() -> anyhow::Result<()> {
    let now = crate::capability::now_secs();
    let all = crate::devices_store::devices_load();
    let devices = crate::dispatch::devices_json_rows(&all).await;
    let perms = crate::device_access::perms_json(&crate::device_access::row_names(&devices));
    // An ask the device's access already covers is settled, not waiting
    // (read-only here: left in the store, out of the answer).
    let requests: Vec<crate::PendingRequest> =
        crate::load_requests().into_iter().filter(|r| r.status != "pending" || !crate::request_covered(r, now)).collect();
    let signed = signed_rows_here(now)
        .into_iter()
        .filter(|r| wire_listed(r, now))
        .map(|r| r.request)
        .collect();
    let r = report(&requests, crate::devices_store_snapshot().as_deref(), &devices, &perms, now, signed);
    crate::ui::json_out(&serde_json::to_value(&r)?);
    Ok(())
}

// ---------------------------------------------------------------------------
// The signed requests (docs/requests-contract.md section 4)

/// The names this device knows, by key, and the people it has named: a
/// linked mesh's petname, by its owner fingerprint. A name is never a key.
#[derive(Clone, Debug, Default)]
pub(crate) struct Names {
    pub by_key: BTreeMap<[u8; 32], String>,
    pub owner_of: BTreeMap<[u8; 32], [u8; 32]>,
    pub person_of: BTreeMap<[u8; 32], String>,
}

impl Names {
    /// A device's name, or `a device` (never hex).
    pub(crate) fn device(&self, key: &[u8; 32]) -> String {
        self.by_key.get(key).cloned().unwrap_or_else(|| "a device".to_string())
    }

    /// A person's name (a linked mesh's petname), or `someone`.
    pub(crate) fn person(&self, owner: Option<[u8; 32]>) -> String {
        owner
            .and_then(|o| self.person_of.get(&o).cloned())
            .unwrap_or_else(|| "someone".to_string())
    }

    /// The owner fingerprint of a device, when a certificate here says.
    pub(crate) fn owner(&self, key: &[u8; 32]) -> Option<[u8; 32]> {
        self.owner_of.get(key).copied()
    }
}

/// The local name and owner, added to a map (this device need not be paired
/// with itself).
pub(crate) fn add_here(names: &mut Names, me: &[u8; 32], owner: Option<[u8; 32]>) {
    names.by_key.entry(*me).or_insert_with(crate::display_name);
    if let Some(o) = owner {
        names.owner_of.entry(*me).or_insert(o);
    }
}

/// Every device name, owner and linked person known here, by key. Reads the
/// same stores `devices` does; writes nothing.
pub(crate) fn names_here() -> Names {
    let mut names = Names::default();
    for known in crate::device_names::known_devices() {
        let Some(key) = known.key else { continue };
        names.by_key.entry(key).or_insert(known.name.clone());
        if let Some(cert) = crate::device_view::device_cert_for(&known.name) {
            names.owner_of.entry(key).or_insert(cert.user_pub);
        }
    }
    if let Ok(me) = crate::overlay::overlay_pubkey_bytes() {
        add_here(&mut names, &me, request_flow::local_owner());
    }
    // A linked mesh's petname is the person's name (contract 4): a Link
    // object names the other mesh by its owner fingerprint.
    let dir = crate::settings::config_dir();
    if PersistentAccessStore::has_files(&dir) {
        if let Ok(ps) = PersistentAccessStore::open(&dir) {
            let now = crate::capability::now_secs();
            for (_, signed) in ps.store().iter() {
                if let tunlion_objects::Object::Link { mesh, petname, until } = &signed.object {
                    if until.is_none_or(|u| u > now) {
                        names.person_of.entry(*mesh).or_insert_with(|| petname.clone());
                    }
                }
            }
        }
    }
    names
}

/// One signed request with what the CLI needs to answer it: the wire shape it
/// reports, its two device keys and the asker's relation as the card words it.
#[derive(Clone, Debug)]
pub(crate) struct SignedRow {
    pub request: api::AccessRequest,
    pub asker_key: [u8; 32],
    pub target_key: [u8; 32],
    pub asker_kind: crate::request_flow::AskKind,
    /// The row's `owner_key_here`: a live owner key of the target's owner is
    /// held here, so this device can answer as the owner (the wire's
    /// `proofs` names only the file key for now, contract section 4).
    pub answer_as_owner: bool,
}

/// The contract's listing rule over a named row (4): a request this device or
/// one of its owner's devices can answer while it is pending, and every
/// request this device asked until it expires, in any status. Pure.
pub(crate) fn wire_listed(row: &SignedRow, now: u64) -> bool {
    let answerable = row.request.target_is_here || row.answer_as_owner || row.request.holder_is_mine;
    (answerable && row.request.status == "pending") || (row.request.mine && now <= row.request.expires_at)
}

/// The cards `tunlion requests` shows: the pending requests waiting on this
/// device (its own person, or the owner here). Pure.
pub(crate) fn live_answerable(row: &SignedRow) -> bool {
    row.request.status == "pending" && (row.request.target_is_here || row.answer_as_owner)
}

/// The display words for the asker's relation.
fn card_kind(kind: tunlion_access::requests::AskerKind) -> crate::request_flow::AskKind {
    use tunlion_access::requests::AskerKind;
    match kind {
        AskerKind::YourDevice => crate::request_flow::AskKind::YourDevice,
        AskerKind::Person => crate::request_flow::AskKind::Person,
        AskerKind::Guest => crate::request_flow::AskKind::Guest,
    }
}

/// One row in the spec's wire shape (UX spec 1.1, contract 4). Pure. A name
/// this device does not know is `a device` or `someone`, never a key.
pub(crate) fn access_request(
    row: &RequestRow,
    names: &Names,
    owner_key_file_here: bool,
) -> SignedRow {
    // The asked length as the card shows it: `today` keeps its token rather
    // than being rebuilt from the hours to midnight (the review's `--for
    // today` case; M2 will carry the exact token across devices).
    let wants = request_flow::asked_token(row.held.until, row.held.at);
    let accept = api::accept_window(wants.as_deref());
    let device = names.device(&row.asker);
    let asker_name = match row.asker_kind {
        tunlion_access::requests::AskerKind::YourDevice => device.clone(),
        _ => names.person(names.owner(&row.asker)),
    };
    let granted_until = match &row.state {
        tunlion_access::requests::RequestState::Accepted { until, .. } => u64::try_from(*until).ok(),
        _ => None,
    };
    let proofs = if row.owner_key_here && owner_key_file_here {
        vec!["owner_key_file".to_string()]
    } else {
        Vec::new()
    };
    SignedRow {
        request: api::AccessRequest {
            accept,
            answered_on: row.answered_on.map(|k| names.device(&k)),
            as_root: false,
            asked_at: u64::try_from(row.held.at).unwrap_or(0),
            asker_device: device,
            asker_kind: row.asker_kind.word().to_string(),
            asker_name,
            capability: request_flow::VerbTag::of_access(row.held.verb).wire().to_string(),
            expires_at: row.expires_at,
            granted_until,
            holder_device: row.holder.map(|k| names.device(&k)),
            holder_is_mine: row.holder_is_mine,
            holder_online: None,
            holder_owner_name: None,
            holds_until: row.holds_until,
            mine: row.mine,
            // The machine prefix of a multi-verb ask is transport, not the
            // asker's words: a person sees the human note only.
            note: request_flow::human_note(row.note.as_deref()),
            proof_unavailable: None,
            proofs,
            request_id: request_flow::hash_hex(&row.hash),
            route: row.route.word().to_string(),
            status: row.state.word().to_string(),
            target: names.device(&row.target),
            target_headless: None,
            target_is_here: row.target_is_here,
            target_lockdown: false,
            wants,
        },
        asker_key: row.asker,
        target_key: row.target,
        asker_kind: card_kind(row.asker_kind),
        answer_as_owner: row.owner_key_here,
    }
}

/// Every signed request this device can see, read through `request_rows` only.
pub(crate) fn signed_rows_here(now: u64) -> Vec<SignedRow> {
    let dir = crate::settings::config_dir();
    if !PersistentAccessStore::has_files(&dir) {
        return Vec::new();
    }
    let Ok(me) = crate::overlay::overlay_pubkey_bytes() else { return Vec::new() };
    let Ok(ps) = PersistentAccessStore::open(&dir) else { return Vec::new() };
    let rows = request_rows(ps.store(), &me, ps.local_state(), now);
    let names = names_here();
    // The CLI signs as the owner with the file owner key only (contract 4:
    // the other proofs are the desktop's).
    let owner_key_file_here = request_flow::credentials_here()
        .iter()
        .any(|c| c.proof == request_flow::Proof::OwnerKeyFile);
    rows.iter().map(|r| access_request(r, &names, owner_key_file_here)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn req(id: u64, peer: &str, cap: &str, at: u64, status: &str) -> crate::PendingRequest {
        crate::PendingRequest { id, peer: peer.into(), capability: cap.into(), timestamp: at, status: status.into(), granted_at: None, wants_secs: None, wants_no_end: None, device: None }
    }

    /// The spec's fields on the wire (UX spec 1.1, contract 4): the spec's
    /// names and words, the listing rule, and never a key where a name goes.
    #[test]
    fn signed_requests_carry_the_spec_fields() {
        use tunlion_access::objects::Verb;
        use tunlion_access::requests::{AskerKind, HeldRequest, Refusal, RequestState, Route};
        let me: [u8; 32] = [1; 32];
        let peer: [u8; 32] = [2; 32];
        let owner: [u8; 32] = [3; 32];
        let at = NOW as i64 - 120;
        let row = RequestRow {
            hash: [4; 32],
            asker: peer,
            target: me,
            note: Some("deploy".into()),
            held: HeldRequest {
                id: hex::encode(peer),
                asker: hex::encode(peer),
                target: hex::encode(me),
                verb: Verb::Shell,
                at,
                until: Some(at + 3 * 86400),
            },
            state: RequestState::Pending,
            expires_at: at as u64 + 3600,
            asker_kind: AskerKind::Person,
            owner_primary: Some(me),
            route: Route::TargetPerson(hex::encode(me)),
            holder: Some(me),
            holder_is_mine: true,
            target_is_here: true,
            owner_key_here: false,
            mine: false,
            holds_until: Some(at as u64 + 600),
            answered_on: None,
        };
        let mut names = Names::default();
        names.by_key.insert(peer, "jane-phone".into());
        names.by_key.insert(me, "studio".into());
        names.owner_of.insert(peer, owner);
        names.owner_of.insert(me, owner);
        names.person_of.insert(owner, "jane".into());
        let r = access_request(&row, &names, false);
        assert_eq!(r.request.request_id.len(), 64);
        assert_eq!(r.request.asker_device, "jane-phone");
        assert_eq!(r.request.asker_name, "jane", "the linked mesh's petname names the person");
        assert_eq!(r.request.asker_kind, "person");
        assert_eq!(r.request.capability, "shell");
        assert_eq!(r.request.target, "studio");
        assert!(r.request.target_is_here);
        assert_eq!(r.request.route, "target_person");
        assert_eq!(r.request.holder_device.as_deref(), Some("studio"));
        assert!(r.request.holder_is_mine);
        assert_eq!(r.request.status, "pending");
        assert_eq!(r.request.wants.as_deref(), Some("3d"));
        assert_eq!(r.request.accept.as_deref(), Some("3d"));
        assert_eq!(r.request.asked_at, at as u64);
        assert_eq!(r.request.expires_at, at as u64 + 3600, "a shell ask lives an hour");
        assert_eq!(r.request.granted_until, None);
        assert_eq!(r.request.holds_until, Some(at as u64 + 600));
        assert!(r.request.proofs.is_empty());
        assert!(r.request.holder_online.is_none());
        assert!(r.request.answered_on.is_none());
        assert!(!r.request.as_root && !r.request.target_lockdown);
        assert!(wire_listed(&r, NOW));
        assert!(live_answerable(&r));
        // An accepted request keeps its signed end, whatever the clock says.
        let mut acc = row.clone();
        acc.state = RequestState::Accepted { answer: "a".into(), until: at + 3600 };
        let a = access_request(&acc, &names, false);
        assert_eq!(a.request.status, "accepted");
        assert_eq!(a.request.granted_until, Some((at + 3600) as u64));
        assert!(!live_answerable(&a));
        assert!(!wire_listed(&a, NOW), "answered and not ours: no longer listed");
        // Our own ask stays listed until it expires, in any status.
        let mut mine = a.clone();
        mine.request.mine = true;
        assert!(wire_listed(&mine, NOW));
        // `--for today`: the row keeps the asked token, not the hours to
        // midnight (the review's case; M2 carries it across devices).
        let mut today = row.clone();
        today.held.at = 1_800_000_000; // 08:00 local in the test environment
        today.held.until = Some(request_flow::today_end(today.held.at as u64) as i64);
        let t = access_request(&today, &names, false);
        assert_eq!(t.request.wants.as_deref(), Some("today"));
        assert_eq!(t.request.accept.as_deref(), Some("today"));
        // The contract's words for a superseded request and a refused route.
        let mut sup = row.clone();
        sup.state = RequestState::Superseded { by: "b".into() };
        let sup = access_request(&sup, &names, false);
        assert_eq!(sup.request.status, "superseded");
        // A newer ask to the same target wins: the card list no longer offers
        // it, and its card reads the spec's done line.
        assert!(!live_answerable(&sup));
        assert!(!wire_listed(&sup, NOW));
        assert_eq!(
            crate::request_flow::done_elsewhere(&sup.request.status, "studio"),
            "Replaced by a newer request"
        );
        let mut refused = row.clone();
        refused.route = Route::Refused(Refusal::Lockdown);
        refused.holder = None;
        let rr = access_request(&refused, &names, false);
        assert_eq!(rr.request.route, "refused_lockdown");
        assert_eq!(rr.request.holder_device, None);
        // No name here is a key: a device is `a device`, a person `someone`.
        let mut unknown = row.clone();
        unknown.asker = [9; 32];
        unknown.owner_key_here = true;
        let u = access_request(&unknown, &Names::default(), true);
        assert_eq!(u.request.asker_device, "a device");
        assert_eq!(u.request.asker_name, "someone");
        assert_eq!(u.request.target, "a device");
        for field in [&u.request.asker_device, &u.request.asker_name, &u.request.target] {
            assert_ne!(field.len(), 64, "a 64-hex key where a name goes: {field}");
        }
        // Proofs: the file owner key only, and only where it is held.
        let mut own = row.clone();
        own.owner_key_here = true;
        own.target_is_here = false;
        own.holder = Some(me);
        assert_eq!(access_request(&own, &names, true).request.proofs, vec!["owner_key_file".to_string()]);
        assert!(access_request(&own, &names, false).request.proofs.is_empty());
        // Listing: not here, not the owner's, not ours: not listed.
        let mut far = row.clone();
        far.target = [7; 32];
        far.asker = [8; 32];
        far.target_is_here = false;
        far.holder_is_mine = false;
        let f = access_request(&far, &names, false);
        assert!(!wire_listed(&f, NOW));
        assert!(!live_answerable(&f));
    }

    #[test]
    fn golden() {
        let requests = vec![
            req(1, "jane-phone", "shell", NOW - 120, "pending"),
            req(2, "web-vps", "mount", NOW - 30, "denied"),
            req(3, "old", "transfer", NOW - crate::REQUEST_TTL_SECS - 1, "pending"),
        ];
        let devices = vec![
            json!({"name": "web-vps", "state": "active", "online": true, "caps": ["shell", "transfer"], "accessUntil": null}),
            json!({"name": "jane-phone", "state": "active", "online": false, "caps": ["transfer"], "accessUntil": NOW + 2 * 86400}),
            json!({"name": "dana", "state": "active", "online": false, "caps": ["transfer"], "accessUntil": null}),
            json!({"name": "far", "state": "active", "online": false, "caps": ["transfer"], "accessUntil": NOW + 30 * 86400}),
            json!({"name": "gone", "state": "revoked", "online": null, "caps": [], "accessUntil": NOW + 86400}),
        ];
        let perms = vec![json!({"name": "dana", "caps": [
            {"action": "transfer", "resource": "self", "valid_until": NOW + 3600, "effective": true},
            {"action": "route", "resource": "net-1", "valid_until": NOW + 60, "effective": true}]})];
        let r = report(&requests, None, &devices, &perms, NOW, vec![]);
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            format!(
                r#"{{"api_version":1,"asks":[{{"accept":"1h","ago":"2m ago","capability":"shell","id":1,"peer":"jane-phone"}}],"devices":{{"online":1,"total":4}},"ending_soon":[{{"cap":"transfer","caps":["transfer"],"ends":{},"name":"dana"}},{{"caps":["transfer"],"ends":{},"name":"jane-phone"}}],"ok":true,"verb":"requests"}}"#,
                NOW + 3600,
                NOW + 2 * 86400
            )
        );
    }

    /// #881: a 1 hour grant from an approved ask on a device whose invitation
    /// runs for months is ending soon, named by its capability. It was hidden
    /// behind the invitation's deadline. A capability also held with no end,
    /// or held again for longer, does not end at the shorter row.
    #[test]
    fn a_capability_end_is_not_hidden_behind_the_invitation_deadline() {
        let devices = vec![
            json!({"name": "dvps", "state": "active", "online": true, "caps": ["mount", "shell", "transfer"], "accessUntil": NOW + 60 * 86400}),
            json!({"name": "mac", "state": "active", "online": true, "caps": ["shell"], "accessUntil": null}),
        ];
        let perms = vec![
            json!({"name": "dvps", "caps": [
                {"action": "mount", "resource": "self", "valid_until": NOW + 600, "effective": true},
                {"action": "transfer", "resource": "self", "valid_until": null, "effective": true}]}),
            json!({"name": "mac", "caps": [
                {"action": "shell", "resource": "self", "valid_until": NOW + 600, "effective": true},
                {"action": "shell", "resource": "self", "valid_until": null, "effective": true},
                {"action": "mount", "resource": "self", "valid_until": NOW + 300, "effective": true},
                {"action": "mount", "resource": "self", "valid_until": NOW + 7200, "effective": true},
                {"action": "transfer", "resource": "self", "valid_until": NOW - 5, "effective": true}]}),
        ];
        let r = report(&[], None, &devices, &perms, NOW, vec![]);
        let got: Vec<(String, Option<String>, u64)> = r.ending_soon.iter().map(|e| (e.name.clone(), e.cap.clone(), e.ends)).collect();
        assert_eq!(
            got,
            vec![("dvps".into(), Some("mount".into()), NOW + 600), ("mac".into(), Some("mount".into()), NOW + 7200)]
        );
        assert!(r.ending_soon[0].heads_up(NOW));
        assert!(!r.ending_soon[1].heads_up(NOW));
    }

    /// The counts are your own devices: three online CI leases and a
    /// remembered peer do not make "4 of 6 online".
    #[test]
    fn counts_your_devices_not_temporary_boxes() {
        let devices = vec![
            json!({"name": "mac", "state": "active", "online": true, "ephemeral": false, "caps": []}),
            json!({"name": "studio", "state": "active", "online": false, "ephemeral": false, "caps": []}),
            json!({"name": "ci-1", "state": "active", "online": true, "ephemeral": true, "caps": []}),
            json!({"name": "ci-2", "state": "active", "online": true, "ephemeral": false, "caps": []}),
            json!({"name": "devbox", "state": "active", "online": true, "ephemeral": false, "caps": []}),
            json!({"name": "old", "state": "expired", "online": false, "ephemeral": false, "caps": []}),
        ];
        let perms = vec![
            json!({"name": "mac", "tier": "FLEET", "caps": []}),
            json!({"name": "studio", "tier": "FLEET", "caps": []}),
            json!({"name": "ci-1", "tier": "EPHEMERAL", "caps": []}),
            json!({"name": "ci-2", "tier": "EPHEMERAL", "caps": []}),
            json!({"name": "devbox", "tier": "NEEDS REVIEW", "caps": []}),
            json!({"name": "old", "tier": "FLEET", "caps": []}),
        ];
        let r = report(&[], None, &devices, &perms, NOW, vec![]);
        assert_eq!(r.devices, api::DeviceCounts { online: Some(1), total: 2 });
    }

    /// On a joined device (a Mac): the owner it paired with, a fleet sibling
    /// indexed without a pair secret, and one known only from the owner's
    /// roster are all yours. The rows carry their own tier; there are no
    /// perms rows for the last one. It counted "1 of 1".
    #[test]
    fn a_joined_device_counts_its_siblings_and_roster_devices() {
        let devices = vec![
            json!({"name": "dvps", "tier": "FLEET", "state": "active", "online": true, "caps": []}),
            json!({"name": "studio", "tier": "FLEET", "state": "active", "online": false, "caps": []}),
            json!({"name": "laptop", "tier": "MESH", "state": "active", "online": null, "caps": []}),
            json!({"name": "friend", "tier": "EXTERNAL", "state": "active", "online": true, "caps": []}),
        ];
        let r = report(&[], None, &devices, &[], NOW, vec![]);
        assert_eq!(r.devices, api::DeviceCounts { online: Some(1), total: 3 });
    }

    /// A device with none of its own counts what it paired, leases still out.
    #[test]
    fn with_no_devices_of_its_own_counts_what_it_paired() {
        let devices = vec![
            json!({"name": "a", "state": "active", "online": true, "caps": []}),
            json!({"name": "b", "state": "active", "online": false, "caps": []}),
            json!({"name": "ci", "state": "active", "online": true, "ephemeral": true, "caps": []}),
        ];
        let r = report(&[], None, &devices, &[], NOW, vec![]);
        assert_eq!(r.devices, api::DeviceCounts { online: Some(1), total: 2 });
    }

    #[test]
    fn with_no_daemon_online_is_unknown_not_zero() {
        let devices = vec![json!({"name": "a", "state": "active", "online": null, "caps": []})];
        let r = report(&[], None, &devices, &[], NOW, vec![]);
        assert_eq!(r.devices, api::DeviceCounts { online: None, total: 1 });
        assert!(r.asks.is_empty() && r.ending_soon.is_empty());
    }
}
