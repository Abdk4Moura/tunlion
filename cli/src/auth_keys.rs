//! Join keys (docs/design/access.md section 9): `tunlion join-key create`,
//! `tunlion join-keys`, `tunlion join-key revoke`, and joining with
//! `tunlion up --join-key <token>`.
//!
//! A key is an owner-signed `AuthKey` record held in the mesh. Its token
//! (`tlk_` plus base58 of an 8-byte key ID and a 16-byte secret) is shown once
//! at creation and never stored, logged, or put in `--json` by `up`. The
//! membership rules live in the access engine; this module only parses,
//! signs, and prints.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use filament_peerloop::access_store::{PersistentAccessStore, hash_id, now_utc_secs};
use filament_peerloop::authkey_access::{AuthKeySummary, AuthKeyToken, TLK_PREFIX, list_auth_keys, parse_key_id};
use serde_json::{Value, json};
use tunlion_objects::Object;
use tunlion_owner_proof::OwnerVerifier;
use zeroize::Zeroizing;

use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{ExitKind, err};
use crate::owner_proof::{open_initialized_store, persist_counter_update, verifier_from_args};
use crate::policy::interactive_allowed;
use crate::{bail_usage, ui};

/// How long a key lives when `--expires` is not given.
pub(crate) const DEFAULT_EXPIRES: &str = "90d";

/// How long `up --join-key` waits for an owner-enrolled member to admit it.
const JOIN_TIMEOUT: Duration = Duration::from_secs(90);

/// The use count a key is created with: `--uses N`, `--reusable` (no count),
/// or one use by default. Pure.
pub(crate) fn key_uses(uses: Option<u64>, reusable: bool) -> Result<Option<u64>> {
    match (uses, reusable) {
        (Some(_), true) => bail_usage!("pass either --uses N or --reusable, not both"),
        (Some(0), false) => bail_usage!("--uses must be at least 1"),
        (Some(n), false) => Ok(Some(n)),
        (None, true) => Ok(None),
        (None, false) => Ok(Some(1)),
    }
}

/// When a key made at `now` stops admitting: a duration (`30d`, `12h`) or an
/// end time (`2026-12-31`, `"2026-12-31 18:00"`, UTC). Pure.
pub(crate) fn key_expiry(raw: &str, now: u64) -> Result<u64> {
    let t = raw.trim().to_ascii_lowercase();
    let t = t.strip_prefix("until ").unwrap_or(&t).trim();
    if let Some(secs) = crate::ask_window::duration_secs(t) {
        return Ok(now.saturating_add(secs));
    }
    match crate::ask_window::parse_until(t, now) {
        Some(end) if end > now => Ok(end),
        Some(_) => bail_usage!("--expires {raw}: that time has already passed"),
        None => bail_usage!(
            "--expires {raw}: use a duration such as 30d or 12h, or a date such as 2026-12-31 (UTC)"
        ),
    }
}

/// The name an owned key gives the device that joins with it, bound when the
/// owner signs the key: a usable label, and, when a device of the mesh holds it
/// now (`taken`), the one line the name rule says of a held name. Never
/// refused for being held: the joined device is listed under the suffixed name
/// a code join gets ([`filament_peerloop::access_store::name_holder`]). Pure.
pub(crate) fn owned_key_name(input: &str, taken: &std::collections::BTreeMap<[u8; 32], String>) -> Result<(String, Option<String>)> {
    let Some(label) = filament_peerloop::device_name::label(input) else {
        bail_usage!("--name '{input}' has no letters or digits to name a device with; use letters, digits and dashes, e.g. build-2");
    };
    if filament_peerloop::device_ref::DeviceRef::is_key_name(&label) {
        bail_usage!("--name '{label}' is shaped like a device key name; give it a name with other letters, e.g. build-2");
    }
    let held = crate::device_names::held_name_line(taken, None, &label);
    Ok((label, held))
}

/// The Touch ID prompt's words for an owned key: it names the device it
/// makes, so one touch never makes a different key than the person read.
pub(crate) fn owned_key_reason(name: &str, expires: u64) -> String {
    let until = chrono::DateTime::from_timestamp(expires as i64, 0)
        .map(|t| t.with_timezone(&chrono::Local).format("%a %-d %b %Y %H:%M").to_string())
        .unwrap_or_default();
    format!("{KEY_REASON} for one of your own devices, named {name}: 1 device, until {until}")
}

/// Group names a key may carry: none at all (a group is an optional choice,
/// never what makes a device what it is), else each non-empty, no
/// whitespace, at most 64 bytes, no duplicates. Pure.
pub(crate) fn key_groups(groups: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::with_capacity(groups.len());
    for g in groups {
        let g = g.trim();
        if g.is_empty() || g.len() > 64 || g.chars().any(char::is_whitespace) {
            bail_usage!("invalid group name '{g}'");
        }
        if !out.iter().any(|x| x == g) {
            out.push(g.to_string());
        }
    }
    out.sort();
    Ok(out)
}

fn summary_json(k: &AuthKeySummary) -> Value {
    json!({
        "key_id": k.key_id,
        "groups": k.groups,
        "class": if k.own { "own" } else { "temporary" },
        "owned": k.owned,
        "uses": k.uses,
        "used": k.used,
        "devices": k.devices,
        "expires": k.expires,
        "ephemeral": k.ephemeral,
        "revoked": k.revoked,
        "revoked_at": k.revoked_at,
        "used_up_at": k.used_up_at,
        "expired": k.expired,
        "open": k.open_for_joins(),
        "signer_live": k.signer_live,
        "created_by": k.created_by,
        "created_on": k.created_on,
    })
}

fn uses_text(k: &AuthKeySummary) -> String {
    match k.uses {
        Some(n) => format!("{}/{n} used", k.used),
        None => format!("{} used, reusable", k.used),
    }
}

fn state_text(k: &AuthKeySummary) -> &'static str {
    if !k.signer_live {
        "signer cut"
    } else if k.revoked {
        "revoked"
    } else if k.expired {
        "expired"
    } else if !k.open_for_joins() {
        "used up"
    } else {
        "open"
    }
}

/// What the Touch ID prompt names for `join-key create` without a terminal.
pub(crate) const KEY_REASON: &str = "make a join key";

/// The Touch ID prompt's words for this key: the action, its groups, how many
/// devices may join and until when, so one touch never makes a different key
/// than the person read (a reusable 90-day key reads as one). Group names are
/// printed with every control, bidirectional and zero-width character
/// removed and are capped. `expires` is UTC seconds, shown as a local date.
/// Pure but for the local time zone.
pub(crate) fn key_reason(groups: &[String], uses: Option<u64>, expires: u64, ephemeral: bool) -> String {
    let clean = |g: &str| {
        let s: String = g
            .chars()
            .filter(|c| !c.is_control() && !matches!(*c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'))
            .take(32)
            .collect();
        if s.chars().count() < g.chars().count() { format!("{s}...") } else { s }
    };
    let mut names: Vec<String> = groups.iter().take(4).map(|g| clean(g)).collect();
    if groups.len() > 4 {
        names.push(format!("{} more", groups.len() - 4));
    }
    let who = match uses {
        Some(1) => "1 device".to_string(),
        Some(n) => format!("{n} devices"),
        None => "any number of devices".to_string(),
    };
    let until = chrono::DateTime::from_timestamp(expires as i64, 0)
        .map(|t| t.with_timezone(&chrono::Local).format("%a %-d %b %Y %H:%M").to_string())
        .unwrap_or_default();
    let temporary = if ephemeral { ", temporary devices" } else { "" };
    if names.is_empty() {
        return format!("{KEY_REASON}: {who}{temporary}, in no group, until {until}");
    }
    format!("{KEY_REASON} for {}: {who}{temporary}, until {until}", names.join(", "))
}

/// What the owner approves when signing the one join key: its class first
/// (the knob every device that joins takes), then its other knobs. Pure but
/// for the local time zone.
pub(crate) fn key_prompt(groups: &[String], uses: Option<u64>, expires: u64, ephemeral: bool, own: bool, name: Option<&str>) -> String {
    match (own, name) {
        (true, Some(name)) => owned_key_reason(name, expires),
        (true, None) => format!("{} (each one of your own devices)", key_reason(groups, uses, expires, ephemeral)),
        (false, _) => key_reason(groups, uses, expires, ephemeral),
    }
}

/// `join-key create` without a terminal, where this device holds no Touch ID key.
pub(crate) const KEY_NEEDS_TOUCH_ID: &str = "refused: without a terminal, a join key is made only with Touch ID or your Mac password, through a key this device does not hold; run `tunlion join-key create` at its terminal, or pass --phrase-file -";

/// `join-key create` from a served shell or exec.
pub(crate) const KEY_SERVED: &str = "refused: a join key is made only by someone at this device, never from a remote session";

/// No proof was named on the command line: without a terminal, Touch ID is
/// then the only signer. Pure.
pub(crate) fn touch_id_only(auth: &OwnerAuthArgs) -> bool {
    auth.phrase_file.is_none() && auth.assertion_file.is_none() && !auth.owner_device
}

/// What `join-key create` asks at a terminal when no --group was given. The
/// group is optional: Enter makes the key with none.
pub(crate) const GROUP_QUESTION: &str =
    "  A group for the devices that join with this key? (optional, for example laptops; Enter for none): ";

/// `tunlion join-key create`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn key_create_cmd(
    groups: Vec<String>,
    own: bool,
    name: Option<String>,
    uses: Option<u64>,
    reusable: bool,
    expires: Option<String>,
    ephemeral: bool,
    auth: OwnerAuthArgs,
    json_output: bool,
) -> Result<()> {
    // A served shell or exec never makes a join key, on any path (an
    // accident guard on the session marker; lockdown_off::refuse_served).
    crate::lockdown_off::served_refusal(crate::consent::remote_session(), KEY_SERVED)?;
    // From the main menu (or typed bare) at a terminal: offer a group, which
    // is optional (Enter: none). Without a terminal, no --group is no group.
    let groups = if groups.is_empty() && !json_output && interactive_allowed() {
        let g = crate::prompt_line(GROUP_QUESTION)?;
        let g = g.trim();
        if g.is_empty() { Vec::new() } else { vec![g.to_string()] }
    } else {
        groups
    };
    // ONE join key, its knobs: own devices or temporary (`own`), uses,
    // expiry, groups (optional), and for a single-use own key a name.
    let owned_name = match &name {
        Some(raw) => {
            let taken = crate::device_names::taken_names_here().into_iter().collect();
            let (name, held) = owned_key_name(raw, &taken)?;
            if let Some(line) = held {
                ui::say(&format!("  {line}"));
            }
            Some(name)
        }
        None => None,
    };
    let groups = key_groups(&groups)?;
    let uses = key_uses(uses, reusable)?;
    if owned_name.is_some() && uses != Some(1) {
        bail_usage!("--name names the one device a single-use key admits; leave it out for a key of several uses");
    }
    let now = now_utc_secs();
    // Expiry is a knob like the others: the same rule for every key.
    let expires_at = key_expiry(expires.as_deref().unwrap_or(DEFAULT_EXPIRES), now)?;
    if auth.challenge {
        bail_usage!(
            "join-key create cannot print a passkey challenge ahead of time (the record carries a key made at signing); confirm interactively, or pass --phrase-file or --assertion-file"
        );
    }
    // A key enrols devices: like enrolment, it needs a person present. The
    // on-disk owner-device key may sign only when this run can prompt.
    let can_prompt = !json_output && interactive_allowed();
    if auth.owner_device && !can_prompt {
        return Err(err(
            ExitKind::Denied,
            "join-key create without a terminal cannot sign with the on-disk --primary-device key; run it interactively, or pass --phrase-file or --assertion-file",
        ));
    }
    let config_dir = crate::settings::config_dir();
    let verifier = verifier_from_args(&auth)?;
    let mut ps = open_initialized_store(&config_dir, verifier.clone())?;
    let root = *ps.store().root();
    let token = AuthKeyToken::generate(&root)?;
    // The key names its groups by id: a group named here for the first time
    // is made in the same signature.
    let words = crate::access_target::Words::of(ps.store());
    let mut group_ids: Vec<tunlion_objects::GroupId> =
        groups.iter().map(|g| words.group_or_new(g)).collect::<Result<_>>()?;
    group_ids.sort();
    group_ids.dedup();
    let makes = words.makes.take();
    let object = Object::AuthKey {
        key_id: token.key_id,
        public: token.public_key()?,
        groups: group_ids,
        uses,
        expires: expires_at,
        ephemeral,
        own,
        name: owned_name.clone(),
    };
    let object = if makes.is_empty() {
        object
    } else {
        let me = crate::overlay::overlay_pubkey_bytes()?;
        let mut items: Vec<tunlion_objects::BatchItem> =
            makes.into_iter().map(|o| tunlion_objects::BatchItem { queued_by: me, object: o }).collect();
        items.push(tunlion_objects::BatchItem { queued_by: me, object });
        Object::Batch { items }
    };
    // Without a terminal (`--json`, the desktop app) and with no proof
    // named on the command line, only the Secure Enclave key signs: it asks a
    // person (Touch ID or the Mac password) at every signature, and the
    // prompt names the key: its groups, uses and end. A served session is
    // refused before any prompt; the phrase and the key held in a file are
    // never prompted for here (`--phrase-file -` and `--assertion-file` still
    // sign when passed explicitly).
    // The owner's phone, when one can receive this ask: with --json it is
    // asked first and Touch ID follows (D9, v1.2); in a plain pipe with no
    // Touch ID here, the one line that says to run it in a terminal. Owner
    // proof's own path does both.
    let phone = !can_prompt
        && touch_id_only(&auth)
        && crate::phone_ask::offer(
            &*crate::phone_ask::core(&config_dir),
            tunlion_objects::AskPayload::Object(Box::new(object.clone())),
            true,
            crate::consent::remote_session(),
            now,
        )
        .is_some();
    let use_phone = phone
        && (json_output || {
            let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
            crate::owner_proof::offered_touchid_key(&config_dir, &ps, self_dev.as_ref(), &verifier).is_none()
        });
    let (signed, counter) = if use_phone {
        crate::owner_ceremony::sign_blocking(&config_dir, &ps, object, &auth, crate::owner_ceremony::Proof { given: None, owner_key: can_prompt, touchid: true }, &verifier)?
    } else if !can_prompt && touch_id_only(&auth) {
        let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
        if crate::owner_proof::offered_touchid_key(&config_dir, &ps, self_dev.as_ref(), &verifier).is_none() {
            return Err(err(ExitKind::Denied, KEY_NEEDS_TOUCH_ID));
        }
        let reason = key_prompt(&groups, uses, expires_at, ephemeral, own, owned_name.as_deref());
        let signed = crate::touchid::sign_object_for(&config_dir, object, &verifier, &reason, &crate::consent::os_unlock()?)
            .map_err(|e| err(ExitKind::Denied, format!("refused: no join key was made: {e}")))?;
        (signed, None)
    } else {
        crate::owner_ceremony::sign_blocking(&config_dir, &ps, object, &auth, crate::owner_ceremony::Proof { given: None, owner_key: can_prompt, touchid: true }, &verifier)?
    };
    ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    persist_counter_update(&config_dir, counter)?;
    // A running daemon starts listening for joiners of this key now.
    crate::membership_confirm::after_change().await;
    let key_id = filament_peerloop::access_store::key_id_str(&token.key_id);
    let tlk = Zeroizing::new(token.encode());
    if json_output {
        // The one place the token is ever shown: the caller asked for the key.
        ui::json_out(&json!({
            "ok": true,
            "action": "key-create",
            "key_id": key_id,
            "token": tlk.as_str(),
            "groups": groups,
            "class": if own { "own" } else { "temporary" },
            "owned": owned_name,
            "uses": uses,
            "expires": expires_at,
            "ephemeral": ephemeral,
            "mesh_id": hash_id(&root),
        }));
    } else {
        ui::say(&format!(
            "{} Join key {key_id} for {} ({}, expires {}{})",
            ui::paint(ui::Tone::Ok, "ok"),
            match (&owned_name, own) {
                (Some(name), _) => format!("your own device {name}"),
                (None, true) => with_groups("your own devices", &groups),
                (None, false) => with_groups("temporary members", &groups),
            },
            match uses {
                Some(n) => format!("{n} use{}", if n == 1 { "" } else { "s" }),
                None => "reusable".to_string(),
            },
            crate::ask_window::end_text(expires_at),
            if ephemeral { ", ephemeral" } else { "" },
        ));
        ui::say("  It is shown once. On the joining device:");
        ui::say("    TUNLION_JOIN_KEY=<token> tunlion up");
        ui::say("    or: tunlion up --join-key-file <file>");
        crate::outln!("{}", tlk.as_str());
    }
    Ok(())
}

/// A key's class with its groups, if any: "temporary members in ci". Pure.
fn with_groups(class: &str, groups: &[String]) -> String {
    if groups.is_empty() { class.to_string() } else { format!("{class} in {}", groups.join(", ")) }
}

/// `tunlion join-keys`.
pub(crate) fn keys_cmd(json_output: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
    let keys = list_auth_keys(ps.store(), self_dev.as_ref(), ps.local_state(), now_utc_secs());
    if json_output {
        ui::json_out(&json!({
            "ok": true,
            "keys": keys.iter().map(summary_json).collect::<Vec<_>>(),
        }));
        return Ok(());
    }
    if keys.is_empty() {
        ui::say("No join keys. Create one with `tunlion join-key create` (add `--group <name>` to put the devices that join in a group) or `--own-devices --name <name>` (one of your own devices).");
        return Ok(());
    }
    for k in &keys {
        ui::say(&format!(
            "{}  {:<9} {}  {}  expires {}{}",
            k.key_id,
            state_text(k),
            match (&k.owned, k.own) {
                (Some(name), _) => format!("own device {name}"),
                (None, true) => with_groups("own devices", &k.groups),
                (None, false) => with_groups("temporary", &k.groups),
            },
            uses_text(k),
            crate::ask_window::end_text(k.expires),
            if k.ephemeral { "  ephemeral" } else { "" },
        ));
        for d in &k.devices {
            ui::say(&format!("    joined: {d}"));
        }
    }
    Ok(())
}

/// `tunlion join-key revoke <key-id>`: stops new joins. Devices that already joined
/// stay until removed (a separate choice).
pub(crate) async fn key_revoke_cmd(key_id: String, auth: OwnerAuthArgs, json_output: bool) -> Result<()> {
    let kid = parse_key_id(key_id.trim())
        .ok_or_else(|| err(ExitKind::Usage, "key ID must be 16 hex characters (see `tunlion join-keys`)"))?;
    let config_dir = crate::settings::config_dir();
    let verifier = verifier_from_args(&auth)?;
    let mut ps = open_initialized_store(&config_dir, verifier.clone())?;
    let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
    let known = list_auth_keys(ps.store(), self_dev.as_ref(), ps.local_state(), now_utc_secs());
    if !known.iter().any(|k| k.key_id == filament_peerloop::access_store::key_id_str(&kid)) {
        return Err(err(ExitKind::Usage, format!("no join key {} here (see `tunlion join-keys`)", key_id.trim())));
    }
    let object = Object::KeyRevoke { key_id: kid, at: now_utc_secs() };
    if auth.challenge {
        return crate::owner_proof::print_or_json_challenge(&object, Some(&ps), &auth, &verifier, json_output, None, None);
    }
    // Revoking only narrows, so any owner proof may sign it.
    let (signed, counter) = crate::owner_ceremony::sign_blocking(&config_dir, &ps, object, &auth, crate::owner_ceremony::Proof { given: None, owner_key: true, touchid: true }, &verifier)?;
    ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    persist_counter_update(&config_dir, counter)?;
    crate::membership_confirm::after_change().await;
    if json_output {
        ui::json_out(&json!({
            "ok": true,
            "action": "key-revoke",
            "key_id": key_id.trim(),
            "object_hash": hash_id(&signed.hash()),
        }));
    } else {
        ui::say(&format!(
            "{} Join key {} revoked: no new device can join with it. Devices it already joined stay until you remove them.",
            ui::paint(ui::Tone::Ok, "ok"),
            key_id.trim()
        ));
    }
    Ok(())
}

/// The key `up` was given: `--join-key`, else `--join-key-file` (`-` for
/// stdin), else `TUNLION_JOIN_KEY`. A `tlk_` token joins the access mesh; any
/// other material is an invitation. `Ok(None)` when none was given.
pub(crate) fn up_token(flag: Option<&str>, file: Option<&Path>) -> Result<Option<Zeroizing<String>>> {
    if let Some(raw) = flag {
        // argv is readable by every local user for as long as `up` runs.
        ui::say(&ui::paint(ui::Tone::Warn, "  the token is visible in the process list while `up` runs; prefer TUNLION_JOIN_KEY or `--join-key-file -`"));
        return crate::authkey::clean(raw.to_string()).map(Some);
    }
    crate::authkey::from_env_or_file(file)
}

/// Whether this device is a member only through an ephemeral join key, so
/// `tunlion down` should tell the mesh it is leaving.
pub(crate) fn self_ephemeral() -> bool {
    let Ok(self_key) = crate::overlay::overlay_pubkey_bytes() else { return false };
    crate::access_book::read_active(|ps| filament_peerloop::authkey_access::is_self_ephemeral_key_joined(
        ps.store(),
        &self_key,
        ps.local_state(),
        now_utc_secs(),
    ))
    .unwrap_or(false)
}

/// Record in this device's own store that it left its mesh now (`down` on a
/// device that joined with an ephemeral key). From then on its own decisions
/// treat its key membership as ended, whether or not a member's signed record
/// of the departure ever reaches it, and an `up` on this config directory
/// joins nothing again. The earliest record stands.
pub(crate) fn record_own_departure() -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let mut ps = PersistentAccessStore::open(&config_dir)?;
    let now = now_utc_secs();
    ps.update_local_settings(|l| l.departed_at = Some(l.departed_at.map_or(now, |t| t.min(now))))
}

/// `up` with a key on a device that already left that key's mesh.
pub(crate) const KEY_DEVICE_LEFT: &str = "this device left this key's mesh (it joined with an ephemeral key and ran `tunlion down`), and an ephemeral device does not come back: start it with a fresh config directory to join again";

/// `up` on a config directory whose device left its mesh: refused, with or
/// without a key. Serving would link it to members again and keep a mesh
/// that never got its departure hearing it. Pure.
pub(crate) fn departed_refusal(departed_at: Option<u64>) -> Option<anyhow::Error> {
    departed_at.map(|_| err(ExitKind::Denied, KEY_DEVICE_LEFT))
}

/// When this device left its mesh, from its own store; `None` when it has
/// not, or holds no store.
pub(crate) fn departed_at() -> Option<u64> {
    crate::access_book::read_active(|ps| ps.local_state().departed_at).flatten()
}

/// Was this device ever a mesh member here (owner enrolment, a join key, or
/// a recorded departure)? False without an access store.
pub(crate) fn ever_a_member() -> bool {
    let Ok(self_key) = crate::overlay::overlay_pubkey_bytes() else { return false };
    crate::access_book::read_active(|ps| {
        filament_peerloop::authkey_access::ever_a_member(ps.store(), &self_key, ps.local_state())
    })
    .unwrap_or(false)
}

/// This device as a member of its mesh, with the mesh's ID (the 16 hex `up`
/// prints when it joins). `None`: no access store, no readable device key,
/// or not a member now (removed, frozen, lapsed, departed).
pub(crate) fn self_membership() -> Option<(filament_peerloop::authkey_access::SelfMembership, String)> {
    let of = |ps: &PersistentAccessStore| {
        let self_key = crate::overlay::overlay_pubkey_bytes().ok()?;
        let m = filament_peerloop::authkey_access::self_membership(ps.store(), &self_key, ps.local_state(), now_utc_secs())?;
        Some((m, hash_id(ps.store().root())[..16].to_string()))
    };
    // A listing (`devices`) reads the store it already opened.
    if let Some(listed) = crate::listing_snapshot::with_active_access(of) {
        return listed.flatten();
    }
    crate::access_book::read_active(of).flatten()
}

/// The owner key of the mesh this device holds the access store of: the
/// store's root. `None` with no store.
pub(crate) fn store_owner_key() -> Option<[u8; 32]> {
    let of = |ps: &PersistentAccessStore| Some(*ps.store().root());
    if let Some(listed) = crate::listing_snapshot::with_active_access(of) {
        return listed.flatten();
    }
    crate::access_book::read_active(of).flatten()
}

/// `up` was given a key it could not use where it would have mattered: said,
/// and a nonzero exit, rather than serving as if the key had done something.
/// (A key for the mesh this device is already in is just not needed.)
pub(crate) const KEY_NOT_USED_IN_MESH: &str = filament_pair::pair_words::JOIN_KEY_OTHER_MESH;
pub(crate) const KEY_NOT_USED_NOT_A_MEMBER: &str = "this device holds this key's mesh but is not a member of it, so the key was not used and nothing was joined; to join again, run `tunlion reset` here first";
pub(crate) const KEY_NOT_USED_HAS_IDENTITY: &str = "this device already has an identity, so the invitation was not used and nothing was joined; drop --join-key / --join-key-file or unset TUNLION_JOIN_KEY";

/// Whether some auth material is a `tlk_` token rather than an invitation.
pub(crate) fn is_tlk(material: &str) -> bool {
    material.trim_start().starts_with(TLK_PREFIX)
}

/// Join the mesh with a `tlk_` token before `up` serves. A device that already
/// has an access store ignores the token. Nothing about the token is printed.
/// `up` with a key on a device that already holds a mesh store. Ok when this
/// device is a current member of the key's own mesh (the key is not needed).
/// Any other mesh, or no current membership, is an error that says so. A
/// failure to read the store or this device's key is returned as itself:
/// it says nothing about membership, so it never leads to advice to reset.
pub(crate) fn existing_store_verdict(
    ps: Result<PersistentAccessStore>,
    self_key: Result<[u8; 32]>,
    token: &AuthKeyToken,
    now: u64,
) -> Result<()> {
    let ps = ps.context("read this device's mesh store")?;
    if !token.made_in(ps.store().root()) {
        return Err(err(ExitKind::Usage, KEY_NOT_USED_IN_MESH));
    }
    if ps.local_state().departed_at.is_some() {
        return Err(err(ExitKind::Denied, KEY_DEVICE_LEFT));
    }
    let me = self_key.context("this device's key")?;
    if !filament_peerloop::authkey_access::already_member_of_key_mesh(ps.store(), &me, ps.local_state(), token, now) {
        return Err(err(ExitKind::Usage, KEY_NOT_USED_NOT_A_MEMBER));
    }
    Ok(())
}

pub(crate) async fn up_join(server: &str, relay: bool, material: &str, json_output: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let token = AuthKeyToken::parse(material)
        .map_err(|_| err(ExitKind::Usage, "the join key is not a valid tlk_ token"))?;
    if PersistentAccessStore::exists(&config_dir) {
        existing_store_verdict(
            PersistentAccessStore::open(&config_dir),
            crate::overlay::overlay_pubkey_bytes(),
            &token,
            now_utc_secs(),
        )?;
        if !json_output {
            ui::say("  already a member of this key's mesh; the join key is not needed");
        }
        return Ok(());
    }
    let self_key = crate::overlay::overlay_pubkey_bytes().context("this device's key")?;
    // No key, device or mesh ID in this output: `up` runs in CI logs. `status
    // --json` names them for a caller that needs them.
    if !json_output {
        ui::say("  joining with a join key");
    }
    let outcome = filament_peerloop::recv::join_authkey::join_with_authkey(
        server,
        &token,
        &config_dir,
        self_key,
        &crate::display_name(),
        relay,
        JOIN_TIMEOUT,
        crate::transport_context::for_root(&config_dir)?,
        crate::host_impl::cli_host(),
        crate::host_impl::cli_log(),
    )
    .await
    .map_err(|e| err(ExitKind::Denied, format!("key join refused: {e}")))?;
    if !json_output {
        // What this device is comes from the store it now holds (one of the
        // owner's devices, or a temporary member), never from the key's
        // groups: a key may put a device in no group.
        let own = matches!(self_membership(), Some((filament_peerloop::authkey_access::SelfMembership::Owner { .. }, _)));
        if own {
            // An owned key: one of the owner's devices, under the name the
            // owner signed. There is nothing left to choose.
            let name = crate::device_names::given_names_here().get(&self_key).cloned().unwrap_or_default();
            ui::say(&format!(
                "  {} joined as one of your own devices{}",
                ui::paint(ui::Tone::Ok, "ok"),
                if name.is_empty() { String::new() } else { format!(": {name}") },
            ));
        } else {
            ui::say(&format!(
                "  {} joined the key's mesh as a temporary member ({}{})",
                ui::paint(ui::Tone::Ok, "ok"),
                if outcome.groups.is_empty() { "in no group".to_string() } else { format!("groups: {}", outcome.groups.join(", ")) },
                if outcome.ephemeral { "; ephemeral: ends on `tunlion down`" } else { "" },
            ));
            // Not one of the owner's devices: the way to one is an owned key
            // or `owner add`.
            ui::say(&format!("  {}", ui::paint(ui::Tone::Dim, group_join_next_step())));
        }
    }
    Ok(())
}

/// What a temporary member is told about becoming one of the owner's own
/// devices: there is no ask to file; the owner makes an owned key for it or
/// adds it. Pure.
fn group_join_next_step() -> &'static str {
    "to make this one of your own devices, the owner runs `tunlion join-key create --own-devices --name NAME` or `tunlion owner add`"
}

#[cfg(test)]
mod owned_key_tests {
    use super::*;
    use clap::Parser;

    fn parses(words: &[&str]) -> bool {
        crate::Cli::try_parse_from(std::iter::once("tunlion").chain(words.iter().copied())).is_ok()
    }

    /// ONE join key, its class a knob (owner, 2027-01-02): `--own-devices`
    /// takes every other knob a key has (a group, uses, reusable, expiry);
    /// only `--ephemeral` (ending on `down`) is a temporary member's, and
    /// `--name` means nothing without `--own-devices`.
    #[test]
    fn own_devices_is_a_knob_on_the_one_key() {
        assert!(parses(&["join-key", "create", "--own-devices"]), "an own key needs no name");
        assert!(parses(&["join-key", "create", "--own-devices", "--name", "build-2", "--expires", "2h"]));
        assert!(parses(&["join-key", "create", "--own-devices", "--group", "servers", "--reusable"]));
        assert!(parses(&["join-key", "create", "--own-devices", "--uses", "3"]));
        assert!(parses(&["join-key", "create", "--group", "ci", "--reusable"]));
        assert!(parses(&["join-key", "create"]), "a group is optional");
        assert!(!parses(&["join-key", "create", "--name", "build-2"]));
        assert!(!parses(&["join-key", "create", "--own-devices", "--ephemeral"]));
    }

    #[test]
    fn an_own_key_name_is_named_once() {
        let none = std::collections::BTreeMap::new();
        assert_eq!(owned_key_name("Build 2", &none).unwrap(), ("build-2".to_string(), None));
        // ONE NAME RULE: a held name is signed as asked; the device is listed
        // suffixed, as a code join is, and the line names the remedy.
        let held: std::collections::BTreeMap<[u8; 32], String> = [([7u8; 32], "build-2".to_string())].into();
        let (name, line) = owned_key_name("Build 2", &held).unwrap();
        assert_eq!(name, "build-2");
        assert_eq!(line, Some(filament_pair::pair_words::name_held("build-2", "build-2", None)));
        assert!(owned_key_name("???", &none).is_err());
        assert!(owned_key_name(&"ab".repeat(10), &none).is_err(), "not shaped like a key name");
        assert!(owned_key_reason("build-2", 2_000_000_000).contains("one of your own devices, named build-2"));
    }
}

#[cfg(test)]
mod tests {
    /// A group key joins a temporary member and files nothing: the one
    /// next step names two commands the real parser accepts, and the join
    /// path holds no picker and no ask filing.
    #[test]
    fn a_group_key_join_files_no_ask_and_names_the_commands_that_make_an_own_device() {
        let said = group_join_next_step();
        assert!(said.contains("--own-devices") && said.contains("owner add"), "{said}");
        let src = tunlion_source_scan::source!("auth_keys.rs");
        let join = &src[src.find("pub(crate) async fn up_join").unwrap()..src.find("fn group_join_next_step").unwrap()];
        for gone in ["ask_mine", "file_mine", "join_mine", "pick_opts"] {
            assert!(!join.contains(gone), "the join path still reaches {gone}");
        }
        use clap::Parser;
        assert!(crate::Cli::try_parse_from(["tunlion", "join-key", "create", "--own-devices", "--name", "n"]).is_ok());
        assert!(crate::Cli::try_parse_from(["tunlion", "owner", "add"]).is_ok());
    }

    use super::*;

    /// Without a terminal, Touch ID is the only signer unless the command
    /// names a proof itself; it never falls back to the phrase or the key
    /// held in a file, and the prompt names the action.
    #[test]
    fn without_a_terminal_a_join_key_is_made_only_with_touch_id() {
        assert!(touch_id_only(&OwnerAuthArgs::default()));
        assert!(!touch_id_only(&OwnerAuthArgs { phrase_file: Some("-".into()), ..Default::default() }));
        assert!(!touch_id_only(&OwnerAuthArgs { owner_device: true, ..Default::default() }));
        assert!(!touch_id_only(&OwnerAuthArgs { assertion_file: Some("a.json".into()), ..Default::default() }));
        assert_eq!(KEY_REASON, "make a join key");
        // The prompt names the key itself, so a reusable long-lived key never
        // reads as a single one, and no group name can smuggle control text.
        let one = key_reason(&["ci".into()], Some(1), 1_800_000_000, false);
        assert!(one.starts_with("make a join key for ci: 1 device, until "), "{one}");
        let many = key_reason(&["ci".into(), "build".into()], None, 1_800_000_000, true);
        assert!(many.starts_with("make a join key for ci, build: any number of devices, temporary devices, until "), "{many}");
        let none = key_reason(&[], Some(1), 1_800_000_000, false);
        assert!(none.starts_with("make a join key: 1 device, in no group, until "), "{none}");
        let five = key_reason(&["a\u{202e}b\u{200b}c\u{1b}[2J".into(), "x".repeat(40), "c".into(), "d".into(), "e".into()], Some(3), 1_800_000_000, false);
        assert!(five.contains("abc[2J") && five.contains(&format!("{}...", "x".repeat(32))) && five.contains(", 1 more: 3 devices"), "{five}");
        assert!(!five.chars().any(|c| c.is_control() || matches!(c, '\u{202e}' | '\u{200b}')), "{five:?}");
        assert!(KEY_NEEDS_TOUCH_ID.starts_with("refused: without a terminal"));
        assert!(!KEY_NEEDS_TOUCH_ID.contains("tlk_"), "no secret in a hint");
        let e = crate::lockdown_off::served_refusal(true, KEY_SERVED).unwrap_err().to_string();
        assert!(e.contains("never from a remote session"), "{e}");
    }

    #[test]
    fn up_with_an_existing_store_reports_read_failures_as_themselves() {
        use tunlion_objects::{owner_fingerprint, CredKind, Credential, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        let mut b = [0u8; 8];
        getrandom::getrandom(&mut b).unwrap();
        let dir = std::env::temp_dir().join(format!("tunlion-cli-upkey-{}", u64::from_le_bytes(b)));
        std::fs::create_dir_all(&dir).unwrap();
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let root = owner_fingerprint(&pk);
        let sign = |obj: Object| Signed::sign(obj, pk.clone(), |m| sk.sign(m).to_vec());
        let me = [7u8; 32];
        let token = AuthKeyToken::generate(&root).unwrap();
        {
            let mut ps = PersistentAccessStore::open(&dir).unwrap();
            ps.set_root(root).unwrap();
            ps.insert_signed(&sign(Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "p".into(), held_on: None },
            }))
            .unwrap();
            ps.insert_signed(&sign(Object::Mesh { window: 86_400, until: None })).unwrap();
            ps.insert_signed(&sign(Object::Enrol { device: me, until: None, name: None })).unwrap();
            ps.insert_signed(&sign(Object::AuthKey {
                key_id: token.key_id,
                public: token.public_key().unwrap(),
                groups: vec![tunlion_objects::test_group("ci")],
                uses: None,
                expires: u64::MAX / 2,
                ephemeral: false,
                own: false,
                name: None,
            }))
            .unwrap();
        }
        let open = || PersistentAccessStore::open(&dir);
        let msg = |r: Result<()>| r.err().map(|e| format!("{e:#}")).unwrap_or_default();
        let now = 1000;
        // A current member: the key is not needed.
        assert!(existing_store_verdict(open(), Ok(me), &token, now).is_ok());
        // Not a member of the key's mesh: said so, in words true for a
        // removed device and for one never enrolled.
        let m = msg(existing_store_verdict(open(), Ok([8u8; 32]), &token, now));
        assert!(m.contains("is not a member of it"), "{m}");
        assert!(!m.contains("no longer"), "{m}");
        // This device's key cannot be read: that error, never reset advice.
        let m = msg(existing_store_verdict(open(), Err(anyhow::anyhow!("key file unreadable")), &token, now));
        assert!(m.contains("key file unreadable"), "{m}");
        assert!(!m.contains("reset") && !m.contains("member"), "{m}");
        // The store cannot be read: that error, not "another mesh".
        let m = msg(existing_store_verdict(Err(anyhow::anyhow!("store unreadable")), Ok(me), &token, now));
        assert!(m.contains("store unreadable"), "{m}");
        assert!(!m.contains("reset") && !m.contains("mesh than"), "{m}");
        // The same mesh's key this store has not seen (another primary of the
        // mesh minted it): the key is for THIS mesh, so a member has nothing to
        // join, and the device is never told it belongs to "another mesh".
        let unseen = AuthKeyToken::generate(&root).unwrap();
        assert!(existing_store_verdict(open(), Ok(me), &unseen, now).is_ok(), "a member of the key's own mesh needs no key");
        let m = msg(existing_store_verdict(open(), Ok([8u8; 32]), &unseen, now));
        assert!(m.contains("is not a member of it"), "{m}");
        // Another mesh's key: not used.
        let other = AuthKeyToken::generate(&[9u8; 32]).unwrap();
        let m = msg(existing_store_verdict(open(), Ok(me), &other, now));
        assert!(m.contains("another mesh"), "{m}");
        // This device left (an ephemeral `down`): refused, denied, whatever
        // its membership still reads.
        open().unwrap().update_local_settings(|l| l.departed_at = Some(999)).unwrap();
        let e = existing_store_verdict(open(), Ok(me), &token, now).unwrap_err();
        assert_eq!(crate::exit_codes::classify(&e), ExitKind::Denied);
        assert!(format!("{e:#}").contains(KEY_DEVICE_LEFT), "{e:#}");
        assert_eq!(crate::exit_codes::classify(&departed_refusal(Some(999)).unwrap()), ExitKind::Denied);
        assert!(departed_refusal(None).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uses_default_to_one_and_refuse_contradictions() {
        assert_eq!(key_uses(None, false).unwrap(), Some(1));
        assert_eq!(key_uses(None, true).unwrap(), None);
        assert_eq!(key_uses(Some(5), false).unwrap(), Some(5));
        assert!(key_uses(Some(5), true).is_err());
        assert!(key_uses(Some(0), false).is_err());
    }

    #[test]
    fn expiry_takes_durations_and_dates_and_refuses_the_past() {
        let now = 1_800_000_000;
        assert_eq!(key_expiry("30d", now).unwrap(), now + 30 * 86_400);
        assert_eq!(key_expiry("12h", now).unwrap(), now + 12 * 3600);
        assert_eq!(key_expiry("2027-03-15", now).unwrap(), 1_805_068_800);
        assert!(key_expiry("2020-01-01", now).is_err());
        assert!(key_expiry("soon", now).is_err());
    }

    /// ONE join key type: `join-key create` makes only the `AuthKey` with
    /// its class knob, never the legacy owned key kind.
    #[test]
    fn join_key_create_makes_one_key_type() {
        let src = tunlion_source_scan::production(&tunlion_source_scan::source!("auth_keys.rs"));
        assert!(!src.contains("Object::OwnedKey"), "the legacy owned key kind is read, never made");
        assert!(src.contains("own,\n        name: owned_name.clone(),"), "the class is the key's knob");
    }

    /// A group is an optional choice at the join, never a kind of device
    /// (owner, 2027-01-02): a key with no group is made.
    #[test]
    fn groups_are_optional_cleaned_and_deduplicated() {
        assert_eq!(key_groups(&[]).unwrap(), Vec::<String>::new());
        assert!(key_groups(&["a b".into()]).is_err());
        assert_eq!(key_groups(&["ci".into(), "build".into(), "ci".into()]).unwrap(), vec!["build", "ci"]);
    }

    #[test]
    fn up_token_prefers_the_flag_and_never_echoes_it() {
        let t = up_token(Some("  tlk_abc \n"), None).unwrap().unwrap();
        assert_eq!(t.as_str(), "tlk_abc");
        assert!(is_tlk("tlk_abc"));
        assert!(!is_tlk("tlinv1-abc"));
        let e = up_token(Some("   "), None).unwrap_err().to_string();
        assert!(!e.contains("tlk_"));
    }
}
