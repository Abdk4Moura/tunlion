//! What the posture, group, rule and request commands share: a snapshot of
//! this device's access store with the engine over it, the names the person
//! types, and the two ways a change is signed.
//!
//! No rule lives here: every decision is `tunlion_access::Engine`'s (or its
//! `rules` and `requests` modules'). This module only reads the store,
//! resolves names to keys, and signs:
//! - a device-layer change with this device's own key (section 1: whoever has
//!   access to a device may grant on it);
//! - a fleet change with owner proof, now at a terminal, or queued for
//!   `tunlion pending confirm` (`--queue`). An unattended run never signs a
//!   fleet change; it queues, and a person confirms.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use filament_peerloop::access_store::{
    BridgeOutput, PersistentAccessStore, bridge_store, device_id, effective_now, hash_id, now_utc_secs,
    parse_device_id,
};
use serde_json::{Value, json};
use tunlion_access::Engine;
use tunlion_objects::{DeviceKey, Grantee, Hash, Object, PublicKey, Signed, Target};
use tunlion_owner_proof::OwnerVerifier;

use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{ExitKind, err};
use crate::owner_proof::{
    build_batch_plan, build_pending_entry, describe_object, load_pending_entries, open_initialized_store,
    persist_counter_update, save_pending_entries, sign_with_owner_auth, verifier_from_args,
};
use crate::policy::interactive_allowed;
use crate::ui;

/// This device's store, read once, with the engine's inputs bridged from it.
pub(crate) struct Snapshot {
    pub(crate) ps: PersistentAccessStore,
    pub(crate) me: DeviceKey,
    pub(crate) now: u64,
    pub(crate) b: BridgeOutput,
    names: Vec<(String, DeviceKey)>,
}

impl Snapshot {
    pub(crate) fn open() -> Result<Snapshot> {
        Snapshot::open_with(OwnerVerifier::tunlion())
    }

    pub(crate) fn open_with(verifier: OwnerVerifier) -> Result<Snapshot> {
        let config_dir = crate::settings::config_dir();
        let ps = open_initialized_store(&config_dir, verifier)?;
        let me = crate::overlay::overlay_pubkey_bytes().context("this device's key")?;
        let now = effective_now(now_utc_secs(), ps.store(), Some(&me), ps.local_state());
        let b = bridge_store(ps.store(), Some(&me), ps.local_state(), BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
        let names = known_names(&me);
        Ok(Snapshot { ps, me, now, b, names })
    }

    pub(crate) fn engine(&self) -> Engine<'_> {
        Engine::new(&self.b.objects, &self.b.local, &self.b.world, self.now.min(i64::MAX as u64) as i64)
    }

    pub(crate) fn me_id(&self) -> String {
        device_id(&self.me)
    }

    /// The name this device calls `dk` by, else a short key.
    pub(crate) fn name_of(&self, dk: &DeviceKey) -> String {
        self.names
            .iter()
            .find(|(_, k)| k == dk)
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| device_id(dk)[..12].to_string())
    }

    /// `name_of` for an engine id (hex device key).
    pub(crate) fn name_of_id(&self, id: &str) -> String {
        parse_device_id(id).map(|dk| self.name_of(&dk)).unwrap_or_else(|| id.chars().take(12).collect())
    }

    /// A device the person named: a full key in hex, or a name this device
    /// knows (its own name included). Names are this device's own petnames
    /// for keys it already holds; a name never stands for a key it has not
    /// seen.
    pub(crate) fn device(&self, raw: &str) -> Option<DeviceKey> {
        let s = raw.trim();
        if let Some(dk) = parse_device_id(s.strip_prefix("device:").unwrap_or(s)) {
            return Some(dk);
        }
        let known: Vec<String> = self.names.iter().map(|(n, _)| n.clone()).collect();
        if let crate::device_names::Resolution::Exact(n) | crate::device_names::Resolution::Unique(n) =
            crate::device_names::resolve(s, &known)
        {
            return self.names.iter().find(|(x, _)| *x == n).map(|(_, k)| *k);
        }
        // A key prefix (at least 8 hex digits) of exactly one device this
        // store names: a key, never a name a peer chose for itself.
        let p = s.to_ascii_lowercase();
        if p.len() < 8 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let mut hits: Vec<DeviceKey> = Vec::new();
        for o in &self.b.objects {
            let ids: Vec<&String> = match o {
                tunlion_access::Object::Enrol { device, .. } | tunlion_access::Object::Tag { device, .. } => vec![device],
                tunlion_access::Object::Redeem { device, .. } => vec![device],
                tunlion_access::Object::Request { from, .. } => vec![from],
                tunlion_access::Object::Pair { target, subject, .. } => vec![target, subject],
                _ => vec![],
            };
            for id in ids {
                if let Some(dk) = parse_device_id(id).filter(|_| id.starts_with(&p)) {
                    if !hits.contains(&dk) {
                        hits.push(dk);
                    }
                }
            }
        }
        (hits.len() == 1).then(|| hits[0])
    }

    pub(crate) fn device_or_err(&self, raw: &str) -> Result<DeviceKey> {
        self.device(raw).ok_or_else(|| {
            err(
                ExitKind::UnknownDevice,
                format!("no device named '{}' here; `tunlion devices` lists the names this device knows", raw.trim()),
            )
        })
    }

    /// Who a rule is from: `everyone`, a device, `group:<g>`, or a bare name
    /// that is not a device (a group).
    pub(crate) fn grantee(&self, raw: &str) -> Result<Grantee> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("everyone") || s.eq_ignore_ascii_case("all") {
            return Ok(Grantee::All);
        }
        if let Some(g) = s.strip_prefix("group:") {
            return Ok(Grantee::Group(group_name(g)?));
        }
        match self.device(s) {
            Some(dk) => Ok(Grantee::Device(dk)),
            None => Ok(Grantee::Group(group_name(s)?)),
        }
    }

    /// What a rule is on: `everywhere`/`all`, a device, `<device>/<service>`,
    /// `group:<g>`, or a bare name that is not a device (a group; of services
    /// when the verb is connect).
    pub(crate) fn target(&self, raw: &str, connect: bool) -> Result<Target> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("all") || s.eq_ignore_ascii_case("everywhere") {
            return Ok(Target::All);
        }
        if let Some((d, svc)) = s.split_once('/') {
            let dk = self.device_or_err(d)?;
            if svc.trim().is_empty() {
                crate::bail_usage!("name the service after the slash: <device>/<service>");
            }
            return Ok(Target::Service(dk, svc.trim().to_string()));
        }
        let group = |g: &str| -> Result<Target> {
            let g = group_name(g)?;
            Ok(if connect { Target::ServiceGroup(g) } else { Target::Group(g) })
        };
        if let Some(g) = s.strip_prefix("group:") {
            return group(g);
        }
        match self.device(s) {
            Some(dk) => Ok(Target::Device(dk)),
            None => group(s),
        }
    }

    pub(crate) fn grantee_text(&self, g: &Grantee) -> String {
        match g {
            Grantee::All => "everyone".into(),
            Grantee::Device(dk) => self.name_of(dk),
            Grantee::Group(n) => n.clone(),
            Grantee::Mesh(h) => format!("mesh {}", &hash_id(h)[..12]),
        }
    }

    pub(crate) fn target_text(&self, t: &Target) -> String {
        match t {
            Target::All => "every device".into(),
            Target::Device(dk) => self.name_of(dk),
            Target::Group(n) | Target::ServiceGroup(n) => n.clone(),
            Target::Service(dk, s) => format!("{}/{s}", self.name_of(dk)),
        }
    }
}

/// Every name this device knows with the key it stands for: its own, and each
/// stored device record that carries a certified (or paired overlay) key.
fn known_names(me: &DeviceKey) -> Vec<(String, DeviceKey)> {
    let mut out = vec![(crate::display_name(), *me)];
    for rec in crate::devices_store::store().devices_records() {
        let Some(name) = rec["name"].as_str().filter(|n| !n.trim().is_empty()) else { continue };
        let key = crate::identity::DeviceCert::from_json(&rec["deviceCert"])
            .map(|c| c.device_pub)
            .or_else(|| rec["overlayPub"].as_str().and_then(parse_device_id));
        if let Some(k) = key {
            if !out.iter().any(|(n, _)| n == name) {
                out.push((name.to_string(), k));
            }
        }
    }
    out
}

/// A group name: a label (`[a-z0-9-]`, at most 63), as device names are.
pub(crate) fn group_name(raw: &str) -> Result<String> {
    let label = crate::device_names::user_label(raw)
        .ok_or_else(|| err(ExitKind::Usage, format!("'{}' is not a usable group name", raw.trim())))?;
    if label != raw.trim() {
        crate::bail_usage!("group names use a-z, 0-9 and '-': did you mean '{label}'?");
    }
    Ok(label)
}

/// A lifetime the person typed: a duration (`2h`, `30d`), a date or time
/// (`2026-12-21`, `"2026-12-21 08:27"`, UTC), or `revoked`/`never` for no end.
pub(crate) fn until(raw: Option<&str>, now: u64) -> Result<Option<u64>> {
    let Some(raw) = raw else { return Ok(None) };
    let t = raw.trim().to_ascii_lowercase();
    if matches!(t.as_str(), "revoked" | "never" | "until revoked" | "forever") {
        return Ok(None);
    }
    crate::auth_keys::key_expiry(raw, now).map(Some).map_err(|_| {
        err(
            ExitKind::Usage,
            format!("'{raw}': use a duration such as 2h or 30d, a date such as \"2026-12-21 08:27\" (UTC), or `revoked`"),
        )
    })
}

/// Sign `object` with this device's own key (a device-layer change) and hold it.
pub(crate) fn sign_as_device(snap: &mut Snapshot, object: Object) -> Result<Hash> {
    let id = crate::overlay::load_identity().context("this device's key")?;
    let signed = Signed::sign(object, PublicKey::ed25519(id.public_key_bytes()), |m| id.sign(m).to_vec());
    snap.ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    Ok(signed.hash())
}

/// How a fleet change ended.
pub(crate) enum Fleet {
    /// Signed now with owner proof; the object's hash.
    Signed(Hash),
    /// Queued for `tunlion pending confirm`; the queue's length.
    Queued(usize),
}

impl Fleet {
    pub(crate) fn json(&self) -> Value {
        match self {
            Fleet::Signed(h) => json!({"status": "signed", "object_hash": hash_id(h)}),
            Fleet::Queued(n) => json!({"status": "queued", "pending": n, "next": "tunlion pending confirm"}),
        }
    }
}

/// A fleet change (owner proof). At a terminal, show it and confirm with owner
/// proof now, or queue it; with `--queue`, queue it. Without a terminal, a
/// passkey assertion made for exactly these bytes may sign; anything else is
/// refused with the flag to pass, so an unattended run never signs.
pub(crate) fn fleet_change(
    objects: Vec<Object>,
    auth: &OwnerAuthArgs,
    queue: bool,
    rank2_only: bool,
) -> Result<Fleet> {
    let config_dir = crate::settings::config_dir();
    let unattended = !interactive_allowed();
    let can_sign_now = !queue && (!unattended || auth.assertion_file.is_some());
    if !queue && !can_sign_now {
        return Err(err(
            ExitKind::Usage,
            "refused: this change needs owner proof from a person: pass --queue to queue it for `tunlion pending confirm` (or run in a terminal)",
        ));
    }
    if can_sign_now && auth.assertion_file.is_none() {
        for o in &objects {
            ui::say(&format!("  {}", describe_object(o)));
        }
        let now = crate::owner_proof::confirm_yes_no("  Confirm with owner proof now? (n queues it) [Y/n]: ", true)?;
        if !now {
            return queue_all(&config_dir, objects);
        }
    }
    if !can_sign_now {
        return queue_all(&config_dir, objects);
    }
    let verifier = verifier_from_args(auth)?;
    let mut ps = open_initialized_store(&config_dir, verifier.clone())?;
    let object = if objects.len() == 1 {
        objects.into_iter().next().expect("one object")
    } else {
        let me = crate::overlay::overlay_pubkey_bytes()?;
        let entries = objects
            .iter()
            .map(|o| build_pending_entry(o, me, Some(crate::display_name())))
            .collect::<Result<Vec<_>>>()?;
        build_batch_plan(&entries, &me)?.batch_object
    };
    let (signed, counter) = sign_with_owner_auth(&config_dir, object, auth, !rank2_only, &verifier)?;
    ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    persist_counter_update(&config_dir, counter)?;
    Ok(Fleet::Signed(signed.hash()))
}

fn queue_all(config_dir: &std::path::Path, objects: Vec<Object>) -> Result<Fleet> {
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut entries = load_pending_entries(config_dir)?;
    for o in &objects {
        entries.push(build_pending_entry(o, me, Some(crate::display_name()))?);
    }
    // the same validation the confirm will apply, before anything is saved
    build_batch_plan(&entries, &me)?;
    save_pending_entries(config_dir, &entries)?;
    Ok(Fleet::Queued(entries.len()))
}

/// After a change: a running daemon reloads the store and gossips it.
pub(crate) async fn sync() {
    let _ = crate::ctl::try_access_sync().await;
}

/// A line saying how a device-layer change ended, for a person.
pub(crate) fn device_text() -> String {
    format!("{} signed by this device", ui::paint(ui::Tone::Ok, "ok"))
}

/// A line saying how a fleet change ended, for a person.
pub(crate) fn fleet_text(f: &Fleet) -> String {
    match f {
        Fleet::Signed(_) => format!("{} signed with owner proof", ui::paint(ui::Tone::Ok, "ok")),
        Fleet::Queued(n) => format!(
            "{} queued ({n} pending): confirm with `tunlion pending confirm`",
            ui::paint(ui::Tone::Ok, "ok")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_names_are_labels_and_a_near_miss_is_named() {
        assert_eq!(group_name("servers").unwrap(), "servers");
        let e = group_name("My Servers").unwrap_err().to_string();
        assert!(e.contains("my-servers"), "{e}");
        assert!(group_name("!!!").is_err());
    }

    #[test]
    fn lifetimes_take_durations_dates_and_revoked() {
        let now = 1_800_000_000;
        assert_eq!(until(None, now).unwrap(), None);
        assert_eq!(until(Some("revoked"), now).unwrap(), None);
        assert_eq!(until(Some("2h"), now).unwrap(), Some(now + 7200));
        assert!(until(Some("soon"), now).is_err());
        assert!(until(Some("2020-01-01"), now).is_err());
    }
}
