//! The read side of the device model.
//!
//! Lookups and views used across the CLI: resolving a pubkey or a device record
//! to a certificate, checking whether a cert is still valid or revoked, finding a
//! device by its public key, touching activity, sweeping lapsed devices, the caps
//! summary, the countdown line and the `devices` list renderer.
//!
//! Moved as FIFTEEN separate blocks -- they are scattered through main.rs from
//! L880 to L2959 and nothing between them is part of this module. None of the
//! fifteen has a cfg attribute, a spawn, a nested fn or a function-local use.
//! The fourteen that other files call are `pub(crate)` here because anyhow::{ Result };
use crate::delegated_device_state;
use crate::devices_store::devices_upsert_atomic;
use crate::fleet_ui;
use crate::identity;
use crate::local_device_cert;
use crate::ui;
use anyhow::Result;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

/// Store a pair secret received over the network as a NEW record, returning
/// the name it landed under (suffixed when `name` is taken). Never re-keys an
/// existing record: see `devices_store::devices_store_new`.
pub(crate) fn devices_store(name: &str, secret: &str) -> Result<String> {
    crate::devices_store::devices_store_new(name, secret, None)
}

/// L1-a (spec §8): store a v2 device record with its agreed capability set.
/// `caps` is deny-by-default; "transfer" is the L0 baseline. The on-disk shape
/// grows `v` and `caps` but the existing `{name, secret}` fields are unchanged,
/// so the reconnect path (`devices_load`, which reads only name+secret) keeps
/// working byte-for-byte, no regression.
///
/// Owner re-pair: the ONLY caller is the owner-run `tunlion add` ceremony
/// (pair_cmd.rs), where the local user ran the command and the PAKE confirmed
/// the peer. That is the owner decision that may re-key an existing record of
/// the same name, so this passes `allow_reanchor`. A secret that arrives over
/// the network without that decision goes through `devices_store` instead,
/// which never overwrites.
pub(crate) fn devices_store_v2(name: &str, secret: &str, caps: &[String]) -> Result<()> {
    // Delegate to atomic upsert: secret + caps together, preserve cert
    devices_upsert_atomic(
        name,
        Some(secret),
        None,
        Some(caps),
        None,
        None,
        None,
        true,
    )?;
    Ok(())
}

/// The certificate STORED for the pairing bound to `key`, valid or not.
///
/// #266: this deliberately does NOT check expiry, and most of its callers want
/// exactly that, because they are asking "is there a record" or are about to run
/// their own `verify`. A gate written as `cert_for_key(..).is_none()` closes
/// when the first certificate is stored and never reopens when that
/// certificate dies, so a decision that should reopen on expiry verifies the
/// certificate itself.
pub(crate) fn cert_for_key(key: &[u8; 32]) -> Option<identity::DeviceCert> {
    if let Some(record) = crate::listing_snapshot::record_for_key(key) {
        return record.and_then(|d| filament_peerloop::recv::store::record_cert(&d));
    }
    crate::devices_store::store().cert_for_key(key)
}

pub(crate) fn device_name_for_pub(device_pub: &[u8; 32]) -> Option<String> {
    crate::devices_store::store().device_name_for_pub(device_pub)
}

/// Is this device record revoked (the certificate marker, or a durable device
/// revoke)? The one test `devices`, `send` and `forget` share. Pure.
pub(crate) fn record_is_revoked(record: &Value) -> bool {
    filament_peerloop::recv::store::record_is_revoked(record)
}

pub(crate) fn device_cert_revoked(device_pub: &[u8; 32]) -> bool {
    // The store checks the separate revoked-key list first, then the record,
    // and fails closed on damage. One implementation, in the library.
    crate::devices_store::store().device_cert_revoked(device_pub, filament_peerloop::access_store::now_utc_secs())
}

/// The full record for a device identified by its cert's device_pub, if any.
/// Used by the enrollment path to decide revive (lapsed) vs refuse (revoked).
pub(crate) fn devices_find_by_device_pub(device_pub: &[u8; 32]) -> Option<Value> {
    crate::devices_store::store().devices_find_by_device_pub(device_pub)
}

/// Sweep the device store for lapsed delegated records. Called periodically by
/// the daemon. Returns how many records newly lapsed.
pub(crate) fn devices_sweep_lapsed(now: u64) -> usize {
    crate::devices_store::store().devices_sweep_lapsed(now)
}

/// Update the `lastSeen` timestamp and overlay addresses for a known device.
/// Called on each connect so `tunlion addr <device>` can show recency and addresses.
pub(crate) fn devices_touch(
    name: &str,
    v6: Option<std::net::Ipv6Addr>,
    v4: Option<std::net::Ipv4Addr>,
) {
    crate::devices_store::store().devices_touch(name, v6, v4);
}

/// Clock-injectable form of `devices_touch` so the liveness tests can advance
/// time without sleeping. The production call site passes the real wall clock.
pub(crate) fn devices_touch_at(
    name: &str,
    v6: Option<std::net::Ipv6Addr>,
    v4: Option<std::net::Ipv4Addr>,
    now: u64,
) -> Result<()> {
    crate::devices_store::store().devices_touch_at(name, v6, v4, now)
}

/// When a device was last seen, in the words every surface says it ("just
/// now", "5m ago"): `devices` and `addr` read this one sentence. Pure.
pub(crate) fn seen_ago(last_seen: u64, now: u64) -> String {
    let ago = now.saturating_sub(last_seen);
    if ago < 60 {
        "just now".to_string()
    } else if ago < 3600 {
        format!("{}m ago", ago / 60)
    } else if ago < 86400 {
        format!("{}h ago", ago / 3600)
    } else {
        format!("{}d ago", ago / 86400)
    }
}

/// How long this device's certificate has left, in the words of what actually
/// happens to it.
///
/// #236: Fleet used to get "renews in 87d", and an already-expired Fleet cert
/// got "renews until <a date in the past>" while External got "expired" for the
/// same condition. Nothing renews. `DeviceCert::certify` is reached only from
/// init, recover, enrollment/join and pairing cert storage: no timer, no
/// opportunistic-on-connect path, no verb. The wording came from
/// docs/design-pairing-ux.md rule 2, "auto-renewed by a primary while the device
/// is in good standing", which was designed and never built, so the string was
/// describing a security model the product does not have. Meanwhile the gate
/// fails the cert at exactly the moment the screen said it would renew.
///
/// The tier no longer changes the sentence, because the tier does not change
/// the fact. If renewal is ever built, this is where the distinction earns its
/// way back, and not before.
#[cfg(test)]
mod presence_tests {
    use super::presence;
    use serde_json::{json, Value};

    fn warm(links: &[(&str, Option<[u8; 32]>)]) -> Value {
        json!({"ok": true, "links": links.iter().map(|(n, k)| json!({"name": n, "key": k.map(hex::encode), "warm": true})).collect::<Vec<_>>()})
    }

    #[test]
    fn a_device_whose_key_has_a_link_is_online_whatever_the_stamp() {
        assert_eq!(presence(Some(&warm(&[("mac", Some([1; 32]))])), Some([1; 32])), Some(true));
    }

    /// A frozen peer's link failed its heartbeat and is dropped from the replies.
    #[test]
    fn a_device_with_no_listed_link_is_offline() {
        assert_eq!(presence(Some(&warm(&[])), Some([1; 32])), Some(false));
        assert_eq!(presence(Some(&warm(&[("other", Some([2; 32]))])), Some([1; 32])), Some(false));
    }

    /// A device is its key: the link of a device that goes by the same name
    /// does not make this one online, whatever the case of the name.
    #[test]
    fn a_link_of_another_device_with_the_same_name_does_not_make_this_one_online() {
        let (old, new) = ([1; 32], [2; 32]);
        let w = warm(&[("b", Some(new)), ("B", None)]);
        assert_eq!(presence(Some(&w), Some(new)), Some(true));
        assert_eq!(presence(Some(&w), Some(old)), Some(false));
    }

    /// #217: no daemon answer is unknown, never offline and never online; a
    /// device with no key cannot be matched, so it is unknown too.
    #[test]
    fn with_no_daemon_or_no_key_nothing_is_said() {
        assert_eq!(presence(None, Some([1; 32])), None);
        assert_eq!(presence(Some(&warm(&[("mac", Some([1; 32]))])), None), None);
    }
}

/// THE device-expiry sentence, so one device never reads "cert expires in
/// 90d" on one screen and "no expiry" on another. Pure.
pub(crate) fn cert_expiry_text(cert_expires: Option<u64>, now: u64) -> String {
    let Some(expires) = cert_expires else {
        return "no certificate".to_string();
    };
    if expires <= now {
        let date = chrono::DateTime::from_timestamp(expires as i64, 0)
            .map(|at| at.format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| "expired".to_string());
        return format!("expired {date}");
    }
    format!("cert expires in {}", remaining_span(expires - now))
}

pub(crate) fn device_countdown(
    tier: fleet_ui::devices::DeviceTier,
    cert: Option<&identity::DeviceCert>,
) -> String {
    // A paired device's certificate is ITS OWNER's business, not a clock on
    // anything this device allowed: showing "cert expires in 77d" read as a
    // deadline on the pairing, which has none.
    if tier == fleet_ui::devices::DeviceTier::Paired {
        return String::new();
    }
    // #240: no certificate means there is no expiry to count down to, and
    // nothing is blocked, so the column says what is true ("no certificate").
    // "cert expires in", the words the delegated rows use for the same clock.
    cert_expiry_text(cert.map(|c| c.expires), identity::now_secs())
}

/// A time remaining (`secs` until something expires), rounded UP to the
/// nearest whole unit, so a cert issued for 90 days reads "90d", not
/// "129600m" or a figure a few seconds short of the day. EVERY countdown to an
/// expiry goes through here: `id` floored the same certificate that `devices`
/// rounded up, and printed "valid 90d" and "valid 89d" seconds apart. Pure.
pub(crate) fn remaining_span(secs: u64) -> String {
    if secs >= 86400 {
        format!("{}d", secs.div_ceil(86400))
    } else if secs >= 3600 {
        format!("{}h", secs.div_ceil(3600))
    } else if secs >= 60 {
        format!("{}m", secs.div_ceil(60))
    } else {
        format!("{secs}s")
    }
}

/// The key that identifies "same mesh as me": my own owner key if I have one,
/// else the issuer key held in my own device certificate (the owner I joined
/// under). A device whose cert chains to THIS key is fleet, not external; so
/// a spoke stops filing its owner under "other people". Used by `devices`.
pub(crate) fn same_owner_key() -> Option<[u8; 32]> {
    filament_peerloop::owner_authority::owner_pub(&crate::settings::config_dir())
        .or_else(|| local_device_cert().filter(|c| !c.is_self_cert()).map(|c| c.user_pub))
        // Display only: after this device's own access ended its certificate
        // no longer verifies, and the owner it joined was relabelled
        // "EXTERNAL / other people". It is still that owner.
        .or_else(|| own_cert_ignoring_expiry().filter(|c| !c.is_self_cert()).map(|c| c.user_pub))
}

/// This device's own certificate as stored, WITHOUT the expiry check: for
/// saying "your access expired" truthfully, never for authorizing anything.
pub(crate) fn own_cert_ignoring_expiry() -> Option<identity::DeviceCert> {
    let overlay_pub = crate::overlay::existing_pubkey_bytes()?;
    crate::devices_store::store().own_cert_ignoring_expiry(&overlay_pub)
}

/// The row label for the owner this device joined, once this device's own
/// access has ended. Pure.
pub(crate) fn own_access_expired_label(expired_at: u64) -> String {
    format!("your access expired {}", crate::format_approval_expiry(expired_at))
}

/// What decides a `devices` row's verdict. Pure data.
#[derive(Clone, Debug, Default)]
pub(crate) struct RowFacts {
    pub revoked: bool,
    pub removed_by_owner: bool,
    /// The owner froze it: cut until an unfreeze.
    pub frozen_by_owner: bool,
    /// This device's own access under that owner ended, at this time.
    pub own_access_ended: Option<u64>,
    /// The gate's state word for ended access: "expired" or "lapsed".
    pub access_ended: Option<&'static str>,
    pub uncertified: bool,
    pub cert_expires: Option<u64>,
    /// One of the owner's own devices (FLEET). Only for one of those is a
    /// certificate's near end worth a warning: a CI lease's certificate is
    /// short by design (6 h by default), and the delegated countdown already
    /// states a guest's deadline.
    pub fleet: bool,
}

/// How soon a certificate's end is worth a warning on the row ("expiring").
const EXPIRING_SOON_SECS: u64 = 7 * 86_400;

/// A row's verdict, `doctor`'s way: the worst state as one word with its
/// severity (None for a healthy row, whose word is its liveness), and the
/// detail that goes with it. Worst first: revoked, removed, expired (access
/// or certificate), lapsed, review, expiring. Pure.
pub(crate) fn row_verdict(f: &RowFacts, now: u64) -> (Option<fleet_ui::devices::Verdict>, String) {
    use fleet_ui::devices::Verdict as V;
    let v = |word, tone, ended| Some(V { word, tone, ended });
    if f.revoked {
        return (v("revoked", ui::Tone::Err, true), String::new());
    }
    if f.removed_by_owner {
        let word = filament_peerloop::access_store::Standing::Removed.word().expect("a removed device has a word");
        return (v(word, ui::Tone::Err, true), "by your owner".to_string());
    }
    if f.frozen_by_owner {
        let word = filament_peerloop::access_store::Standing::Frozen.word().expect("a frozen device has a word");
        return (v(word, ui::Tone::Err, true), "by your owner".to_string());
    }
    if let Some(at) = f.own_access_ended {
        return (v("expired", ui::Tone::Err, true), own_access_expired_label(at));
    }
    if let Some(word) = f.access_ended {
        let tone = if word == "lapsed" { ui::Tone::Warn } else { ui::Tone::Err };
        return (v(word, tone, true), String::new());
    }
    if f.uncertified {
        return (v("review", ui::Tone::Warn, false), "no certificate".to_string());
    }
    match f.cert_expires {
        Some(at) if at <= now => (
            v("expired", ui::Tone::Err, true),
            format!("certificate expired {}", crate::format_approval_expiry(at)),
        ),
        Some(at) if f.fleet && at - now <= EXPIRING_SOON_SECS => (
            v("expiring", ui::Tone::Warn, false),
            format!("certificate expires in {}", remaining_span(at - now)),
        ),
        _ => (None, String::new()),
    }
}

/// The tier `devices` renders TODAY from a stored certificate. Deliberately
/// takes `device_cert_for`'s output, which skips expiry, so an expired cert
/// still files as FLEET here, and its row's verdict says "expired" (see
/// `row_verdict`) rather than silently re-tiering
/// (docs/design-relationship-ux.md §2.2 is the planned change, not this).
/// Whose device this is, is the access store's answer (`owner_enrolled`): a
/// certificate naming the owner says who signed it, not whose device it is.
/// A record the owner invited as a PERSON (`add --for person`) holds an
/// owner-signed certificate like a device's, and is still someone else's: it
/// files as EXTERNAL, never as one of the owner's devices.
pub(crate) fn tier_for(
    cert: Option<&identity::DeviceCert>,
    owner_enrolled: bool,
    invited_as_person: bool,
) -> fleet_ui::devices::DeviceTier {
    match cert {
        // The store's Enrol decides, certificate or not: a device a code
        // ceremony enrolled holds no certificate in its record.
        _ if owner_enrolled && !invited_as_person => fleet_ui::devices::DeviceTier::Fleet,
        None => fleet_ui::devices::DeviceTier::NeedsReview,
        Some(_) if invited_as_person => fleet_ui::devices::DeviceTier::External,
        Some(_) => fleet_ui::devices::DeviceTier::External,
    }
}

/// Whether a device's `devices` listing is empty: a device that knows the
/// owner removed it lists no devices at all. Pure.
pub(crate) fn listing_empty(own_standing: Option<filament_peerloop::access_store::Standing>) -> bool {
    matches!(own_standing, Some(filament_peerloop::access_store::Standing::Removed))
}

/// [`listing_empty`] for this device, from its own standing.
pub(crate) fn own_listing_empty() -> bool {
    listing_empty(crate::device_names::own_standing_state_here())
}

/// How a listed device is a member here, as `devices --json` says it
/// (`membership.by`): the SAME decision as the tier its text row files under,
/// read from that tier and from nothing else. FLEET ("your devices") is the
/// store's owner Enrol ([`tier_for`]), so it is "owner"; every other tier of a
/// stored device is "pair". A key member's row says "key" and is built apart
/// (`devices_view::key_member_row`). The xats bus trusts only "owner": a row
/// filed under FLEET in the text while the JSON said "pair" took the owner's
/// own devices off the bus. Pure.
pub(crate) fn membership_by(tier: fleet_ui::devices::DeviceTier) -> &'static str {
    match tier {
        fleet_ui::devices::DeviceTier::Fleet => "owner",
        fleet_ui::devices::DeviceTier::External
        | fleet_ui::devices::DeviceTier::NeedsReview
        | fleet_ui::devices::DeviceTier::Paired
        | fleet_ui::devices::DeviceTier::Ephemeral => "pair",
        // No longer a member by any means: the owner removed it.
        fleet_ui::devices::DeviceTier::Removed => {
            filament_peerloop::access_store::Standing::Removed.word().expect("a removed device has a word")
        }
    }
}

/// What decides the section a listed device files under. Pure data.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TierFacts<'a> {
    pub cert: Option<&'a identity::DeviceCert>,
    /// This device holds an identity of its own (an owner key, or the owner
    /// it joined under): `same_owner_key()` is some.
    pub holds_identity: bool,
    /// The access store enrols it as one of the owner's devices, frozen or
    /// not (`access_store::is_owner_device_listed`).
    pub owner_enrolled: bool,
    pub invited_as_person: bool,
    /// Its record is a runner's (a CI lease, a borrowed box).
    pub ephemeral: bool,
    /// What the owner's signed objects say it is to this mesh.
    pub standing: filament_peerloop::access_store::Standing,
}

/// THE section a listed device files under, for `devices`, its `--json`
/// (`tier`), and so the desktop's sidebar, which renders that word. The one
/// place a device's tier is decided; a guard test keeps it so
/// (`the_section_is_decided_in_one_place`).
///
/// A device the owner froze is still one of the owner's: FLEET, its row
/// marked frozen (`row_verdict`), never EXTERNAL or PAIRED (`owner_enrolled`
/// counts a frozen owner device).
///
/// A device the owner removed is REMOVED, whatever is left of it here: its
/// record (a certificate, a fleet index entry, an old pairing) used to file
/// it under EXTERNAL ("other people") or PAIRED ("you can send each other
/// files"), which it is neither, once its enrolment no longer made it FLEET.
/// Pure.
pub(crate) fn row_tier(f: &TierFacts) -> fleet_ui::devices::DeviceTier {
    if f.standing.listed_apart() {
        return fleet_ui::devices::DeviceTier::Removed;
    }
    if f.ephemeral && f.cert.is_some() {
        return fleet_ui::devices::DeviceTier::Ephemeral;
    }
    list_tier(f.cert, f.holds_identity, f.owner_enrolled, f.invited_as_person)
}

/// Whether the desktop (and any client) offers Forget for a listed row:
/// `devices forget` then drops this device's record of it and refuses its
/// key here, and does nothing anywhere else. A row with a record here, not
/// one of the owner's devices in good standing (forgetting one of those IS
/// removing it, the owner's `remove`). `devices --json` says it
/// (`canForget`); no client decides it. Pure.
pub(crate) fn forget_applies(tier: fleet_ui::devices::DeviceTier, has_record: bool) -> bool {
    has_record && tier != fleet_ui::devices::DeviceTier::Fleet
}

/// The tier the `devices` LIST shows. A device with no identity of its own
/// (paired by code, never joined anyone) has nobody to call "other people",
/// so a peer that holds an identity is simply paired there.
/// Pure.
fn list_tier(
    cert: Option<&identity::DeviceCert>,
    holds_identity: bool,
    owner_enrolled: bool,
    invited_as_person: bool,
) -> fleet_ui::devices::DeviceTier {
    let tier = tier_for(cert, owner_enrolled, invited_as_person);
    // The peer holds an identity (someone's device) and this one holds none:
    // "other people, deny-by-default" was the label, for the owner that paired
    // it. An uncertified peer keeps NEEDS REVIEW and its one-line fix.
    if tier == fleet_ui::devices::DeviceTier::External && !holds_identity && !invited_as_person {
        return fleet_ui::devices::DeviceTier::Paired;
    }
    tier
}

/// Is `name` online? The one rule every surface uses (`devices`, its
/// `--json`, the window and the tray through `requests --json`, the ladder
/// picker). Pure. "Online" is the link verdict and nothing else:
///
/// - Online when the daemon holds a link to it at the manager's Up verdict
///   that answered its liveness ping just now (`here`: only such links are
///   listed; a link whose ping went unanswered is dropped from it, as a frozen
///   or powered-off peer keeps a direct link "alive" until the QUIC idle
///   timeout).
/// - Offline when the daemon answered and holds no such link to it.
/// - Unknown (`None`, #217) when the daemon did not answer at all.
///
/// `lastSeen` is display history ("seen 2 min ago") and is never read here: a
/// stamp written while a link's verdict still read Up was read back as
/// presence for 25 s and a killed peer flapped online.
pub(crate) fn presence(warm: Option<&Value>, key: Option<[u8; 32]>) -> Option<bool> {
    let view = filament_peerloop::warm_view::WarmView::parse(warm?);
    // A device is its key: a name is never matched against a link, so a device
    // with no key cannot be matched and is unknown, not offline.
    Some(view.online(&key?))
}

pub(crate) fn device_entries(warm: Option<&Value>) -> Vec<fleet_ui::devices::DeviceEntry> {
    if own_listing_empty() {
        return Vec::new();
    }
    let same_owner = same_owner_key();
    // This device joined someone and its own access has ended: the rows of
    // that owner's devices say so instead of listing what it may no longer do.
    let own_ended = if filament_peerloop::owner_authority::owner_pub(&crate::settings::config_dir()).is_none() {
        own_cert_ignoring_expiry().filter(|c| c.expires <= identity::now_secs())
    } else {
        None
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let config_dir = crate::settings::config_dir();
    let access_store = crate::access_book::current();
    let self_dev = crate::overlay::existing_pubkey_bytes();
    let records: Vec<Value> = crate::listing_snapshot::device_records();
    // The device key each record names, by the one resolver: a record made
    // by a code ceremony holds no certificate, so the key is not read from one.
    let key_of: std::collections::HashMap<String, [u8; 32]> = crate::device_names::known_devices()
        .into_iter()
        .filter_map(|k| k.key.map(|key| (k.name, key)))
        .collect();
    // The first record under each name (what a by-name lookup finds), and
    // the names any record of which is revoked: one pass, not a scan of
    // every record for every row.
    let mut first: std::collections::HashMap<&str, &Value> = std::collections::HashMap::new();
    let mut revoked_names: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for r in &records {
        if let Some(n) = filament_peerloop::recv::store::record_label(&r) {
            first.entry(n).or_insert(r);
            if record_is_revoked(r) {
                revoked_names.insert(n);
            }
        }
    }

    // Iterate the RAW records, not devices_load(): that helper requires a pair
    // secret, and a fleet sibling is indexed without one, so listing through it
    // would hide exactly the devices this surface exists to show.
    let rows = records
        .iter()
        .filter_map(|r| filament_peerloop::recv::store::record_label(&r).map(|n| (n.to_string(), r)))
        .map(|(name, own_record)| {
            let cert = filament_peerloop::recv::store::record_cert(own_record);
            let record = first.get(name.as_str()).copied();
            let invited_as_person = record.is_some_and(|r| r["invitedAs"].as_str() == Some("person"));
            let ephemeral = record.is_some_and(filament_peerloop::recv::store::record_is_ephemeral);
            let device_key = cert
                .as_ref()
                .map(|c| c.device_pub)
                .or_else(|| filament_peerloop::recv::store::record_key(own_record))
                .or_else(|| key_of.get(&name).copied());
            let owner_enrolled = device_key.is_some_and(|k| {
                access_store.as_ref().is_some_and(|ps| {
                    // A frozen owner device is still the owner's: it lists
                    // under FLEET, marked frozen (`is_owner_device_listed`).
                    filament_peerloop::access_store::is_owner_device_listed(
                        ps.store(),
                        self_dev.as_ref(),
                        ps.local_state(),
                        &k,
                        now,
                    )
                })
            });
            let standing = device_key
                .map(|k| crate::device_names::standing_here(&k))
                .unwrap_or(filament_peerloop::access_store::Standing::Outside);
            let tier = row_tier(&TierFacts {
                cert: cert.as_ref(),
                holds_identity: same_owner.is_some(),
                owner_enrolled,
                invited_as_person,
                ephemeral,
                standing,
            });
            // The row's own record: two records can go by one label.
            let last_seen = filament_peerloop::recv::store::record_facts(own_record).last_seen;
            let online = presence(warm, device_key);
            let last_seen = (last_seen > 0).then(|| seen_ago(last_seen, now));
            // #240: this tier is reached whenever a device has no stored
            // certificate, which every code-flow pairing does. The row used to
            // say "promote to continue" and print `tunlion devices promote
            // <name>` underneath. Three things wrong at once: the verb does not
            // exist (#191), nothing is blocked (a transfer to such a device
            // works immediately, verified between two machines), and the tier
            // heading blamed "paired before scoped trust" for a pairing made
            // minutes earlier on the current build.
            //
            // So the row now states the condition and prescribes nothing. What
            // is TRUE is that the peer's identity was never certified, so it is
            // trusted in full rather than scoped. The tier's own design is #191
            // and #195 and is not settled here; this only stops the screen
            // asserting a blocked state and an impossible remedy.
            // A revoked device has no access, whatever its record still lists:
            // the row used to read "idle  inbox mount ... revoked", offering
            // capabilities the gate refuses.
            let revoked = revoked_names.contains(name.as_str());
            // An expired delegated device has no access either: its row used
            // to sit under FLEET with an "OWNER-EQUIVALENT shell" badge next
            // to "lapsed", while devices --json said caps [] and the gate
            // refused it.
            // Same state word `devices --json` reports.
            let ended = record
                .map(|r| crate::device_access::device_access_json(r, now)["state"].as_str().unwrap_or("").to_string())
                .filter(|st| st == "expired" || st == "lapsed");
            let own_ended_here = own_ended
                .as_ref()
                .filter(|own| cert.as_ref().is_some_and(|c| c.user_pub == own.user_pub));
            // A fleet SIBLING: certified by our owner, never paired here (no
            // pair secret). Its kind implies transfer and nothing else; any
            // other capability is this device's own grant or an owner-signed
            // grant about this device. The owner's access store removing it is a
            // revocation (DeviceStore::device_cert_revoked).
            let sibling_pub = record
                .filter(|r| r["secret"].as_str().is_none_or(str::is_empty))
                .and(cert.as_ref())
                .filter(|c| {
                    same_owner.as_ref() == Some(&c.user_pub)
                        && filament_peerloop::owner_authority::owner_pub(&config_dir).is_none()
                })
                .map(|c| c.device_pub);
            // The row's verdict, as `doctor` gives one: the worst state, in
            // a word and a severity, and a few plain words of detail. What it
            // may do, its address and a valid certificate's expiry date are
            // in `devices --json` (`caps`, `address`, `certExpires`).
            let facts = RowFacts {
                revoked,
                removed_by_owner: tier == fleet_ui::devices::DeviceTier::Removed,
                frozen_by_owner: standing.is_cut() && !standing.listed_apart(),
                own_access_ended: own_ended_here.map(|own| own.expires),
                access_ended: ended.as_deref().map(|st| if st == "lapsed" { "lapsed" } else { "expired" }),
                uncertified: tier == fleet_ui::devices::DeviceTier::NeedsReview,
                // A paired device's certificate is its owner's business.
                cert_expires: cert.as_ref().filter(|_| tier != fleet_ui::devices::DeviceTier::Paired).map(|c| c.expires),
                fleet: tier == fleet_ui::devices::DeviceTier::Fleet,
            };
            let (verdict, detail) = row_verdict(&facts, now);
            // An own device that says it is locked down, as information.
            let detail = match crate::sibling_lockdown(warm, &name) {
                Some(true) if detail.is_empty() => "locked down".to_string(),
                Some(true) => format!("locked down, {detail}"),
                _ => detail,
            };
            // An access deadline keeps its severity colour; it is not said
            // twice when the verdict already says it ("revoked", "expired").
            // Only `name`'s first record: the one the state reads.
            let countdown = delegated_device_state(&name, cert.as_ref(), now, record.map(std::slice::from_ref).unwrap_or_default())
                .filter(|(text, _)| !verdict.as_ref().is_some_and(|v| text.starts_with(v.word)))
                .map(|(text, tone)| ui::paint(tone, &text))
                .unwrap_or_default();
            let entry = fleet_ui::devices::DeviceEntry {
                key: cert.as_ref().map(|c| c.device_pub),
                name: name.clone(),
                tier,
                // #217: offline is said only when the warm-link reply is
                // present. On a platform with no control channel (or no daemon)
                // `warm` is None and the row omits the status instead of
                // rendering "offline" for every device always (`presence`).
                online,
                route: crate::warm_device_route(warm, device_key),
                verdict,
                detail,
                countdown,
                last_seen,
            };
            (entry, device_key)
        })
        .collect::<Vec<_>>();
    // The key each record's row is about, a certless pairing's too: the
    // enrolled rows below list only the devices none of them claims.
    let listed: Vec<[u8; 32]> = rows.iter().filter_map(|(_, k)| *k).collect();
    let enrolled = enrolled_entries(&records, &listed, warm, now);
    rows.into_iter().map(|(e, _)| e).chain(enrolled).collect()
}

/// Rows for the owner's devices known only by their signed `Enrol` here (no
/// record, not on the roster): a key-joined device the owner approved as one
/// of his devices, on every device of the mesh, and the owner's devices on
/// that device. Shown by its label (the name its link gives, else its short
/// key; never its key name), filed under FLEET; liveness and route are read
/// by its key name.
fn enrolled_entries(
    records: &[Value],
    listed: &[[u8; 32]],
    warm: Option<&Value>,
    now: u64,
) -> Vec<fleet_ui::devices::DeviceEntry> {
    let enrolled = crate::device_names::enrolled_members_here();
    let unlisted = crate::device_names::enrolled_unlisted(&enrolled, records, listed);
    let labels = if unlisted.is_empty() { Default::default() } else { crate::dispatch::devices_view::member_labels_here(warm) };
    unlisted
        .into_iter()
        .map(|d| {
            let device = crate::dispatch::devices_view::DeviceRef::resolve(&d, &labels);
            let online = presence(warm, Some(device.key));
            fleet_ui::devices::DeviceEntry {
                verdict: None,
                key: Some(device.key),
                name: device.label.clone(),
                tier: fleet_ui::devices::DeviceTier::Fleet,
                online,
                route: crate::warm_device_route(warm, Some(device.key)),
                detail: String::new(),
                countdown: String::new(),
                last_seen: None,
            }
        })
        .collect()
}

#[cfg(test)]
mod verdict_tests {
    use super::{RowFacts, row_verdict};

    /// The row's verdict is the worst state, in order; an expired
    /// certificate is a state (only a valid one's date is left to --json),
    /// and one that ends within a week says so.
    #[test]
    fn the_verdict_is_the_worst_state_and_an_expired_certificate_shows() {
        let now = 1_800_000_000;
        let word = |f: &RowFacts| row_verdict(f, now).0.map(|v| v.word);
        assert_eq!(word(&RowFacts::default()), None);
        assert_eq!(word(&RowFacts { cert_expires: Some(now + 90 * 86_400), ..Default::default() }), None);
        let (v, detail) = row_verdict(&RowFacts { cert_expires: Some(now - 60), ..Default::default() }, now);
        assert_eq!(v.map(|v| (v.word, v.ended)), Some(("expired", true)));
        assert!(detail.starts_with("certificate expired"), "{detail}");
        let (v, detail) = row_verdict(&RowFacts { cert_expires: Some(now + 3 * 86_400), fleet: true, ..Default::default() }, now);
        assert_eq!(v.map(|v| v.word), Some("expiring"));
        assert!(detail.contains("3d"), "{detail}");
        // A CI lease's 6 h certificate is short by design: no verdict, so a
        // live runner never reads amber. Only an owner's device warns.
        assert_eq!(word(&RowFacts { cert_expires: Some(now + 6 * 3600), ..Default::default() }), None);
        // Lapsed is amber; expired and revoked are red.
        let tone = |f: &RowFacts| row_verdict(f, now).0.map(|v| v.tone);
        assert_eq!(tone(&RowFacts { access_ended: Some("lapsed"), ..Default::default() }), Some(crate::ui::Tone::Warn));
        assert_eq!(tone(&RowFacts { access_ended: Some("expired"), ..Default::default() }), Some(crate::ui::Tone::Err));
        assert_eq!(word(&RowFacts { uncertified: true, ..Default::default() }), Some("review"));
        assert_eq!(word(&RowFacts { access_ended: Some("lapsed"), uncertified: true, ..Default::default() }), Some("lapsed"));
        assert_eq!(
            word(&RowFacts { revoked: true, access_ended: Some("expired"), cert_expires: Some(now - 1), ..Default::default() }),
            Some("revoked")
        );
    }
}

#[cfg(test)]
mod span_tests {
    use super::remaining_span;

    /// A 90-day certificate reads 90d for its whole first day, whichever
    /// command shows it; it only reads 89d once less than 89 days remain.
    #[test]
    fn a_countdown_rounds_up_and_is_stable_for_seconds() {
        let ninety = 90 * 86400;
        assert_eq!(remaining_span(ninety), "90d");
        assert_eq!(remaining_span(ninety - 5), "90d");
        assert_eq!(remaining_span(ninety - 86399), "90d");
        assert_eq!(remaining_span(89 * 86400), "89d");
        assert_eq!(remaining_span(3600 * 5 - 1), "5h");
        assert_eq!(remaining_span(61), "2m");
        assert_eq!(remaining_span(59), "59s");
    }
}

#[cfg(test)]
mod removed_here_tests {
    use super::listing_empty;
    use filament_peerloop::access_store::Standing;

    /// A device that knows the owner removed it lists no devices at all; only
    /// that standing empties the listing.
    #[test]
    fn a_removed_device_lists_no_devices() {
        assert!(listing_empty(Some(Standing::Removed)));
        assert!(!listing_empty(Some(Standing::InMesh)));
        assert!(!listing_empty(Some(Standing::Frozen)));
        assert!(!listing_empty(Some(Standing::Outside)));
        assert!(!listing_empty(None));
    }
}

#[cfg(test)]
mod removed_tier_tests {
    use super::{forget_applies, membership_by, row_tier, TierFacts};
    use crate::fleet_ui::devices::{DeviceEntry, DeviceTier};
    use filament_peerloop::access_store::Standing;

    /// What each kind of device was before the owner removed it, as the
    /// listing's facts say it: one of the owner's own joined by a code (the
    /// store's Enrol, no certificate in its record), one joined with a join key
    /// (a fleet index entry carrying the owner's certificate), a person the
    /// owner invited, a device only paired, and a runner.
    fn kinds(cert: &crate::identity::DeviceCert) -> Vec<(&'static str, TierFacts<'_>)> {
        let base = TierFacts {
            cert: None,
            holds_identity: true,
            owner_enrolled: true,
            invited_as_person: false,
            ephemeral: false,
            standing: Standing::InMesh,
        };
        vec![
            ("own, via a code", base),
            ("own, via a join key", TierFacts { cert: Some(cert), ..base }),
            ("own, on a spoke with no identity", TierFacts { cert: Some(cert), holds_identity: false, ..base }),
            ("a person", TierFacts { cert: Some(cert), owner_enrolled: false, invited_as_person: true, standing: Standing::Outside, ..base }),
            ("paired", TierFacts { cert: Some(cert), holds_identity: false, owner_enrolled: false, standing: Standing::Outside, ..base }),
            ("a runner", TierFacts { cert: Some(cert), owner_enrolled: false, ephemeral: true, standing: Standing::Outside, ..base }),
        ]
    }

    /// Model: whatever a device was, once the owner removed it the listing
    /// files it REMOVED (its enrolment gone, a leftover record used to file it
    /// under EXTERNAL on the owner's Mac and PAIRED on a spoke). It is never
    /// listed as a person or a paired device, JSON says it is no member, and
    /// Forget is offered for it wherever a record of it is left here.
    #[test]
    fn a_removed_device_is_listed_removed_whatever_it_was_before() {
        let cert = crate::identity::DeviceCert { device_pub: [1u8; 32], user_pub: [7u8; 32], expires: u64::MAX, issued: 0, sig: [0u8; 64] };
        for (was, facts) in kinds(&cert) {
            let before = row_tier(&facts);
            assert_ne!(before, DeviceTier::Removed, "{was}: listed removed before it was");
            // Removal ends its enrolment; the record (certificate or not) stays.
            let removed = TierFacts { owner_enrolled: false, standing: Standing::Removed, ..facts };
            let tier = row_tier(&removed);
            assert_eq!(tier, DeviceTier::Removed, "{was}: removed, listed {tier:?}");
            assert!(!matches!(tier, DeviceTier::External | DeviceTier::Paired | DeviceTier::Fleet));
            assert!(!["owner", "pair", "key"].contains(&membership_by(tier)), "{was}: JSON calls it a member");
            assert!(forget_applies(tier, true), "{was}: no Forget for its leftover record");
            assert!(!forget_applies(tier, false), "{was}: Forget with no record to drop");
            // Frozen is not removed.
            let frozen = TierFacts { standing: Standing::Frozen, ..facts };
            assert_ne!(row_tier(&frozen), DeviceTier::Removed, "{was}: frozen listed as removed");
        }
        // Frozen, one of the owner's own (via a code or a join key, read on the
        // owner's device or on another member): the listing fact counts it as
        // the owner's (`is_owner_device_listed`), and it files under FLEET,
        // marked frozen, never EXTERNAL or PAIRED.
        for (was, facts) in kinds(&cert).into_iter().take(3) {
            for holds_identity in [true, false] {
                let frozen = TierFacts { standing: Standing::Frozen, holds_identity, ..facts };
                assert_eq!(row_tier(&frozen), DeviceTier::Fleet, "{was} frozen, holds_identity {holds_identity}");
                assert!(!forget_applies(row_tier(&frozen), true), "{was}: frozen yours is offered Forget");
            }
        }
        let frozen_row = super::RowFacts { frozen_by_owner: true, fleet: true, ..Default::default() };
        let (verdict, detail) = super::row_verdict(&frozen_row, 100);
        assert_eq!(verdict.map(|v| v.word), Standing::Frozen.word());
        assert_eq!(detail, "by your owner");
        // One of the owner's devices in good standing is never offered Forget:
        // forgetting it would be removing it.
        assert!(!forget_applies(DeviceTier::Fleet, true));
        assert!(forget_applies(DeviceTier::External, true) && forget_applies(DeviceTier::Paired, true));
    }

    /// The text list: a removed device sits under REMOVED, which says it
    /// reaches nothing; no EXTERNAL or PAIRED section appears for it.
    #[test]
    fn the_text_list_files_a_removed_device_under_removed() {
        let row = |name: &str, tier| DeviceEntry {
            name: name.into(),
            key: None,
            tier,
            online: Some(false),
            route: None,
            verdict: None,
            detail: String::new(),
            countdown: String::new(),
            last_seen: None,
        };
        let text = crate::ui::strip_ansi(&crate::fleet_ui::devices::render_devices(
            &[row("studio", DeviceTier::Fleet), row("win-test", DeviceTier::Removed)],
            0,
        ));
        assert!(text.contains("REMOVED") && text.contains("can no longer reach anything"), "{text}");
        assert!(!text.contains("EXTERNAL") && !text.contains("PAIRED") && !text.contains("other people"), "{text}");
        let removed_at = text.find("REMOVED").unwrap();
        assert!(text.find("win-test").unwrap() > removed_at, "{text}");
    }
}

#[cfg(test)]
mod person_tier_tests {
    use super::{list_tier, tier_for};
    use crate::fleet_ui::devices::DeviceTier;

    /// Launch matrix: a person admitted by `add --for person` holds an
    /// owner-signed certificate exactly like a device, and `devices` filed them
    /// under FLEET, "your devices". The invited kind decides.
    #[test]
    fn a_person_invited_by_the_owner_is_external_not_fleet() {
        let owner = [7u8; 32];
        let cert = crate::identity::DeviceCert { device_pub: [1u8; 32], user_pub: owner, expires: u64::MAX, issued: 0, sig: [0u8; 64] };
        assert_eq!(tier_for(Some(&cert), true, false), DeviceTier::Fleet);
        assert_eq!(tier_for(Some(&cert), true, true), DeviceTier::External);
        assert_eq!(tier_for(None, true, true), DeviceTier::NeedsReview);
        // No identity here: whatever the peer holds, the list says paired.
        assert_eq!(list_tier(Some(&cert), false, false, false), DeviceTier::Paired);
        assert_eq!(list_tier(None, false, false, false), DeviceTier::NeedsReview);
        assert_eq!(list_tier(Some(&cert), true, true, false), DeviceTier::Fleet);
    }

    /// A certificate the owner signed does not file a device under FLEET: the
    /// access store's enrolment does (a device the store never enrolled is not
    /// one of "your devices", whoever certified it).
    #[test]
    fn a_certificate_naming_the_owner_does_not_file_a_device_under_fleet() {
        let owner = [7u8; 32];
        let cert = crate::identity::DeviceCert { device_pub: [1u8; 32], user_pub: owner, expires: u64::MAX, issued: 0, sig: [0u8; 64] };
        assert_eq!(tier_for(Some(&cert), false, false), DeviceTier::External);
        assert_eq!(list_tier(Some(&cert), true, false, false), DeviceTier::External);
        assert_eq!(list_tier(Some(&cert), true, true, true), DeviceTier::External);
    }

    /// A member that holds no owner identity of its own (it joined with a
    /// group key) lists the owner's device FLEET when its store holds that
    /// device's Enrol; a legacy invitation-file record (an owner certificate,
    /// no Enrol) is never FLEET on the owner's own list.
    #[test]
    fn a_key_joined_member_lists_the_owners_enrolled_device_as_fleet() {
        let owner = [7u8; 32];
        let cert = crate::identity::DeviceCert { device_pub: [1u8; 32], user_pub: owner, expires: u64::MAX, issued: 0, sig: [0u8; 64] };
        assert_eq!(list_tier(Some(&cert), false, true, false), DeviceTier::Fleet);
        // A device a code ceremony enrolled: no certificate in its record.
        assert_eq!(list_tier(None, true, true, false), DeviceTier::Fleet);
        assert_eq!(list_tier(None, true, false, false), DeviceTier::NeedsReview);
        assert_ne!(list_tier(Some(&cert), true, false, false), DeviceTier::Fleet);
    }
}
