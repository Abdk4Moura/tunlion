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
use crate::warm_device_names;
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

/// Read the device cert (if any) for a named device.
/// The certificate STORED for `name`, valid or not.
///
/// #266: this deliberately does NOT check expiry, and most of its callers want
/// exactly that, because they are asking "is there a record" or are about to run
/// their own `verify`. The name does not say so, which is the trap: a gate
/// written as `device_cert_for(..).is_none()` closes when the first certificate
/// is stored and never reopens when that certificate dies. Use
/// [`device_cert_valid_for`] for any decision that should reopen on expiry.
pub(crate) fn device_cert_for(name: &str) -> Option<identity::DeviceCert> {
    if let Some(record) = crate::listing_snapshot::record(name) {
        return record.and_then(|d| identity::DeviceCert::from_json(&d["deviceCert"]));
    }
    crate::devices_store::store().device_cert_for(name)
}

/// The certificate stored for `name` IF it is still valid right now.
///
/// #266: the expiry-aware half of [`device_cert_for`]. A gate meaning "do we
/// already have a usable identity for this device" must ask this one, or an
/// expired certificate wedges the record: unusable everywhere that verifies,
/// still present to anything that only checks existence, with `devices forget`
/// as the sole exit.
pub(crate) fn device_cert_valid_for(name: &str) -> Option<identity::DeviceCert> {
    crate::devices_store::store().device_cert_valid_for(name)
}

/// Is `name` a device we hold an INDEX entry for but no pair secret?
///
/// That is exactly a fleet sibling: recorded so `tunlion devices` can show the
/// fleet, deliberately without a secret so it never becomes a dial target. The
/// distinction matters for error copy, because such a name is simultaneously
/// "listed" and "not reachable by this verb".
/// Does a device record exist at all, secret or not?
///
/// `devices_load()` filter-maps on `secret`, so every check written against it
/// silently means "devices I can DIAL", not "devices I know". A fleet sibling is
/// indexed without a secret, so those checks answer "no device named X" while
/// `tunlion devices` is listing X on the next line. For `revoke` that is worse
/// than confusing: a device you can SEE but cannot revoke.
pub(crate) fn device_record_exists(name: &str) -> bool {
    crate::devices_store::store().device_record_exists(name)
}

pub(crate) fn device_name_for_pub(device_pub: &[u8; 32]) -> Option<String> {
    crate::devices_store::store().device_name_for_pub(device_pub)
}

/// Is this device record revoked (the certificate marker, or a durable device
/// revoke)? The one test `devices`, `send` and `forget` share. Pure.
pub(crate) fn record_is_revoked(record: &Value) -> bool {
    filament_peerloop::recv::store::record_is_revoked(record)
}

/// Is the stored record named `name` revoked? False when there is no record.
pub(crate) fn device_record_revoked(name: &str) -> bool {
    crate::devices_store::store().device_record_revoked(name)
}

pub(crate) fn device_cert_revoked(device_pub: &[u8; 32]) -> bool {
    // The store checks the separate revoked-key list first, then the record,
    // and fails closed on damage. One implementation, in the library.
    crate::devices_store::store().device_cert_revoked(device_pub)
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

/// Read the `lastSeen` timestamp and overlay addresses for a known device.
pub(crate) fn devices_info(name: &str) -> Option<(u64, Option<String>, Option<String>)> {
    if let Some(record) = crate::listing_snapshot::record(name) {
        let d = record?;
        let v6 = d["overlayV6"].as_str().map(str::to_string);
        let v4 = d["overlayV4"].as_str().map(str::to_string);
        return Some((d["lastSeen"].as_u64().unwrap_or(0), v6, v4));
    }
    crate::devices_store::store().devices_info(name)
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
/// What a roster row says about a sibling. A roster entry under THIS
/// device's own name but another key is this device before a reset: the owner
/// still lists the old key until it forgets it. It was shown as an ordinary
/// sibling ("p9-b  known via owner") on p9-b itself. Pure.
/// Is this roster entry already a row from the local store? By device KEY (a
/// renamed record is the same device), then by name, case-insensitively as the
/// store compares names. Reads RAW records. Pure.
pub(crate) fn roster_entry_listed(records: &[Value], petname: &str, device_pub_hex: Option<&str>) -> bool {
    records.iter().any(|r| {
        device_pub_hex.is_some_and(|k| {
            crate::identity::DeviceCert::from_json(&r["deviceCert"])
                .is_some_and(|c| hex::encode(c.device_pub).eq_ignore_ascii_case(k))
        }) || r["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(petname))
    })
}

#[cfg(test)]
mod presence_tests {
    use super::{presence, PRESENCE_FRESH_SECS};
    use std::collections::HashSet;

    const NOW: u64 = 1_800_000_000;

    fn set(names: &[&str]) -> HashSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_link_whose_peer_is_there_is_online_whatever_the_stamp() {
        assert_eq!(presence(Some(&set(&["mac"])), &set(&[]), "mac", 0, NOW), Some(true));
    }

    /// Names match exactly, as stored: no case folding.
    #[test]
    fn names_match_exactly() {
        assert_eq!(presence(Some(&set(&["Mac"])), &set(&[]), "mac", 0, NOW), Some(false));
        assert_eq!(presence(Some(&set(&[])), &set(&["Mac"]), "mac", NOW - 2, NOW), Some(true));
    }

    /// A frozen or powered-off peer on direct QUIC keeps its link "alive"
    /// until the idle timeout and the daemon stamps it meanwhile. The failed
    /// ping wins over the fresh stamp.
    #[test]
    fn a_daemon_link_that_failed_its_ping_is_offline_even_with_a_fresh_stamp() {
        assert_eq!(presence(Some(&set(&[])), &set(&["mac"]), "mac", NOW - 1, NOW), Some(false));
        assert_eq!(presence(Some(&set(&[])), &set(&["mac"]), "mac", NOW, NOW), Some(false));
    }

    /// No daemon link at all: a command process here (`tunlion shell dvps` on
    /// the Mac, whose daemon has no link to dvps) stamps the device it holds
    /// a link to. It was "seen 43m ago" while the owner typed into it.
    #[test]
    fn with_no_daemon_link_a_fresh_stamp_is_online() {
        assert_eq!(presence(Some(&set(&[])), &set(&[]), "dvps", NOW - 3, NOW), Some(true));
        assert_eq!(presence(Some(&set(&[])), &set(&[]), "dvps", NOW - PRESENCE_FRESH_SECS, NOW), Some(true));
    }

    #[test]
    fn a_device_seen_before_the_window_is_offline() {
        assert_eq!(presence(Some(&set(&[])), &set(&[]), "mac", NOW - PRESENCE_FRESH_SECS - 1, NOW), Some(false));
        assert_eq!(presence(Some(&set(&["other"])), &set(&[]), "mac", 0, NOW), Some(false));
    }

    /// A wall clock that stepped back leaves stamps in the future; they do
    /// not count as fresh beyond a few seconds of slack.
    #[test]
    fn a_stamp_from_the_future_is_not_fresh() {
        assert_eq!(presence(Some(&set(&[])), &set(&[]), "mac", NOW + 3600, NOW), Some(false));
        assert_eq!(presence(Some(&set(&[])), &set(&[]), "mac", NOW + 3, NOW), Some(true));
        assert_eq!(presence(None, &set(&[]), "mac", NOW + 3600, NOW), None);
    }

    /// #217: no daemon answer is not "offline". A fresh stamp (a command
    /// process's own link) still says online.
    #[test]
    fn with_no_daemon_only_a_fresh_stamp_says_anything() {
        assert_eq!(presence(None, &set(&[]), "mac", NOW - 600, NOW), None);
        assert_eq!(presence(None, &set(&[]), "mac", 0, NOW), None);
        assert_eq!(presence(None, &set(&[]), "mac", NOW - 2, NOW), Some(true));
    }
}

#[cfg(test)]
mod roster_dedupe_tests {
    use super::roster_entry_listed;
    use serde_json::json;

    /// Eval item 7: a fleet sibling indexed WITHOUT a secret was listed twice,
    /// once from the store and once from the roster.
    #[test]
    fn a_secretless_fleet_record_hides_its_roster_twin() {
        let recs = vec![json!({"name": "u2-a", "caps": []})]; // no secret, as fleet-hello indexes it
        assert!(roster_entry_listed(&recs, "u2-a", Some(&"cd".repeat(32))));
        assert!(roster_entry_listed(&recs, "U2-A", None));
        assert!(!roster_entry_listed(&recs, "u2-b", Some(&"cd".repeat(32))));
    }
}

pub(crate) fn roster_row_label(petname: &str, my_name: &str) -> &'static str {
    if !my_name.is_empty() && petname.eq_ignore_ascii_case(my_name) {
        "a previous identity of this device (the owner can forget it)"
    } else {
        "known via owner"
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
    let overlay_pub = crate::overlay::overlay_pubkey_bytes().ok()?;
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
        return (v("removed", ui::Tone::Err, true), "by your owner".to_string());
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
/// A record the owner invited as a PERSON (`add --for person`) holds an
/// owner-signed certificate like a device's, and is still someone else's: it
/// files as EXTERNAL, never as one of the owner's devices.
pub(crate) fn tier_for(
    cert: Option<&identity::DeviceCert>,
    same_owner: Option<&[u8; 32]>,
    invited_as_person: bool,
) -> fleet_ui::devices::DeviceTier {
    match cert {
        None => fleet_ui::devices::DeviceTier::NeedsReview,
        Some(_) if invited_as_person => fleet_ui::devices::DeviceTier::External,
        Some(cert) if same_owner == Some(&cert.user_pub) => fleet_ui::devices::DeviceTier::Fleet,
        Some(_) => fleet_ui::devices::DeviceTier::External,
    }
}

/// The tier the `devices` LIST shows. A device with no identity of its own
/// (paired by code, never joined anyone) has nobody to call "other people",
/// so a peer that holds an identity is simply paired there.
/// Pure.
pub(crate) fn list_tier(
    cert: Option<&identity::DeviceCert>,
    same_owner: Option<&[u8; 32]>,
    invited_as_person: bool,
) -> fleet_ui::devices::DeviceTier {
    // The peer holds an identity (someone's device) and this one holds none:
    // "other people, deny-by-default" was the label, for the owner that paired
    // it. An uncertified peer keeps NEEDS REVIEW and its one-line fix.
    if same_owner.is_none() && cert.is_some() && !invited_as_person {
        return fleet_ui::devices::DeviceTier::Paired;
    }
    tier_for(cert, same_owner, invited_as_person)
}

/// How recently a device must have been seen to count as online when the
/// daemon holds no link to it. A command process (`shell`, `exec`, ...) on
/// this device stamps the device it holds its own link to every 10 s
/// (`l2::note_presence`), so such a device is never more than one stamp old.
pub(crate) const PRESENCE_FRESH_SECS: u64 = 25;

/// How far a stamp may sit in the future and still count: a wall clock that
/// stepped back must not make every stamp fresh.
const PRESENCE_CLOCK_SLACK_SECS: u64 = 5;

/// Is `name` online? The one rule every surface uses (`devices`, its
/// `--json`, the window and the tray through `requests --json`, the ladder
/// picker). Pure.
///
/// - Online when the daemon holds a link to it whose peer is there now
///   (`here`: its daemon link answered a liveness ping, or the link reaches
///   one of its command processes, such as the owner's `tunlion shell` from
///   a laptop whose own daemon has no link here).
/// - Offline when the daemon's link to it did not answer (`silent`), whatever
///   `lastSeen` says: a frozen or powered-off peer keeps a direct link
///   "alive" until the QUIC idle timeout, and is stamped meanwhile.
/// - With no daemon link either way: online when a process here saw it within
///   [`PRESENCE_FRESH_SECS`] (a command process's own link), else offline
///   when the daemon answered, else unknown (`None`, #217).
pub(crate) fn presence(
    here: Option<&std::collections::HashSet<String>>,
    silent: &std::collections::HashSet<String>,
    name: &str,
    last_seen: u64,
    now: u64,
) -> Option<bool> {
    if here.is_some_and(|h| h.contains(name)) {
        return Some(true);
    }
    if silent.contains(name) {
        return Some(false);
    }
    let fresh = last_seen > 0
        && last_seen <= now + PRESENCE_CLOCK_SLACK_SECS
        && now.saturating_sub(last_seen) <= PRESENCE_FRESH_SECS;
    match here {
        Some(_) => Some(fresh),
        None => fresh.then_some(true),
    }
}

pub(crate) fn device_entries(warm: Option<&Value>) -> Vec<fleet_ui::devices::DeviceEntry> {
    let warm_names = warm_device_names(warm);
    let silent = crate::dispatch::silent_names(warm);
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
    let access_store = filament_peerloop::access_store::PersistentAccessStore::has_files(&config_dir)
        .then(|| filament_peerloop::access_store::PersistentAccessStore::open(&config_dir).ok())
        .flatten();
    let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
    let records: Vec<Value> = crate::listing_snapshot::device_records();
    // The roster closure below is `move`; it dedupes against these.
    let known = records.clone();
    // The first record under each name (what a by-name lookup finds), and
    // the names any record of which is revoked: one pass, not a scan of
    // every record for every row.
    let mut first: std::collections::HashMap<&str, &Value> = std::collections::HashMap::new();
    let mut revoked_names: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for r in &records {
        if let Some(n) = r["name"].as_str() {
            first.entry(n).or_insert(r);
            if record_is_revoked(r) {
                revoked_names.insert(n);
            }
        }
    }

    // Iterate the RAW records, not devices_load(): that helper requires a pair
    // secret, and a fleet sibling is indexed without one, so listing through it
    // would hide exactly the devices this surface exists to show.
    records
        .iter()
        .filter_map(|r| r["name"].as_str().map(str::to_string))
        .map(|name| {
            let cert = device_cert_for(&name);
            let record = first.get(name.as_str()).copied();
            let invited_as_person = record.is_some_and(|r| r["invitedAs"].as_str() == Some("person"));
            let ephemeral = record.is_some_and(filament_peerloop::recv::store::record_is_ephemeral);
            let owner_enrolled = cert.as_ref().is_some_and(|c| {
                access_store.as_ref().is_some_and(|ps| {
                    filament_peerloop::access_store::is_owner_enrolled(
                        ps.store(),
                        self_dev.as_ref(),
                        ps.local_state(),
                        &c.device_pub,
                        now,
                    )
                })
            });
            let tier = if ephemeral && cert.is_some() {
                fleet_ui::devices::DeviceTier::Ephemeral
            } else if owner_enrolled && !invited_as_person {
                fleet_ui::devices::DeviceTier::Fleet
            } else {
                list_tier(cert.as_ref(), same_owner.as_ref(), invited_as_person)
            };
            let (last_seen, _, _) = devices_info(&name).unwrap_or((0, None, None));
            let online = presence(warm.map(|_| &warm_names), &silent, &name, last_seen, now);
            let last_seen = (last_seen > 0).then(|| {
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
            });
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
            // grant about this device. The owner's roster dropping it is a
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
                removed_by_owner: sibling_pub.is_some_and(|p| crate::devices_store::store().device_cert_revoked(&p)),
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
            fleet_ui::devices::DeviceEntry {
                name: name.clone(),
                tier,
                // #217: offline is said only when the warm-link reply is
                // present. On a platform with no control channel (or no daemon)
                // `warm` is None and the row omits the status instead of
                // rendering "offline" for every device always (`presence`).
                online,
                route: crate::warm_device_route(warm, &name),
                verdict,
                detail,
                countdown,
                last_seen,
            }
        })
        .collect::<Vec<_>>()
        .into_iter()
        .chain(
            crate::roster::stored_roster()
                .and_then(|r| r["devices"].as_array().cloned())
                .map(|arr| {
                    let self_pub = crate::overlay::overlay_pubkey_bytes().ok();
                    let my_name = crate::display_name();
                    arr.into_iter()
                        .filter_map(move |d| {
                            let name = d["petname"].as_str()?.to_string();
                            // Skip a sibling that is ALREADY a row from the local store.
                            // Against the RAW records: a fleet sibling is indexed
                            // without a secret, so the old `devices_load()` check
                            // missed it and the same device was listed twice
                            // ("[fleet] u2-a" and "[mesh] u2-a known via owner").
                            if roster_entry_listed(&known, &name, d["device_pub"].as_str()) {
                                return None;
                            }
                            // Skip MYSELF: the roster lists the owner's devices, and on a
                            // spoke that includes this device's own key, which must never
                            // render as its own sibling.
                            if let (Some(self_pub), Some(hex_pub)) =
                                (self_pub.as_ref(), d["device_pub"].as_str())
                            {
                                if let Ok(decoded) = hex::decode(hex_pub) {
                                    if decoded.as_slice() == self_pub {
                                        return None;
                                    }
                                }
                            }
                            let detail = roster_row_label(&name, &my_name).to_string();
                            Some(fleet_ui::devices::DeviceEntry {
                                verdict: None,
                                name,
                                tier: fleet_ui::devices::DeviceTier::MeshRoster,
                                online: None, // unknown liveness (#217), never idle/offline
                                route: None,
                                detail,
                                countdown: String::new(),
                                last_seen: None,
                            })
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default(),
        )
        .chain(enrolled_entries(&records, warm, &warm_names, &silent, now))
        .collect()
}

/// Rows for the owner's devices known only by their signed `Enrol` here (no
/// record, not on the roster): a key-joined device the owner approved as one
/// of his devices, on every device of the mesh, and the owner's devices on
/// that device. Shown by its label (the name its link gives, else its short
/// key; never its key name), filed under FLEET; liveness and route are read
/// by its key name.
fn enrolled_entries(
    records: &[Value],
    warm: Option<&Value>,
    warm_names: &std::collections::HashSet<String>,
    silent: &std::collections::HashSet<String>,
    now: u64,
) -> Vec<fleet_ui::devices::DeviceEntry> {
    let roster_pubs: Vec<String> = crate::roster::stored_roster()
        .and_then(|r| r["devices"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|d| d["device_pub"].as_str().map(str::to_string))
        .collect();
    let enrolled = crate::device_names::enrolled_members_here();
    let unlisted = crate::device_names::enrolled_unlisted(&enrolled, records, &roster_pubs);
    let labels = if unlisted.is_empty() { Default::default() } else { crate::dispatch::devices_view::member_labels_here(warm) };
    unlisted
        .into_iter()
        .map(|d| {
            let device = crate::dispatch::devices_view::DeviceRef::resolve(&d, &labels);
            let online = presence(warm.map(|_| warm_names), silent, &device.key_name, 0, now);
            fleet_ui::devices::DeviceEntry {
                verdict: None,
                name: device.label.clone(),
                tier: fleet_ui::devices::DeviceTier::Fleet,
                online,
                route: crate::warm_device_route(warm, &device.key_name),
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
mod roster_row_label_tests {
    use super::roster_row_label;

    #[test]
    fn this_devices_old_key_is_named_as_such() {
        assert!(roster_row_label("p9-b", "p9-b").contains("previous identity of this device"));
        assert!(roster_row_label("P9-B", "p9-b").contains("previous identity"));
        assert_eq!(roster_row_label("alpha", "p9-b"), "known via owner");
        assert_eq!(roster_row_label("alpha", ""), "known via owner");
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
        assert_eq!(tier_for(Some(&cert), Some(&owner), false), DeviceTier::Fleet);
        assert_eq!(tier_for(Some(&cert), Some(&owner), true), DeviceTier::External);
        assert_eq!(tier_for(None, Some(&owner), true), DeviceTier::NeedsReview);
        // No identity here: whatever the peer holds, the list says paired.
        assert_eq!(list_tier(Some(&cert), None, false), DeviceTier::Paired);
        assert_eq!(list_tier(None, None, false), DeviceTier::NeedsReview);
        assert_eq!(list_tier(Some(&cert), Some(&owner), false), DeviceTier::Fleet);
    }
}
