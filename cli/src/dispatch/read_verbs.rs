//! The read verbs (`devices --json`, `addr --json`, ...) answered by ONE path.
//!
//! When a daemon runs, the caller asks it over the control socket (owner only,
//! 0600 in a 0700 directory); only when no daemon answers does the caller
//! build the answer itself. Both ends call the same [`build`], so the rows are
//! identical by construction, and no read verb opens the stores while a daemon
//! answers (the guard at the bottom).

use anyhow::{bail, Result};
use serde_json::{json, Value};

/// A query that changes nothing, as it travels the control socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReadVerb {
    Devices,
    /// This device's own address, or the named device's.
    Addr(Option<String>),
    /// The health document; its exit code travels with it.
    Status,
}

impl ReadVerb {
    pub(crate) fn wire(&self) -> Value {
        match self {
            ReadVerb::Devices => json!({ "op": "read", "verb": "devices" }),
            ReadVerb::Addr(d) => json!({ "op": "read", "verb": "addr", "device": d }),
            ReadVerb::Status => json!({ "op": "read", "verb": "status" }),
        }
    }

    /// The verb a request line names, or None for any other word: a client
    /// cannot ask the daemon to build anything not listed here.
    pub(crate) fn from_wire(v: &Value) -> Option<ReadVerb> {
        match v["verb"].as_str()? {
            "devices" => Some(ReadVerb::Devices),
            "addr" => Some(ReadVerb::Addr(v["device"].as_str().map(str::to_string))),
            "status" => Some(ReadVerb::Status),
            _ => None,
        }
    }
}

/// Build the answer from the stores in THIS process. The daemon calls it to
/// answer a socket request; a caller with no daemon calls it for itself.
pub(crate) async fn build(verb: &ReadVerb) -> Result<Value> {
    match verb {
        ReadVerb::Devices => devices().await,
        ReadVerb::Addr(device) => addr(device.as_deref()).await,
        ReadVerb::Status => {
            let (value, code) = crate::status_cmd::status_json().await;
            Ok(json!({ "document": value, "code": code }))
        }
    }
}

/// `status --json`'s document and the exit code it carries, from the one path.
pub(crate) async fn answer_status() -> Result<(Value, i32)> {
    // A daemon that runs for this config dir but does not answer its probe
    // (suspended, wedged) cannot answer the read either, and that silence is
    // what status reports: the document is built here from the same gather
    // the text status uses (exit 6), instead of waiting on the daemon's socket.
    let silent = crate::daemon_alive().is_some()
        && !matches!(crate::ctl::daemon_responds(crate::daemon_health::PROBE).await, crate::ctl::DaemonReply::Answered(()));
    let v = if silent { build(&ReadVerb::Status).await? } else { answer(&ReadVerb::Status).await? };
    Ok((v["document"].clone(), v["code"].as_i64().unwrap_or(1) as i32))
}

/// The answer to `verb`: from the running daemon when one answers (every
/// caller, whoever they are), built here only when none does.
pub(crate) async fn answer(verb: &ReadVerb) -> Result<Value> {
    match crate::ctl::try_read(verb).await {
        crate::ctl::DaemonReply::Answered(value) => Ok(value),
        // Its refusal is the answer, never a reason to read the stores
        // behind its back.
        crate::ctl::DaemonReply::Refused(why) => Err(crate::exit_codes::err(crate::exit_codes::classify_text(&why), why)),
        // Nothing runs: this process builds the answer from the stores.
        crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning) => build(verb).await,
        // It runs and gave no answer: said, not built around it.
        crate::ctl::DaemonReply::NoAnswer(why) => Err(anyhow::anyhow!("the daemon gave no answer to the read request: {why}")),
    }
}

/// How many other devices this one knows: the rows `devices` lists, counted
/// from the same builder. `status` says no number of its own. No identity or
/// nothing to list is none.
pub(crate) async fn device_count() -> usize {
    devices_listing().await.map_or(0, |v| v["data"]["devices"].as_array().map_or(0, Vec::len))
}

async fn devices() -> Result<Value> {
    devices_listing().await.ok_or_else(|| crate::identity_flow::no_identity(true))
}

/// The `devices` answer, or none when there is nothing to list and no identity.
/// Saying "no identity" is the caller's (it prints); a count asks without
/// printing.
async fn devices_listing() -> Option<Value> {
    // Every row below reads the device and access stores through this one
    // snapshot (`listing_snapshot`).
    let listing = crate::listing_snapshot::Listing::new();
    // Nothing to list and no identity: the same answer `id` gives (exit 9), not
    // an empty list with exit 0 beside a `status` that exits nonzero.
    let nothing_to_list = listing.run(|| {
        crate::identity_flow::devices_has_nothing_to_list(
            crate::identity_flow::has_identity_or_membership(),
            crate::device_entries(None).len(),
        )
    });
    if nothing_to_list {
        return None;
    }
    // ONE source of truth for "online": the same answering links and the same
    // per-row rule the human list uses. `data.l3` makes the local endpoint's
    // live state explicit.
    let arr = super::devices_json_rows_in(&listing).await;
    let l3 = crate::l3_state::current().await;
    let mut envelope = super::devices_json_envelope(arr, l3);
    // Outstanding invitations: `[]` when there are none, so a script can tell
    // "none" from "this version does not say".
    envelope["data"]["invitations"] =
        Value::Array(crate::armed::outstanding().iter().map(|o| o.to_json()).collect());
    // Set when the owner removed or froze THIS device (the same words `status`
    // says); null otherwise.
    envelope["data"]["standing"] = crate::status_cmd::standing_json();
    Some(envelope)
}

async fn addr(device: Option<&str>) -> Result<Value> {
    // The daemon's held links, read only for a named device: its row says
    // how it is reached and whether it is linked now.
    // Data only: the row says "linked" only from links the daemon listed.
    let warm = match device {
        Some(_) => crate::ctl::try_list_warm().await.answered().cloned(),
        None => None,
    };
    addr_with(device, warm.as_ref()).await
}

/// [`addr`] once the daemon's held links are known.
async fn addr_with(device: Option<&str>, warm: Option<&Value>) -> Result<Value> {
    let l3_status = crate::l3_state::current().await;
    let Some(name) = device else {
        // A look makes no key: none yet is the answer `id` gives.
        let Ok(id) = crate::overlay::load_identity() else {
            return Err(crate::identity_flow::no_identity(crate::exit_codes::json_mode()));
        };
        let my_name = crate::display_name();
        let mesh_name = crate::l3::sanitize_host(&my_name);
        return Ok(json!({
            "ok": true,
            "verb": "addr",
            "name": mesh_name,
            "overlayV6": id.addr().to_string(),
            "overlayV4": id.addr_v4().to_string(),
            "host": crate::l3::device_host(&mesh_name, crate::l3::mesh_name().as_deref()),
            // LIVE endpoint truth. `state:down` means the address above is
            // identity-only: do not dial it.
            "l3": l3_status,
        }));
    };
    let entry = crate::device_names::pairing_of(name);
    // A device is whatever the one resolver knows: a pairing record, an owner
    // Enrol, a roster entry, a join-key member, this device. Its overlay
    // address is derived from its key, so no record is needed to show it.
    let known = crate::device_names::known_devices();
    let given = crate::device_names::given_names_here();
    let key = crate::device_names::key_named(&known, &given, name);
    if entry.is_none() && key.is_none() {
        bail!("no device named '{name}', see `tunlion devices`");
    }
    let shown = key.and_then(|k| given.get(&k).cloned()).unwrap_or_else(|| name.to_string());
    // The effective caps (expiry and revocation folded in).
    let caps = crate::device_access::effective_device_caps(name);
    // Which v4 address the device holds is the daemon's decision, read
    // from the same ledger and store (`l3::v4_owner`).
    let held = tokio::task::spawn_blocking(|| {
        let me = crate::overlay::load_identity().ok().map(|id| id.pubkey());
        filament_peerloop::l3::v4_held_blocking(&crate::l3::names_cache_path(), me, &crate::l3::access_inputs())
    })
    .await
    .unwrap_or_default();
    let (stored_v6, stored_v4) = crate::device_names::addr_facts(
        key,
        crate::device_names::device_record(&crate::device_names::DeviceAddr::new(name)).map(|r| {
            let facts = filament_peerloop::recv::store::record_facts(&r);
            (facts.v6, facts.v4)
        }),
        &held,
    );
    // How it is reached and when it was last seen are what its `devices` row
    // says (the held link's route, the record's last contact), read from that
    // row by key: not a pair secret's hash (a fleet sibling has none) and not
    // a record looked up by the name asked (the resolver hands the key name).
    let rows = crate::listing_snapshot::Listing::new().run(|| super::devices_view::devices_json_rows_from(warm));
    let row = row_of(&rows, key, name);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let link = link_facts(row, now);
    Ok(json!({
        "ok": true,
        "verb": "addr",
        "name": shown,
        "channel": link.channel,
        "route": link.route,
        "online": link.online,
        "caps": caps,
        "lastSeen": link.last_seen,
        "lastSeenLabel": link.last_seen_label,
        "overlayV6": stored_v6,
        "overlayV4": stored_v4,
        "host": crate::l3::device_host(&shown, crate::l3::mesh_name().as_deref()),
        "l3": l3_status,
    }))
}

/// The `devices` row `addr` speaks for: by the device's key when the resolver
/// knows one, else by the name it was asked (a record no link proved yet).
/// Pure.
fn row_of<'a>(rows: &'a [Value], key: Option<[u8; 32]>, name: &str) -> Option<&'a Value> {
    match key {
        Some(k) => rows.iter().find(|r| r["key"].as_str() == Some(hex::encode(k).as_str())),
        None => rows.iter().find(|row| row["name"].as_str() == Some(name) || row["recordName"].as_str() == Some(name)),
    }
}

/// What `addr` says of a device's link, all read from its `devices` row.
struct LinkFacts {
    /// The held link's route in the words every surface shows ("direct",
    /// "relayed", "local network"); null with no held link.
    channel: Value,
    /// The same route as a script reads it (`lan`, `direct`, `relay`).
    route: Value,
    online: Value,
    /// Last contact (unix seconds); null when never seen.
    last_seen: Value,
    last_seen_label: String,
}

/// [`LinkFacts`] from a `devices` row (none: a device no row lists). A device
/// linked now is seen now, whatever the record's stamp. Pure.
fn link_facts(row: Option<&Value>, now: u64) -> LinkFacts {
    let field = |k: &str| row.map_or(Value::Null, |r| r[k].clone());
    let last_seen = field("lastSeen");
    let online = field("online");
    let last_seen_label = if online == Value::Bool(true) {
        "now".to_string()
    } else {
        last_seen.as_u64().filter(|&s| s > 0).map_or_else(|| "never".to_string(), |s| crate::device_view::seen_ago(s, now))
    };
    LinkFacts { channel: field("routeShown"), route: field("route"), online, last_seen, last_seen_label }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire form round-trips, and a verb that is not listed is nothing: a
    /// client cannot ask the daemon to build anything else.
    #[test]
    fn the_wire_names_exactly_the_read_verbs() {
        for v in [ReadVerb::Devices, ReadVerb::Status, ReadVerb::Addr(None), ReadVerb::Addr(Some("mac".into()))] {
            assert_eq!(ReadVerb::from_wire(&v.wire()), Some(v));
        }
        assert_eq!(ReadVerb::from_wire(&json!({ "op": "read", "verb": "remove" })), None);
        assert_eq!(ReadVerb::from_wire(&json!({ "op": "read" })), None);
        assert_eq!(ReadVerb::from_wire(&json!({ "op": "read", "verb": "status" })), Some(ReadVerb::Status));
    }

    /// A read verb asks the running daemon FIRST, before it opens any store:
    /// a caller that cannot read the daemon's files (a `reader`) must get the
    /// same rows as the owner, and two code paths building one answer drift
    /// apart. The arms of `devices --json` and `addr` call `answer` and touch
    /// no store themselves (the builder in this file does, in one place).
    #[test]
    fn a_read_verb_asks_the_daemon_before_it_opens_any_store() {
        fn arm<'a>(src: &'a str, from: &str, to: &str) -> &'a str {
            let a = src.find(from).unwrap_or_else(|| panic!("{from} not found"));
            let b = a + src[a..].find(to).unwrap_or_else(|| panic!("{to} not found"));
            &src[a..b]
        }
        let src = tunlion_source_scan::source!("../dispatch.rs");
        let status_src = tunlion_source_scan::source!("../status_cmd.rs");
        let arms = [
            ("devices --json", arm(&src, "None if json || ui_caps.json =>", "                None => {")),
            ("addr", arm(&src, "Cmd::Addr { device, v4 } =>", "Cmd::Id { action } =>")),
            ("status --json", arm(&status_src, "pub(crate) async fn status_cmd(json: bool)", "let Gathered {")),
        ];
        for (what, body) in arms {
            assert!(body.contains("read_verbs::answer"), "{what}: does not use the one read path");
            assert!(!body.contains("gather()"), "{what}: gathers the facts itself");
            for store in ["devices_load(", "known_devices(", "given_names_here(", "PersistentAccessStore", "listing_snapshot", "config_get(", "load_identity("] {
                assert!(!body.contains(store), "{what}: reads a store itself ({store}) instead of asking the daemon");
            }
        }
    }

    /// `status` says no count of its own: the number of devices is the rows
    /// `devices` lists, counted from the one builder. (Two answers to the
    /// same question: "0 known devices" beside five listed.)
    #[test]
    fn status_counts_the_rows_devices_lists() {
        let src = tunlion_source_scan::source!("../status_cmd.rs");
        let production = tunlion_source_scan::production(&src);
        let production = production.as_str();
        for second in ["known_device_count", "count_others", "known_devices("] {
            assert!(!production.contains(second), "status counts devices itself ({second})");
        }
        assert!(production.matches("read_verbs::device_count()").count() >= 2);
    }

    /// The first screen's header counts the same rows `devices` lists. It
    /// counted `devices_load().len()` (the pairing list), which says "2
    /// devices" where `devices` lists three and `status` says three.
    #[test]
    fn the_first_screen_counts_the_rows_devices_lists() {
        let src = tunlion_source_scan::source!("../dispatch.rs");
        let production = tunlion_source_scan::production(&src);
        let production = production.as_str();
        assert!(!production.contains("devices_load().len()"), "the first screen counts the pairing list itself");
        assert!(production.contains("read_verbs::device_count()"));
    }

    /// "The daemon is up" is one answer: `daemon_health::check` (pid + control
    /// socket + loop progress), which `status`, `doctor` and the tray read. The
    /// first screen and the tour said "up" and "ready" for any live pid, so a
    /// stalled daemon read "ready" there and "not responding" in `status`.
    #[test]
    fn the_first_screen_and_tour_ask_the_one_daemon_state() {
        for (what, src, start) in [
            ("first screen", tunlion_source_scan::source!("../dispatch.rs"), "let header = "),
            ("tour", tunlion_source_scan::source!("../status_cmd.rs"), "async fn tour_cmd"),
        ] {
            let body = src.split(start).nth(1).unwrap_or_else(|| panic!("{what}: {start} not found"));
            let body: String = body.lines().take(40).collect::<Vec<_>>().join("\n");
            assert!(!body.contains("daemon_alive()"), "{what} reads a bare pid as 'up'");
            assert!(body.contains("daemon_health::check().await"), "{what} does not ask daemon_health::check");
        }
    }

    /// `addr` says how a device is reached and when it was last seen from the
    /// row `devices` lists for its key, not from a copy of its own. It is
    /// asked by the key name the resolver hands verbs; it read last seen by
    /// record label (so a linked sibling said "never") and "channel" as a
    /// pair secret's hash (empty for a fleet sibling, which has none).
    #[tokio::test]
    async fn addr_says_what_the_devices_row_says_of_a_device() {
        let _guard = crate::tests::lock_test_config();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let dir = std::env::temp_dir().join(format!("tl-addr-row-{}-{now}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
        let key = [0x5au8; 32];
        let seen = now - 5;
        let record = json!([{
            "label": "build-1",
            "v": 2,
            "caps": ["transfer"],
            "deviceKey": hex::encode(key),
            "deviceCert": {
                "devicePub": hex::encode(key),
                "userPub": hex::encode([0x11u8; 32]),
                "expires": 9_999_999_999u64,
                "issued": 1u64,
                "sig": hex::encode([0u8; 64]),
            },
            "lastSeen": seen,
        }]);
        filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&record).unwrap()).unwrap();
        let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
        let a = build(&ReadVerb::Addr(Some(key_name.clone()))).await;
        let rows = crate::listing_snapshot::Listing::new().run(|| crate::dispatch::devices_json_rows_from(None));
        unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
        let _ = std::fs::remove_dir_all(&dir);
        let a = a.unwrap();
        let row = rows.iter().find(|r| r["key"] == json!(hex::encode(key))).unwrap_or_else(|| panic!("not listed: {rows:?}"));
        assert_eq!(row["lastSeen"], json!(seen), "{row}");
        assert_eq!(a["lastSeen"], row["lastSeen"], "addr {key_name}: {a}");
        assert_eq!(a["lastSeenLabel"], json!("just now"), "addr {key_name}: {a}");
        assert_eq!(a["channel"], row["routeShown"], "addr {key_name}: {a}");
    }

    /// A device with a live link: `addr` names its route in the row's words
    /// and says it is seen now, never an empty channel or "never".
    #[test]
    fn a_linked_device_says_its_route_and_is_seen_now() {
        let row = json!({ "online": true, "route": "direct", "routeShown": "direct", "lastSeen": null });
        let l = link_facts(Some(&row), 1_000);
        assert_eq!((l.channel, l.route, l.last_seen_label.as_str()), (json!("direct"), json!("direct"), "now"));
        let row = json!({ "online": false, "route": null, "routeShown": null, "lastSeen": 2_800 });
        let l = link_facts(Some(&row), 10_000);
        assert_eq!((l.channel, l.last_seen, l.last_seen_label.as_str()), (Value::Null, json!(2_800), "2h ago"));
        let l = link_facts(None, 1_000);
        assert_eq!((l.channel, l.last_seen_label.as_str()), (Value::Null, "never"));
    }

    /// One source for how a device is reached and when it was last seen: the
    /// `devices` row. `addr` reads neither a pair channel hash nor a
    /// last-seen of its own beside it.
    #[test]
    fn addr_reads_reach_and_last_seen_from_the_devices_row() {
        let src = tunlion_source_scan::source!("read_verbs.rs");
        let production = tunlion_source_scan::production(&src);
        let a = production.find("async fn addr_with(").expect("addr_with");
        let b = a + production[a..].find("\nfn row_of").expect("row_of");
        let body = &production[a..b];
        assert!(body.contains("devices_json_rows_from(warm)") && body.contains("link_facts(row, now)"), "addr builds no devices row");
        for copy in ["channel_of(", "\"lastSeen\"].as_u64", "\"lastSeen\": last_seen", "warm_route_shown("] {
            assert!(!body.contains(copy), "addr keeps a copy of its own: {copy}");
        }
        assert!(!production.contains("\"channel\": channel"), "addr says a channel of its own");
    }
}
