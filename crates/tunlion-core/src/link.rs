//! Read-only facts about one known device: the link the running engine
//! already holds to it, and what this device's stores say about its
//! addresses. Neither call dials, pings a device it holds no link to, or
//! writes anything.

use crate::{Core, CoreError, EngineState};
use filament_id::DeviceCert;
use filament_peerloop::recv::store::DeviceStore;
use serde_json::Value;

/// The link the running engine holds to a device, as `tunlion reach` reads it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum LinkProbe {
    /// A held link that answered a liveness round trip just now. `relayed`
    /// is the link's own state; `route` is the engine's route word for it.
    Link {
        relayed: bool,
        route: String,
        /// The route in the words the page shows ("local network", "direct",
        /// "relayed"), or empty when the engine named no route it knows. The
        /// phone shows this and reads no route word itself.
        route_shown: String,
        rtt_ms: Option<u64>,
    },
    /// The engine holds no link to that device, or the link did not answer.
    NoLink,
    /// This Core's engine is not running, so there is no link to read.
    NotRunning,
}

/// What this device already knows about another one. `None` is "not known
/// here", never a default.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceFacts {
    /// The overlay IPv4 address the device last announced on a link here.
    pub mesh_ipv4: Option<String>,
    /// The overlay IPv6 address the device last announced on a link here.
    pub mesh_ipv6: Option<String>,
    /// `<device>.<mesh name>`, when this device belongs to a mesh.
    pub mesh_name: Option<String>,
    /// No store here records another device's operating system, so this is
    /// `None` today.
    pub os: Option<String>,
    /// When a link here last saw the device, in unix seconds.
    pub last_seen: Option<u64>,
    /// The device's public key (hex) from its stored certificate.
    pub device_key: Option<String>,
    /// The key as the listing writes it: groups of four, the first eight characters.
    pub device_key_short: Option<String>,
    /// The named services on the device, as the core lists them
    /// (`services_view::rows`): open one as `http://<name>`.
    pub services: Vec<DeviceService>,
}

/// One named service on a device, in the core's words.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceService {
    /// The name to open it by: `http://<name>`, no port.
    pub name: String,
    /// Where it is and who may use it, in the words every client shows.
    pub said: String,
    pub port: u16,
    /// This phone may use it.
    pub usable: bool,
}

/// The named services on the device with key `key` (hex), read from the
/// access store here. Empty with no store.
fn services_of(dir: &std::path::Path, key: Option<&str>) -> Vec<DeviceService> {
    use filament_peerloop::access_store::PersistentAccessStore;
    let Some(key) = key else { return Vec::new() };
    if !PersistentAccessStore::has_files(dir) {
        return Vec::new();
    }
    let Ok(ps) = PersistentAccessStore::open_shared(dir) else { return Vec::new() };
    let Some(me) = crate::host::existing_device_key(filament_peerloop::recv::store::OverlayKey::in_dir(dir).path())
        .and_then(|k| k.public_key_bytes().ok())
    else {
        return Vec::new();
    };
    let now = filament_id::now_secs();
    let name = crate::access_rules::namer(dir, &ps, &me, now);
    let names: std::collections::BTreeMap<[u8; 32], String> = filament_peerloop::access_store::member_keys(ps.store(), Some(&me), ps.local_state(), now)
        .into_iter()
        .chain(std::iter::once(me))
        .chain(filament_peerloop::access_store::parse_device_id(key))
        .map(|k| (k, name(&k)))
        .collect();
    filament_peerloop::services_view::rows(ps.store(), ps.local_state(), &me, &names, now)
        .into_iter()
        .filter(|r| r.device_key.eq_ignore_ascii_case(key))
        .map(|r| DeviceService { name: r.name, said: r.said, port: r.port, usable: r.usable })
        .collect()
}

/// How long the engine has to answer a `Ping`: the bound `tunlion reach` puts
/// on the same request to a CLI daemon (`ctl::try_ping`).
const PING_REPLY_WAIT: std::time::Duration = std::time::Duration::from_secs(4);

impl Core {
    /// Read the link the running engine already holds to `name`. Never
    /// establishes one.
    pub fn probe(&self, name: &str) -> Result<LinkProbe, CoreError> {
        if self.engine_state()? != EngineState::Running {
            return Ok(LinkProbe::NotRunning);
        }
        self.ping_held_link(name)
    }

    /// The stored facts about the known device `name`; `None` when no device
    /// by that name is stored here. A corrupt store is an error.
    pub fn device_facts(&self, name: &str) -> Result<Option<DeviceFacts>, CoreError> {
        let store = DeviceStore::open(&self.dir);
        let Some(entry) = crate::devices::device_entries(&self.dir, &store, &self.live_links().said)?.into_iter().find(|e| {
            filament_peerloop::recv::store::record_label(&e.record) == Some(name) || e.record["recordName"].as_str() == Some(name)
        }) else {
            return Ok(None);
        };
        // The entry's own record: two records can go by one label.
        let filament_peerloop::recv::store::RecordFacts { last_seen, v6, v4 } = filament_peerloop::recv::store::record_facts(&entry.record);
        let mesh = filament_peerloop::access_store::mesh_names_in(&self.dir, filament_id::now_secs()).pop();
        let key = filament_peerloop::recv::store::record_key(&entry.record).or(entry.member_key).map(hex::encode);
        Ok(Some(DeviceFacts {
            mesh_ipv4: v4,
            mesh_ipv6: v6,
            mesh_name: mesh.map(|m| filament_peerloop::dns::device_host(name, Some(&m))),
            os: None,
            last_seen: (last_seen > 0).then_some(last_seen),
            device_key_short: key.as_ref().map(|k| k.chars().take(8).collect::<Vec<_>>().chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ")),
            services: services_of(&self.dir, key.as_deref()),
            device_key: key,
        }))
    }

    fn ping_held_link(&self, name: &str) -> Result<LinkProbe, CoreError> {
        let Some(tx) = self.control.sender() else {
            return Ok(LinkProbe::NotRunning);
        };
        let handle = self
            .runtime
            .lock()
            .ok()
            .and_then(|runtime| runtime.as_ref().map(|runtime| runtime.handle().clone()));
        let Some(handle) = handle else {
            return Ok(LinkProbe::NotRunning);
        };
        Ok(ping_through(&tx, &handle, name)?.unwrap_or(LinkProbe::NotRunning))
    }
}

/// How long `devices` waits for the engine's link snapshot: an in-process
/// read of the link table, so a slow answer means a busy loop, not a peer.
const LIVE_SNAPSHOT_WAIT: std::time::Duration = std::time::Duration::from_millis(300);

/// The devices the running engine holds a present link to, by authenticated
/// device key (hex): the engine's passive snapshot
/// (`ListWarm`), the one `tunlion devices` reads for "online". It probes no
/// peer and sends nothing. Empty when no engine runs or it does not answer
/// within [`LIVE_SNAPSHOT_WAIT`]: unknown, never offline.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LiveLinks {
    pub keys: std::collections::BTreeSet<String>,
    /// The name each linked device says of itself or proved (display only),
    /// by device key: what the CLI list reads from the same snapshot.
    pub said: std::collections::HashMap<[u8; 32], String>,
}

impl Core {
    pub(crate) fn live_links(&self) -> LiveLinks {
        let Some(tx) = self.control.sender() else { return LiveLinks::default() };
        let handle = self
            .runtime
            .lock()
            .ok()
            .and_then(|runtime| runtime.as_ref().map(|runtime| runtime.handle().clone()));
        let Some(handle) = handle else { return LiveLinks::default() };
        list_warm_through(&tx, &handle).map(|line| live_links_from_reply(&line)).unwrap_or_default()
    }
}

/// Hand the engine loop on `tx` one request of `kind` and read the first line
/// of its reply, waiting at most `wait`. `None` when the loop is gone (the
/// request could not be handed over); `Some(None)` when it took the request
/// and did not answer in time. The channel is made, handed over and read on
/// `handle`, the runtime the loop runs on; this thread only waits for the
/// outcome, which that task always sends (it bounds itself by `wait`) unless
/// the runtime drops it, which ends this wait too.
pub(crate) fn ask_engine(
    tx: &tokio::sync::mpsc::UnboundedSender<filament_peerloop::control::Req>,
    handle: &tokio::runtime::Handle,
    kind: filament_peerloop::control::ReqKind,
    wait: std::time::Duration,
    max: usize,
) -> Result<Option<Option<String>>, CoreError> {
    use filament_peerloop::control::{ControlStream, Req};
    let tx = tx.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    handle.spawn(async move {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt};
        let (mine, theirs) = match ControlStream::pair().await {
            Ok(pair) => pair,
            Err(e) => {
                let _ = done_tx.send(Err(e));
                return;
            }
        };
        if tx.send(Req { kind, sock: theirs }).is_err() {
            let _ = done_tx.send(Ok(None));
            return;
        }
        let mut line = String::new();
        let mut rd = tokio::io::BufReader::new(mine.take(max as u64));
        let read = tokio::time::timeout(wait, rd.read_line(&mut line)).await;
        let _ = done_tx.send(Ok(Some(match read {
            Ok(Ok(n)) if n > 0 => Some(line),
            _ => None,
        })));
    });
    match done_rx.recv() {
        Ok(outcome) => outcome.map_err(crate::io_err),
        Err(_) => Ok(Some(None)),
    }
}

impl crate::Core {
    /// The running engine's one-line reply to `kind`; `None` when it is off or silent.
    pub(crate) fn engine_line(&self, kind: filament_peerloop::control::ReqKind) -> Option<String> {
        let tx = self.control.sender()?;
        let handle = self.runtime.lock().ok()?.as_ref().map(|r| r.handle().clone())?;
        ask_engine(&tx, &handle, kind, LIVE_SNAPSHOT_WAIT, 1 << 20).ok().flatten().flatten()
    }
}

fn list_warm_through(
    tx: &tokio::sync::mpsc::UnboundedSender<filament_peerloop::control::Req>,
    handle: &tokio::runtime::Handle,
) -> Option<String> {
    ask_engine(tx, handle, filament_peerloop::control::ReqKind::ListWarm, LIVE_SNAPSHOT_WAIT, 1 << 20).ok().flatten().flatten()
}

/// The engine's `ListWarm` reply as the keys and names it lists. Pure.
pub(crate) fn live_links_from_reply(line: &str) -> LiveLinks {
    let Ok(v) = serde_json::from_str::<Value>(line) else { return LiveLinks::default() };
    // The one reader of the reply (`WarmView`): a link is a device's by its
    // key, never by a name.
    let view = filament_peerloop::warm_view::WarmView::parse(&v);
    let mut said = std::collections::HashMap::new();
    for key in view.keys() {
        // The same name the CLI list shows for a join-key member: the name the
        // link proved unless it is only the key's name, else what it said.
        if let Some((name, told)) = view.names_of(key) {
            let named = Some(name).filter(|n| !n.is_empty() && !filament_peerloop::device_ref::DeviceRef::is_key_name(n));
            if let Some(n) = named.or(told) {
                said.insert(*key, n.to_string());
            }
        }
    }
    LiveLinks { keys: view.keys().map(hex::encode).collect(), said }
}

/// Hand the engine loop on `tx` one `Ping` for `name` and read its one-line
/// reply. `None` when the loop is gone. The engine's half of the socket is
/// registered on `handle`, the runtime the loop runs on.
fn ping_through(
    tx: &tokio::sync::mpsc::UnboundedSender<filament_peerloop::control::Req>,
    handle: &tokio::runtime::Handle,
    name: &str,
) -> Result<Option<LinkProbe>, CoreError> {
    use filament_peerloop::control::ReqKind;
    let Some(reply) = ask_engine(tx, handle, ReqKind::Ping { peer: name.to_string() }, PING_REPLY_WAIT, 4096)? else {
        return Ok(None);
    };
    // No answer in time is no confirmed link, as `tunlion reach` reads it.
    Ok(Some(match reply {
        Some(line) => link_probe_from_reply(&line),
        None => LinkProbe::NoLink,
    }))
}

/// The engine's `Ping` reply as a `LinkProbe`: `ok: true` is a held link that
/// answered, anything else (`no warm link`, a silent link) is none. Pure.
fn link_probe_from_reply(line: &str) -> LinkProbe {
    let Ok(v) = serde_json::from_str::<Value>(line) else {
        return LinkProbe::NoLink;
    };
    if v["ok"].as_bool() != Some(true) {
        return LinkProbe::NoLink;
    }
    let r = filament_peerloop::daemon_ctl::warm_reach(&v);
    let kind = filament_peerloop::route_kind::RouteKind::parse(&r.route);
    LinkProbe::Link {
        relayed: r.relayed,
        // The kind (`lan`, `direct`, `relay`), read once by the daemon's rule;
        // a label it does not know is `unknown`, never a guess.
        route: kind.map_or("unknown", |k| k.word()).to_string(),
        route_shown: kind.map_or("", |k| k.shown()).to_string(),
        rtt_ms: r.rtt_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_core_whose_engine_is_not_started_has_no_link_to_read() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        assert_eq!(core.probe("beta").unwrap(), LinkProbe::NotRunning);
        assert_eq!(core.status().unwrap().engine, EngineState::NotLinked);
    }

    #[test]
    fn a_link_snapshot_reads_keys_and_nothing_else() {
        let key = hex::encode([0xab; 32]);
        let line = format!(r#"{{"ok":true,"links":[{{"name":"dovm","warm":true,"key":"{}"}},{{"name":"nas","warm":true,"key":null}}]}}"#, key.to_uppercase());
        let live = live_links_from_reply(&line);
        assert!(live.keys.contains(&key));
        assert_eq!(live.keys.len(), 1, "a link with no key is no device's");
        // The said-name map: the proved name unless it is a key name, else what
        // the device said, keyed by the full device key.
        let k = |b: u8| hex::encode([b; 32]);
        let line = json!({"ok": true, "links": [
            {"name": "runner", "key": k(1)},
            {"name": "0101010101010101010101", "said": "ci-7", "key": k(2)},
            {"name": "", "key": k(3)},
        ]}).to_string();
        let said = live_links_from_reply(&line).said;
        assert_eq!(said.get(&[1u8; 32]).map(String::as_str), Some("runner"));
        assert_eq!(said.get(&[2u8; 32]).map(String::as_str), Some("ci-7"));
        assert_eq!(said.get(&[3u8; 32]), None);
        assert_eq!(live_links_from_reply(r#"{"ok":false,"error":"x"}"#), LiveLinks::default());
        assert_eq!(live_links_from_reply("not json"), LiveLinks::default());
    }

    #[test]
    fn a_ping_reply_reads_as_the_cli_reads_it() {
        let direct = json!({"ok": true, "warm": true, "direct": true, "route": "direct-quic", "rtt_ms": 12, "path": null});
        // The route reaches the phone as its kind, read once by the daemon's rule.
        assert_eq!(
            link_probe_from_reply(&direct.to_string()),
            LinkProbe::Link { relayed: false, route: "direct".into(), route_shown: "direct".into(), rtt_ms: Some(12) }
        );
        let punched = json!({"ok": true, "direct": true, "route": "holepunched", "rtt_ms": 20});
        assert_eq!(
            link_probe_from_reply(&punched.to_string()),
            LinkProbe::Link { relayed: false, route: "direct".into(), route_shown: "direct".into(), rtt_ms: Some(20) },
            "a hole-punched link is direct, as on every other surface"
        );
        let relay = json!({"ok": true, "direct": false, "route": "relay", "rtt_ms": null});
        assert_eq!(
            link_probe_from_reply(&relay.to_string()),
            LinkProbe::Link { relayed: true, route: "relay".into(), route_shown: "relayed".into(), rtt_ms: None }
        );
        // The ICE pair says relayed even when the label does not.
        let flagged = json!({"ok": true, "route": "unknown", "rtt_ms": 40, "path": {"relay": true}});
        assert_eq!(
            link_probe_from_reply(&flagged.to_string()),
            LinkProbe::Link { relayed: true, route: "unknown".into(), route_shown: String::new(), rtt_ms: Some(40) }
        );
        for miss in [
            json!({"ok": false, "err": "no warm link"}).to_string(),
            json!({"ok": false, "err": "warm link did not answer"}).to_string(),
            "not json".to_string(),
        ] {
            assert_eq!(link_probe_from_reply(&miss), LinkProbe::NoLink, "{miss}");
        }
    }

    /// The seam end to end: the Core's slot is handed the loop's sender by
    /// `serve_control`, a `Ping` arrives on the loop's receiver with a socket,
    /// and the loop's one-line reply comes back as a `LinkProbe`.
    #[test]
    fn a_ping_through_the_served_control_channel_reads_the_reply() {
        use filament_peerloop::control::ReqKind;
        use filament_peerloop::host::HostServices;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().to_path_buf();
        let slot = crate::host::ControlSlot::default();
        assert!(slot.sender().is_none(), "nothing is served before an engine");
        let host = crate::host::CoreHost::new(
            dir.clone(),
            DeviceStore::open(&dir),
            crate::host::CoreSettings::default(),
            filament_peerloop::recv::store::OverlayKey::in_dir(&dir),
        )
        .with_control(slot.clone());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        runtime
            .block_on(host.serve_control(tx, Some(ready_tx)))
            .expect("a Core host with a slot serves its control channel");
        runtime.block_on(ready_rx).expect("served is announced as ready");

        let peer = runtime.spawn(async move {
            let req = rx.recv().await.expect("one request");
            let ReqKind::Ping { peer } = req.kind.clone() else {
                panic!("only a Ping is sent");
            };
            req.reply(&json!({
                "ok": true, "warm": true, "direct": true, "route": "lan",
                "remote_addr": "192.0.2.7:4000", "rtt_ms": 3, "path": null
            }))
            .await;
            peer
        });
        let tx = slot.sender().expect("the loop's sender is held");
        let probe = ping_through(&tx, runtime.handle(), "beta").unwrap();
        assert_eq!(
            probe,
            Some(LinkProbe::Link { relayed: false, route: "lan".into(), route_shown: "local network".into(), rtt_ms: Some(3) })
        );
        assert_eq!(runtime.block_on(peer).unwrap(), "beta");

        // The loop has ended: its receiver is gone, so nothing is served.
        assert!(slot.sender().is_none(), "a closed channel is not a running engine");
        drop(tx);
    }

    #[test]
    fn device_facts_are_what_the_store_holds_and_nothing_more() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let cert = DeviceCert {
            device_pub: [9; 32],
            user_pub: [8; 32],
            expires: filament_id::now_secs() + 10_000,
            issued: 0,
            sig: [0; 64],
        };
        filament_peerloop::recv::store::write_devices_json(&root.path(), json!([
                {
                    "name": "beta",
                    "secret": "s".repeat(64),
                    "deviceCert": cert.to_json(),
                    "lastSeen": 1_700_000_000u64,
                    "overlayV6": "fdf1:1af7:c30d::1",
                    "overlayV4": "198.18.0.9",
                },
                {"name": "gamma", "secret": "t".repeat(64)},
            ])
            .to_string())
        .unwrap();

        assert_eq!(
            core.device_facts("beta").unwrap(),
            Some(DeviceFacts {
                mesh_ipv4: Some("198.18.0.9".into()),
                mesh_ipv6: Some("fdf1:1af7:c30d::1".into()),
                // No access store here: no mesh, so no mesh name.
                mesh_name: None,
                os: None,
                last_seen: Some(1_700_000_000),
                device_key: Some(hex::encode([9u8; 32])),
                device_key_short: Some("0909 0909".into()),
                services: vec![],
            })
        );
        // A paired device that never announced an address and has no
        // certificate: every fact is unknown, not a default.
        assert_eq!(
            core.device_facts("gamma").unwrap(),
            Some(DeviceFacts {
                mesh_ipv4: None,
                mesh_ipv6: None,
                mesh_name: None,
                os: None,
                last_seen: None,
                device_key: None,
                device_key_short: None,
                services: vec![],
            })
        );
        assert_eq!(core.device_facts("ghost").unwrap(), None);
    }
}
