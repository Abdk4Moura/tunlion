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
}

/// How long the engine has to answer a `Ping`: the bound `tunlion reach` puts
/// on the same request to a CLI daemon (`ctl::try_ping`).
#[cfg(unix)]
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
            e.record["name"].as_str() == Some(name) || e.record["recordName"].as_str() == Some(name)
        }) else {
            return Ok(None);
        };
        let record_name = entry.record["recordName"].as_str().unwrap_or(name).to_string();
        let (last_seen, v6, v4) = store.devices_info(&record_name).unwrap_or((0, None, None));
        let mesh = filament_peerloop::access_store::mesh_names_in(&self.dir, filament_id::now_secs()).pop();
        let key = DeviceCert::from_json(&entry.record["deviceCert"]).map(|c| c.device_pub).or(entry.member_key).map(hex::encode);
        Ok(Some(DeviceFacts {
            mesh_ipv4: v4,
            mesh_ipv6: v6,
            mesh_name: mesh.map(|m| filament_peerloop::dns::device_host(name, Some(&m))),
            os: None,
            last_seen: (last_seen > 0).then_some(last_seen),
            device_key_short: key.as_ref().map(|k| k.chars().take(8).collect::<Vec<_>>().chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ")),
            device_key: key,
        }))
    }

    #[cfg(unix)]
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

    #[cfg(not(unix))]
    fn ping_held_link(&self, _name: &str) -> Result<LinkProbe, CoreError> {
        // The engine's control channel carries a unix socket; without one
        // there is no running engine this call can read.
        Ok(LinkProbe::NotRunning)
    }
}

/// How long `devices` waits for the engine's link snapshot: an in-process
/// read of the link table, so a slow answer means a busy loop, not a peer.
const LIVE_SNAPSHOT_WAIT: std::time::Duration = std::time::Duration::from_millis(300);

/// The devices the running engine holds a present link to, by authenticated
/// device key (hex) and by verified name: the engine's passive snapshot
/// (`ListWarm`), the one `tunlion devices` reads for "online". It probes no
/// peer and sends nothing. Empty when no engine runs or it does not answer
/// within [`LIVE_SNAPSHOT_WAIT`]: unknown, never offline.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LiveLinks {
    pub keys: std::collections::BTreeSet<String>,
    pub names: std::collections::BTreeSet<String>,
    /// The name each linked device says of itself or proved (display only),
    /// by device key: what the CLI list reads from the same snapshot.
    pub said: std::collections::HashMap<[u8; 32], String>,
}

impl Core {
    pub(crate) fn live_links(&self) -> LiveLinks {
        #[cfg(unix)]
        {
            let Some(tx) = self.control.sender() else { return LiveLinks::default() };
            let handle = self
                .runtime
                .lock()
                .ok()
                .and_then(|runtime| runtime.as_ref().map(|runtime| runtime.handle().clone()));
            let Some(handle) = handle else { return LiveLinks::default() };
            list_warm_through(&tx, &handle).map(|line| live_links_from_reply(&line)).unwrap_or_default()
        }
        #[cfg(not(unix))]
        {
            LiveLinks::default()
        }
    }
}

#[cfg(unix)]
fn list_warm_through(
    tx: &tokio::sync::mpsc::UnboundedSender<filament_peerloop::control::Req>,
    handle: &tokio::runtime::Handle,
) -> Option<String> {
    use filament_peerloop::control::{Req, ReqKind};
    use std::io::{BufRead, Read};

    let (mine, theirs) = std::os::unix::net::UnixStream::pair().ok()?;
    theirs.set_nonblocking(true).ok()?;
    let sock = {
        let _entered = handle.enter();
        tokio::net::UnixStream::from_std(theirs).ok()?
    };
    tx.send(Req { kind: ReqKind::ListWarm, sock }).ok()?;
    mine.set_read_timeout(Some(LIVE_SNAPSHOT_WAIT)).ok()?;
    let mut line = String::new();
    match std::io::BufReader::new(mine).take(1 << 20).read_line(&mut line) {
        Ok(n) if n > 0 => Some(line),
        _ => None,
    }
}

/// The engine's `ListWarm` reply as the keys and names it lists. Pure.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn live_links_from_reply(line: &str) -> LiveLinks {
    let mut out = LiveLinks::default();
    let Ok(v) = serde_json::from_str::<Value>(line) else { return out };
    if v.get("ok").and_then(Value::as_bool) != Some(true) {
        return out;
    }
    for link in v.get("links").and_then(Value::as_array).into_iter().flatten() {
        if let Some(k) = link.get("key").and_then(Value::as_str) {
            out.keys.insert(k.to_ascii_lowercase());
        }
        if let Some(n) = link.get("name").and_then(Value::as_str) {
            out.names.insert(n.to_string());
        }
        // The same name the CLI list shows for a join-key member: the name the
        // link proved unless it is only the key's name, else what it said.
        let named = link.get("name").and_then(Value::as_str).filter(|n| !n.is_empty() && !filament_peerloop::device_ref::DeviceRef::is_key_name(n));
        let said = named.or_else(|| link.get("said").and_then(Value::as_str));
        if let (Some(k), Some(n)) = (link.get("key").and_then(Value::as_str), said) {
            if let Some(key) = hex::decode(k).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
                out.said.insert(key, n.to_string());
            }
        }
    }
    out
}

/// Hand the engine loop on `tx` one `Ping` for `name` and read its one-line
/// reply. `None` when the loop is gone. The engine's half of the socket is
/// registered on `handle`, the runtime the loop runs on.
#[cfg(unix)]
fn ping_through(
    tx: &tokio::sync::mpsc::UnboundedSender<filament_peerloop::control::Req>,
    handle: &tokio::runtime::Handle,
    name: &str,
) -> Result<Option<LinkProbe>, CoreError> {
    use filament_peerloop::control::{Req, ReqKind};
    use std::io::{BufRead, Read};

    let (mine, theirs) = std::os::unix::net::UnixStream::pair().map_err(crate::io_err)?;
    theirs.set_nonblocking(true).map_err(crate::io_err)?;
    let sock = {
        let _entered = handle.enter();
        tokio::net::UnixStream::from_std(theirs).map_err(crate::io_err)?
    };
    let req = Req {
        kind: ReqKind::Ping { peer: name.to_string() },
        sock,
    };
    if tx.send(req).is_err() {
        return Ok(None);
    }
    mine.set_read_timeout(Some(PING_REPLY_WAIT)).map_err(crate::io_err)?;
    let mut line = String::new();
    let read = std::io::BufReader::new(mine).take(4096).read_line(&mut line);
    // No answer in time is no confirmed link, as `tunlion reach` reads it.
    Ok(Some(match read {
        Ok(n) if n > 0 => link_probe_from_reply(&line),
        _ => LinkProbe::NoLink,
    }))
}

/// The engine's `Ping` reply as a `LinkProbe`: `ok: true` is a held link that
/// answered, anything else (`no warm link`, a silent link) is none. Pure.
#[cfg_attr(not(unix), allow(dead_code))]
fn link_probe_from_reply(line: &str) -> LinkProbe {
    let Ok(v) = serde_json::from_str::<Value>(line) else {
        return LinkProbe::NoLink;
    };
    if v["ok"].as_bool() != Some(true) {
        return LinkProbe::NoLink;
    }
    let r = filament_peerloop::daemon_ctl::warm_reach(&v);
    LinkProbe::Link {
        relayed: r.relayed,
        route: r.route,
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
    fn a_link_snapshot_reads_keys_and_names_and_nothing_else() {
        let line = r#"{"ok":true,"links":[{"name":"dovm","warm":true,"key":"AB12"},{"name":"nas","warm":true,"key":null}]}"#;
        let live = live_links_from_reply(line);
        assert!(live.keys.contains("ab12"));
        assert!(live.names.contains("dovm") && live.names.contains("nas"));
        assert_eq!(live.keys.len(), 1);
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
        assert_eq!(
            link_probe_from_reply(&direct.to_string()),
            LinkProbe::Link { relayed: false, route: "direct-quic".into(), rtt_ms: Some(12) }
        );
        let relay = json!({"ok": true, "direct": false, "route": "relay", "rtt_ms": null});
        assert_eq!(
            link_probe_from_reply(&relay.to_string()),
            LinkProbe::Link { relayed: true, route: "relay".into(), rtt_ms: None }
        );
        // The ICE pair says relayed even when the label does not.
        let flagged = json!({"ok": true, "route": "unknown", "rtt_ms": 40, "path": {"relay": true}});
        assert_eq!(
            link_probe_from_reply(&flagged.to_string()),
            LinkProbe::Link { relayed: true, route: "unknown".into(), rtt_ms: Some(40) }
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
    #[cfg(unix)]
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
            Some(LinkProbe::Link { relayed: false, route: "lan".into(), rtt_ms: Some(3) })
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
        std::fs::write(
            root.path().join(filament_peerloop::recv::store::DEVICES_FILE),
            json!([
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
            .to_string(),
        )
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
            })
        );
        assert_eq!(core.device_facts("ghost").unwrap(), None);
    }
}
