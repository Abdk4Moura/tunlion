//! Inbound mount endpoint admission. The receive driver retains link admission,
//! the serving guard, and the shared per-peer mux/data dispatch.
//!
//! This is an opt-in sector capability, not ambient host selection: the caller
//! resolves a fresh share root, passes the shared [`MuxMap`], and decides
//! whether mount is served at all. Nothing here reads a config directory,
//! `fleet_share_root`, `TUNLION_L2` or a settings file.

pub mod gate;
#[cfg(all(feature = "mount-daemon", unix))]
pub mod daemon;

use crate::conn::{Conn, dropped_no_transport};
use crate::access_gate;
use crate::l2::{self, MuxMap};
use crate::mount::gate::confine_mount_root;
use crate::mount_proto;
use tunlion_access::Verb;
use serde_json::{Value, json};
use std::path::Path;
use tokio::task::JoinHandle;

/// Handle an enabled `mount-open`, using the caller's shared SID namespace.
///
/// The caller retains the L2 serving guard, link admission and the shared
/// ack/close/data dispatch, and resolves `share_root` freshly for this open
/// (not cached at daemon startup). Only the canonical confined root reaches the
/// mount server.
///
/// `None` means ignored or refused (a close was sent on the wire when a peer was
/// identifiable); `Some` is the serving task. Dropping the handle detaches
/// exactly as the CLI always did; a future driver may retain it to join.
pub async fn handle_mount_open(
    conn: &mut Conn,
    pid: &str,
    v: &Value,
    muxes: &mut MuxMap,
    share_root: &Path,
) -> Option<JoinHandle<()>> {
    let host = conn.host.clone();
    let log = conn.log.clone();
    let Some(t) = conn.transport_of(pid) else {
        dropped_no_transport(log.as_ref(), pid, "mount-open");
        return None;
    };
    // wire_sid rejects a missing OR out-of-range sid instead of
    // defaulting to 0 / wrapping into a forged is_l2_sid value.
    let Some(sid) = l2::wire_sid(v) else {
        return None;
    };
    if !l2::is_l2_sid(sid) {
        return None;
    }
    // Decode and confine before authorization.
    // A grant never permits serving outside the operator's share root.
    let root_encoded = v["root"].as_str().unwrap_or(".");
    let requested_root = mount_proto::path_decode(root_encoded)
        .unwrap_or_else(|_| std::path::PathBuf::from("."));
    let confined_root = confine_mount_root(share_root, &requested_root);
    let verified = conn.link(pid).and_then(|l| l.verified_name.clone());
    // Opening folders is the engine's "folders" verb for this device.
    let verdict = access_gate::decide_link(conn, pid, &access_gate::use_ask(Verb::Folders));
    if !verdict.allowed {
        let who = verified.clone().unwrap_or_else(|| "<unverified>".into());
        let refusal = crate::refusal::Refusal::from_verdict(verdict, "mount", verified.clone());
        log.say(&format!("mount: refused for '{who}': {}", refusal.reason));
        host.enqueue_request_if_requestable(&who, "mount");
        let _ = t.send_control(&refusal.close_frame(sid)).await;
        return None;
    }
    let Some(root_path) = confined_root else {
        let who = verified.clone().unwrap_or_else(|| "<unverified>".into());
        log.say(&format!(
            "mount: refused for '{who}': {} is outside the share root {} (set `share` in the config to serve another directory)",
            requested_root.display(),
            share_root.display()
        ));
        let _ = t.send_control(&json!({ "type": "l2-close", "sid": sid, "err": "not authorized: path is outside the share root" })).await;
        return None;
    };
    let caps = mount_proto::mount_caps_for_root(&root_path);
    let mux = muxes
        .entry(pid.to_owned())
        .or_insert_with(|| l2::Mux::new(t.clone(), conn.host.clone()))
        .clone();
    if mux.at_stream_cap().await {
        let _ = t.send_control(&json!({ "type": "l2-close", "sid": sid, "err": "too many streams" })).await;
        return None;
    }
    // Never displace another endpoint's live stream in the shared mux.
    let Some(rx) = mux.register_stream(sid).await else {
        let _ = t
            .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "sid in use" }))
            .await;
        return None;
    };
    let _ = t
        .send_control(&json!({ "type": "mount-open-ack", "sid": sid, "caps": caps }))
        .await;
    let transport = t.clone();
    let spawn_sid = sid;
    let proto_version = caps.protocol_version;
    // Keep the admitted identity for the existing per-request live-cut check.
    let spawn_idev = conn.link(pid).and_then(|l| l.identity_device_pub);
    Some(mount_proto::spawn_mount_server(mount_proto::MountServerConfig {
        root: root_path,
        transport,
        sid: spawn_sid,
        stream: rx,
        protocol_version: proto_version,
        read_only: false,
        device_pub: spawn_idev,
        host,
        log,
    }))
}
