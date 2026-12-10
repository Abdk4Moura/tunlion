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
    l2::note_inbound_sid(t.as_ref(), sid, "mount-open");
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
        if let Some(device) = conn.authenticated_device_key(pid).filter(|_| crate::refusal::files_a_request(Some(verdict.reason))) {
            host.enqueue_request_if_requestable(&who, device, "mount");
        }
        let _ = t.send_control(&refusal.close_frame(sid)).await;
        return None;
    }
    let Some(root_path) = confined_root else {
        let who = verified.clone().unwrap_or_else(|| "<unverified>".into());
        // A path that names a place inside the share but does not exist is
        // refused as missing, not as outside the share. Only a lexically
        // inside path is looked up, so nothing outside the share is probed.
        if let Some(missing) = missing_inside_share(share_root, &requested_root) {
            log.say(&format!("mount: refused for '{who}': {} does not exist", missing.display()));
            let _ = t
                .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "refused: no such directory in the share" }))
                .await;
            return None;
        }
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
    // The authenticated key the engine admitted, for the live recheck: the
    // session cut and the engine's answer to the same folders question.
    let spawn_idev = conn.authenticated_device_key(pid);
    let access = Some(l2::StreamRecheck {
        cache: conn.access_cache().clone(),
        ask: access_gate::use_ask(Verb::Folders),
        what: "mount",
    });
    Some(mount_proto::spawn_mount_server(mount_proto::MountServerConfig {
        root: root_path,
        transport,
        sid: spawn_sid,
        stream: rx,
        protocol_version: proto_version,
        read_only: false,
        device_pub: spawn_idev,
        access,
        host,
        log,
    }))
}

/// `requested` resolved against `share_root` when it lies lexically inside
/// the share (no `..`) and does not exist; `None` otherwise. Pure apart from
/// the existence check of a path inside the share.
fn missing_inside_share(share_root: &std::path::Path, requested: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::path::Component;
    if requested.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let resolved = if requested.is_absolute() { requested.to_path_buf() } else { share_root.join(requested) };
    let root = share_root.canonicalize().ok()?;
    let inside = resolved.starts_with(&root) || resolved.starts_with(share_root);
    (inside && !resolved.exists()).then_some(resolved)
}

#[cfg(test)]
mod missing_inside_share_tests {
    use super::missing_inside_share;

    #[test]
    fn only_a_missing_path_inside_the_share_reads_as_missing() {
        let d = std::env::temp_dir().join(format!("tl-share-{}", std::process::id()));
        let share = d.join("share");
        std::fs::create_dir_all(share.join("here")).unwrap();
        assert!(missing_inside_share(&share, &share.join("gone")).is_some());
        assert!(missing_inside_share(&share, std::path::Path::new("gone")).is_some());
        assert!(missing_inside_share(&share, &share.join("here")).is_none(), "exists");
        assert!(missing_inside_share(&share, &d.join("elsewhere")).is_none(), "outside the share");
        assert!(missing_inside_share(&share, std::path::Path::new("../elsewhere")).is_none(), "climbs out");
        let _ = std::fs::remove_dir_all(&d);
    }
}
