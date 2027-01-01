//! Inbound server protocol that is host-free, with the process effects behind
//! [`RecvServers`](crate::recv::ports::RecvServers).
//!
//! The forward stream admission and its refusal/park ordering live here. The
//! host supplies only its configuration answers (`is_exposed`,
//! `forward_target_allowed`) and the optional dial implementation.

pub mod exec;
pub mod shell;

use crate::host::HostServices;
use crate::l2::forward;
use crate::l2::Mux;
use crate::recv::dispatch::{park_on_deny, ParkKind, ParkedOpen};
use crate::recv::ports::RecvPorts;
use filament_transport::net::Transport;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

#[allow(clippy::too_many_arguments)]
pub async fn open_forward(
    ports: &RecvPorts,
    host: &dyn HostServices,
    conn: &mut crate::conn::Conn,
    pid: String,
    v: &Value,
    muxes: &mut HashMap<String, Arc<Mux>>,
    l2_enabled: bool,
    parked: &mut Vec<ParkedOpen>,
) -> Option<tokio::task::JoinHandle<()>> {
    let target_allowed =
        |key: Option<&[u8; 32]>, host: &str, port: u16| ports.servers.forward_target_allowed(key, host, port);
    let cfg = forward::ForwardConfig {
        l2_enabled,
        target_allowed: &target_allowed,
    };
    match forward::admit_forward_open(conn, &pid, v, muxes, &cfg).await {
        forward::ForwardAdmission::Accepted {
            sid,
            host,
            port,
            rx,
            mux,
            ask,
        } => {
            let spawn_idev = conn.authenticated_device_key(&pid);
            // The recheck asks again exactly what the admission allowed.
            let recheck = Some(crate::l2::StreamRecheck {
                cache: conn.access_cache().clone(),
                ask,
                what: "forward",
            });
            return Some(tokio::spawn(
                mux.dial_and_serve(sid, host, port, rx, spawn_idev, recheck),
            ));
        }
        forward::ForwardAdmission::Denied(d) => {
            if let Some(p) = &d.park {
                let known = |p: &[u8; 32]| ports.store.devices_find_by_device_pub(p).is_some();
                let revoked = |p: &[u8; 32]| ports.identity.device_cert_revoked(p);
                let delegated = |p: &[u8; 32]| crate::recv::dispatch::park::delegated_expired(&*host, p);
                if park_on_deny(
                    &known,
                    &revoked,
                    &delegated,
                    ports.identity.gate_settle_ms(),
                    parked,
                    conn,
                    &pid,
                    ParkKind::Forward,
                    &d.transport,
                    p.sid,
                    v,
                    &p.reason,
                    p.engine,
                )
                .await
                {
                    return None;
                }
            }
            conn.log
                .say(&format!("l2: refused stream {:#x}: {}", d.sid, d.reason));
            let close = d.close_frame();
            let _ = d.transport.send_control(&close).await;
        }
        forward::ForwardAdmission::Refused(r) => {
            conn.log
                .say(&format!("l2: refused stream {:#x}: {}", r.sid, r.reason));
            let _ = r.transport.send_control(&r.close).await;
        }
        forward::ForwardAdmission::Ignored => {}
    }
    None
}

/// Mount admission and serving. A folders-gate refusal a proof can overturn
/// (the link is proving its identity again) is held for that proof as every
/// other open is (`park_on_deny`); any other refusal is answered at once.
#[cfg(feature = "mount-server")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_mount(
    ports: &RecvPorts,
    host: &dyn HostServices,
    conn: &mut crate::conn::Conn,
    pid: &str,
    v: &Value,
    muxes: &mut HashMap<String, Arc<Mux>>,
    share_root: &std::path::Path,
    parked: &mut Vec<ParkedOpen>,
) -> Option<tokio::task::JoinHandle<()>> {
    match crate::mount::handle_mount_open(conn, pid, v, muxes, share_root).await {
        crate::mount::MountOpen::Served(task) => Some(task),
        crate::mount::MountOpen::Denied(d) => {
            let known = |p: &[u8; 32]| ports.store.devices_find_by_device_pub(p).is_some();
            let revoked = |p: &[u8; 32]| ports.identity.device_cert_revoked(p);
            let delegated = |p: &[u8; 32]| crate::recv::dispatch::park::delegated_expired(host, p);
            let held = park_on_deny(
                &known,
                &revoked,
                &delegated,
                ports.identity.gate_settle_ms(),
                parked,
                conn,
                pid,
                ParkKind::Mount,
                &d.transport,
                d.sid,
                v,
                &d.reason(),
                Some(d.verdict.reason),
            )
            .await;
            if !held {
                d.refuse(conn).await;
            }
            None
        }
        crate::mount::MountOpen::Closed => None,
    }
}

/// The honest close for a reduced build that admitted the frame vocabulary
/// but has no stateful sync receiver. Testable without a Conn.
pub fn sync_unavailable_close(v: &Value) -> Option<(u32, Value)> {
    let sid = crate::l2::wire_sid(v)?;
    Some((
        sid,
        json!({
            "type": "l2-close",
            "sid": sid,
            "err": "sync receive is not available in this build",
        }),
    ))
}

#[allow(dead_code)]
fn _transport(_: &Arc<dyn Transport>) {}

/// Directory-sync admission and serving. The protocol and task ownership are
/// library code; the host supplies only the drop directory and request queue.
#[cfg(not(feature = "mount-server"))]
pub async fn open_sync(
    transport_of: impl Fn(&str) -> Option<Arc<dyn Transport>>,
    pid: &str,
    v: &Value,
) -> Option<(u32, crate::recv::dispatch::SyncTask)> {
    if let Some((sid, close)) = sync_unavailable_close(v) {
        if let Some(t) = transport_of(pid) {
            let _ = t.send_control(&close).await;
        }
        let _ = sid;
    }
    None
}

#[cfg(feature = "mount-server")]
#[allow(clippy::too_many_arguments)]
pub async fn open_sync(
    ports: &RecvPorts,
    host: &dyn HostServices,
    conn: &mut crate::conn::Conn,
    pid: &str,
    v: &Value,
    muxes: &mut HashMap<String, Arc<Mux>>,
    drop_dir: &std::path::Path,
    parked: &mut Vec<ParkedOpen>,
) -> Option<(u32, crate::recv::dispatch::SyncTask)> {
    #[cfg(feature = "mount-server")]
    {
        use crate::sync::{SyncAccepted, SyncAdmission};
        match crate::sync::admit_sync_open(conn, pid, v, muxes, drop_dir).await {
            SyncAdmission::Accepted(a) => {
                let SyncAccepted {
                    sid,
                    who,
                    root,
                    pin,
                    dry_run,
                    delete,
                    recheck,
                    rx,
                    mux,
                    transport: t,
                } = a;
                conn.log.say(&format!(
                    "sync: '{who}' -> {}{}",
                    root.display(),
                    if dry_run { " (dry run)" } else { "" }
                ));
                let task = crate::sync::serving::spawn_sync_server(
                    crate::sync::serving::SyncServeConfig {
                        transport: t,
                        mux,
                        sid,
                        root,
                        pin,
                        delete,
                        dry_run,
                        stream: rx,
                        max_record_bytes: crate::sync::MAX_SYNC_RECORD_BYTES,
                        recheck: Some(recheck),
                        #[cfg(test)]
                        finalization_gate: None,
                        #[cfg(test)]
                        staging_gate: None,
                    },
                );
                return Some((sid, crate::recv::dispatch::SyncTask(task)));
            }
            SyncAdmission::Denied(d) => {
                let known = |p: &[u8; 32]| ports.store.devices_find_by_device_pub(p).is_some();
                let revoked = |p: &[u8; 32]| ports.identity.device_cert_revoked(p);
                let delegated = |p: &[u8; 32]| crate::recv::dispatch::park::delegated_expired(&*host, p);
                if park_on_deny(
                    &known,
                    &revoked,
                    &delegated,
                    ports.identity.gate_settle_ms(),
                    parked,
                    conn,
                    pid,
                    ParkKind::Sync,
                    &d.transport,
                    d.park.sid,
                    v,
                    &d.park.reason,
                    d.park.engine,
                )
                .await
                {
                    return None;
                }
                let name = conn.link_peer_name(pid);
                if let Some(device) = conn
                    .authenticated_device_key(pid)
                    .filter(|_| crate::refusal::files_a_request(d.park.engine))
                {
                    host.enqueue_request_if_requestable(
                        name.as_deref().unwrap_or("<unverified>"),
                        device,
                        "transfer",
                    );
                }
                let err = d.err();
                conn.log.say(&format!("sync: refused: {err}"));
                let _ = d.transport.send_control(&d.close_frame()).await;
            }
            SyncAdmission::Refused(r) => {
                conn.log.say(&format!("sync: refused: {}", r.reason));
                let _ = r.transport.send_control(&r.close).await;
            }
            SyncAdmission::Ignored => {}
        }
        None
    }
    #[cfg(not(feature = "mount-server"))]
    {
        let _ = (ports, host, muxes, drop_dir, parked);
        if let Some((sid, close)) = sync_unavailable_close(v) {
            if let Some(t) = conn.transport_of(pid) {
                let _ = t.send_control(&close).await;
            }
            let _ = sid;
        }
        None
    }
}

#[cfg(all(test, not(feature = "mount-server")))]
mod reduced_tests {
    use super::*;

    #[derive(Default)]
    struct RecordingTransport {
        controls: std::sync::Mutex<Vec<Value>>,
    }

    #[async_trait::async_trait]
    impl filament_transport::net::Transport for RecordingTransport {
        async fn send_control(&self, msg: &Value) -> anyhow::Result<()> {
            self.controls.lock().unwrap().push(msg.clone());
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            64 * 1024
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    #[tokio::test]
    async fn reduced_sync_open_sends_the_actual_close_frame() {
        let transport = Arc::new(RecordingTransport::default());
        let t: Arc<dyn filament_transport::net::Transport> = transport.clone();
        let result = open_sync(
            |_| Some(t.clone()),
            "peer",
            &json!({
                "type": "sync-open",
                "sid": 0x8000_0101u32,
                "root": "docs",
            }),
        )
        .await;
        assert!(result.is_none());
        let controls = transport.controls.lock().unwrap();
        assert_eq!(controls.len(), 1);
        let close = &controls[0];
        assert_eq!(close["type"], "l2-close");
        assert_eq!(close["sid"], 0x8000_0101u32);
        assert!(close["err"]
            .as_str()
            .unwrap()
            .contains("sync receive is not available in this build"));
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn dispatch_open_sync(
    ports: &RecvPorts,
    host: &dyn HostServices,
    conn: &mut crate::conn::Conn,
    pid: &str,
    v: &Value,
    muxes: &mut HashMap<String, Arc<Mux>>,
    drop_dir: &std::path::Path,
    parked: &mut Vec<ParkedOpen>,
) -> Option<(u32, crate::recv::dispatch::SyncTask)> {
    #[cfg(feature = "mount-server")]
    {
        open_sync(ports, host, conn, pid, v, muxes, drop_dir, parked).await
    }
    #[cfg(not(feature = "mount-server"))]
    {
        let _ = (host, muxes, drop_dir, parked);
        open_sync(|p| conn.transport_of(p), pid, v).await
    }
}

#[cfg(all(test, feature = "mount-server"))]
#[path = "servers/mount_park_tests.rs"]
mod mount_park_tests;
