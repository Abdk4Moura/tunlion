//! Channel bindings and link proofs: the nonce and DTLS-fingerprint
//! bindings fleet hellos and announces are signed over and verified against,
//! and the pair proof HMAC.

use super::*;

pub(super) fn link_nonce() -> Vec<u8> {
    // The deterministic simulation draws from its seeded generator, so a
    // world replays; a real daemon never runs in sim mode.
    #[cfg(feature = "sim")]
    if crate::sim_rt::is_sim_blocking_inline() {
        return (0..4).flat_map(|_| crate::sim_rt::next_sim_u64().to_le_bytes()).collect();
    }
    hex::decode(fresh_secret()).unwrap_or_else(|_| fresh_secret().into_bytes())
}

pub(super) async fn link_fingerprints(conn: &Conn, pid: &str) -> Option<(String, String)> {
    let peer = conn.link(pid)?.peer.clone()?;
    peer.fingerprints().await
}

/// The channel-binding inputs of the transport a received frame ARRIVED on:
/// that transport, its DTLS fingerprint pair when it is a WebRTC data channel,
/// and every binding a proof in the frame may have been signed over on that
/// transport: its exporter, or our current nonce then any retired nonce still
/// inside its TTL, each over that fingerprint pair. Never the link's current
/// transport: a replacement may have moved the link while the frame waited,
/// and the proof is bound to the transport that carried it. A locally authored
/// frame (no source) rides the link's current transport.
pub(super) struct ArrivalBinding {
    pub transport: Arc<dyn Transport>,
    pub fingerprints: Option<(String, String)>,
    pub candidates: Vec<Vec<u8>>,
}

pub(super) async fn arrival_binding(
    conn: &Conn,
    pid: &str,
    source: Option<net::SourceId>,
    ours: Option<&[u8]>,
    retired: Option<&fleet_bind::Retired>,
    now: Instant,
) -> Option<ArrivalBinding> {
    let link = conn.link(pid)?;
    let (transport, peer) = match source {
        Some(source) if source == link.source => (link.transport.clone()?, link.peer.clone()),
        Some(source) => match link.workers.iter().find(|w| w.source_id() == Some(source)) {
            Some(worker) => (worker.clone(), None),
            None => {
                let path = conn.resil.draining.get(&source).filter(|d| d.pid == pid)?;
                let transport = path.transport.as_ref()?.upgrade()?;
                let peer = path.peer.as_ref().and_then(|peer| peer.upgrade());
                (transport, peer)
            }
        },
        None => (link.transport.clone()?, link.peer.clone()),
    };
    let fingerprints = match peer {
        Some(peer) => peer.fingerprints().await,
        None => None,
    };
    let candidates = match transport.proof_exporter() {
        Some(exporter) => vec![exporter],
        None => fleet_bind::verify_candidates(ours, retired, now, |nonce| {
            nonce_binding(&transport, fingerprints.as_ref(), nonce)
        }),
    };
    Some(ArrivalBinding { transport, fingerprints, candidates })
}

pub(super) fn nonce_binding(
    t: &Arc<dyn Transport>,
    fps: Option<&(String, String)>,
    nonce: &[u8],
) -> Option<Vec<u8>> {
    if t.as_any().is::<net::DataChannelTransport>() {
        let (a, b) = fps?;
        Some(dtls_channel_binding(a, b, nonce))
    } else {
        Some(nonce.to_vec())
    }
}

/// The binding an OUTGOING `fleet-hello` or `l3-announce` is signed over: the
/// exporter, or the nonce held in the peer-nonce map for this link (CONTRACT.md:
/// the signer uses the peer's challenge, the verifier its own). That map only
/// receives nonces `fleet_bind::accept_peer_nonce` kept, never one we issued.
/// Every signing call site takes its binding from here, bound to a variable
/// named `sign_cb`; the `signing_call_sites` tests hold the call sites to that.
pub(super) fn signing_binding(
    t: &Arc<dyn Transport>,
    pid: &str,
    theirs: &HashMap<String, Vec<u8>>,
    fps: Option<&(String, String)>,
) -> Option<Vec<u8>> {
    t.proof_exporter()
        .or_else(|| theirs.get(pid).and_then(|n| nonce_binding(t, fps, n)))
}

pub(super) fn in_binding(
    t: &Arc<dyn Transport>,
    pid: &str,
    ours: &HashMap<String, Vec<u8>>,
    fps: Option<&(String, String)>,
) -> Option<Vec<u8>> {
    t.proof_exporter()
        .or_else(|| ours.get(pid).and_then(|n| nonce_binding(t, fps, n)))
}

pub(super) fn dtls_channel_binding(fp_a: &str, fp_b: &str, nonce: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    const LABEL: &[u8] = b"filament/dtls-link-binding/v1\0";
    let a = fp_a.trim().to_ascii_uppercase();
    let b = fp_b.trim().to_ascii_uppercase();
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut h = Sha256::new();
    h.update(LABEL);
    h.update((lo.len() as u32).to_be_bytes());
    h.update(lo.as_bytes());
    h.update((hi.len() as u32).to_be_bytes());
    h.update(hi.as_bytes());
    h.update(nonce);
    h.finalize().to_vec()
}

pub(super) fn hmac_sha256(key: &[u8], msg: &[u8]) -> String {
    hex::encode(tunlion_lan::wire::hmac_sha256(key, msg))
}

/// Compare two MAC strings in constant time. Equal length is public (a MAC is
/// fixed-width); the bytes go through the vetted `subtle` primitive.
pub fn mac_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).unwrap_u8() == 1
}

#[cfg(test)]
mod mac_eq_tests {
    use super::mac_eq;

    #[test]
    fn equal_unequal_and_different_lengths() {
        assert!(mac_eq("aabbcc", "aabbcc"));
        assert!(!mac_eq("aabbcc", "aabbcd"));
        assert!(!mac_eq("aabbcc", "aabbcc00"));
        assert!(!mac_eq("", "a"));
        assert!(mac_eq("", ""));
    }
}

pub fn proof_for(
    secret: &str,
    prover_uid: &str,
    a_uid: &str,
    b_uid: &str,
    fp1: &str,
    fp2: &str,
) -> String {
    let (lo, hi) = if a_uid < b_uid {
        (a_uid, b_uid)
    } else {
        (b_uid, a_uid)
    };
    let (f_lo, f_hi) = if fp1 < fp2 { (fp1, fp2) } else { (fp2, fp1) };
    hmac_sha256(
        secret.as_bytes(),
        format!("filament-proof2:{prover_uid}|{lo}|{hi}|{f_lo}|{f_hi}").as_bytes(),
    )
}

#[cfg(all(test, feature = "fleet"))]
mod arrival_binding_tests {
    use super::*;
    use crate::shell_gate::link_fixture::{conn_with, link, PID};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Bound {
        source: net::SourceId,
        binding: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl Transport for Bound {
        async fn send_control(&self, _msg: &Value) -> Result<()> {
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn flush(&self) -> Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1024
        }
        fn source_id(&self) -> Option<net::SourceId> {
            Some(self.source)
        }
        fn proof_exporter(&self) -> Option<Vec<u8>> {
            Some(self.binding.clone())
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// A hello signed over link A's binding must still verify when link B has
    /// replaced the link's current transport while the frame queued: the proof
    /// is bound to the transport it arrived on, not the one that replaced it.
    #[tokio::test]
    async fn a_hello_received_on_link_a_still_verifies_after_link_b_replaces_it() {
        let host: Arc<dyn HostServices> = Arc::new(crate::host::NoHost);
        let a = Arc::new(Bound { source: net::SourceId::next(), binding: vec![0xa1; 32] });
        let b = Arc::new(Bound { source: net::SourceId::next(), binding: vec![0xb2; 32] });
        let a_binding = a.binding.clone();
        let old_source = a.source;
        let mut l = link(host.clone(), None, None);
        l.source = b.source;
        l.transport = Some(b.clone());
        let (mut conn, _far) = conn_with(host, l).await;
        let a_transport: Arc<dyn Transport> = a.clone();
        conn.resil.draining.insert(
            old_source,
            crate::conn::DrainingPath {
                pid: PID.to_string(),
                released: Arc::new(AtomicBool::new(false)),
                transport: Some(Arc::downgrade(&a_transport)),
                peer: None,
                peer_done: Arc::new(AtomicBool::new(false)),
                done_acked: Arc::new(AtomicBool::new(false)),
            },
        );
        let staged = conn.stage_event(Ev::Sourced {
            pid: PID.to_string(),
            source: old_source,
            inner: Box::new(Ev::Control(PID.to_string(), json!({ "type": "fleet-hello" }))),
        });
        let (_, event_source) = staged.expect("a frame from the draining transport is admitted");
        assert_eq!(event_source, Some(old_source));

        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let id = filament_overlay::Identity::from_pkcs8(pkcs8.as_ref()).unwrap();
        let ann = id.announce(1, &a_binding);
        let hello = filament_fleet::build_hello(&ann, None, "sibling");

        let arrived = arrival_binding(&conn, PID, event_source, None, None, Instant::now())
            .await
            .expect("arrival binding");
        assert!(arrived.fingerprints.is_none(), "a direct transport uses its exporter");
        assert_eq!(
            arrived.candidates,
            vec![a_binding],
            "the current transport's binding was used instead of the arrival's"
        );
        assert!(
            filament_fleet::proved_key(&hello, &arrived.candidates[0]).is_ok(),
            "a hello received on link A must still verify after link B replaced the current transport"
        );
    }

    /// Both received-proof handlers take their binding through the one
    /// arrival decision, never a second lookup against the link's transport.
    #[test]
    fn both_proof_handlers_verify_against_the_arrival_binding() {
        let src = tunlion_source_scan::production(&tunlion_source_scan::source!("handlers/control_fleet.rs"));
        assert_eq!(src.matches("arrival_binding(").count(), 2, "fleet-hello and l3-announce both use arrival_binding");
        assert!(!src.contains("in_binding("), "a proof handler still verifies against the link's current transport");
    }
}
