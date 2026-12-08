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
    t.channel_binding()
        .or_else(|| theirs.get(pid).and_then(|n| nonce_binding(t, fps, n)))
}

pub(super) fn in_binding(
    t: &Arc<dyn Transport>,
    pid: &str,
    ours: &HashMap<String, Vec<u8>>,
    fps: Option<&(String, String)>,
) -> Option<Vec<u8>> {
    t.channel_binding()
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
    use sha2::{Digest, Sha256};
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k[..32].copy_from_slice(&h.finalize());
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner.finalize());
    hex::encode(outer.finalize())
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
