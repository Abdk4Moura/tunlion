//! Same-owner auto-mesh: the admission ceremony and the per-peer conversation.
//!
//! Devices certified by ONE owner key meet on a rendezvous channel and admit
//! each other on that CERTIFICATE, never on presence. The channel is a MEETING
//! POINT and nothing more: anyone who learns its id can see that devices are
//! present, and none of them can be admitted, because admission requires an
//! owner-signed `DeviceCert` bound to a live possession proof over the link's
//! channel binding.
//!
//! What auto-mesh grants is REACHABILITY, not capability. A newly met sibling is
//! admitted with an empty ceiling: the link forms and routes, while transfer,
//! shell and mount still need their own explicit grant. So a bug in this crate
//! cannot escalate privilege; it can only connect something it should not have.
//!
//! There is no I/O here. `session::FleetSession` returns an `Action`/`Outcome`
//! that the caller sends, and building our OWN hello is injected as a closure,
//! because that needs the host's key and certificate.

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

use filament_id::DeviceCert;
use filament_overlay::Announce;

pub mod session;

/// The `type` of the mutual fleet handshake control message.
pub const HELLO: &str = "fleet-hello";

/// The possession and certificate halves of a hello, assembled.
///
/// Reuses `Announce` rather than inventing a second possession proof: enrollment
/// forces the overlay key and the certified device key to be the SAME key, so an
/// announce that verifies against the link binding is already a live possession
/// proof of the key the certificate names.
///
/// Loading the identity and the certificate is the caller's job; this only
/// assembles what they hand over.
///
/// The certificate is optional: a device that joined through the access store
/// holds none, and its key is a member by the store's signed objects alone.
pub fn build_hello(announce: &Announce, cert: Option<&DeviceCert>, name: &str) -> Value {
    let mut hello = json!({
        "type": HELLO,
        "name": name,
        "announce": announce.to_json(),
    });
    if let Some(cert) = cert {
        hello["cert"] = cert.to_json();
    }
    hello
}

/// The device key a `fleet-hello` proves it holds on THIS link: possession of
/// the announced key bound to `cb`, and, when the hello carries a certificate,
/// that the certificate names the same key. Says nothing of whose device it is:
/// that is the access store's answer, asked of this key.
pub fn proved_key(v: &Value, cb: &[u8]) -> Result<[u8; 32]> {
    let ann = Announce::from_json(&v["announce"])?;
    ann.verify(cb)?;
    if let Some(cert) = DeviceCert::from_json(&v["cert"]) {
        ensure_same_device_key(cert.device_pub, ann.pubkey)?;
    }
    Ok(ann.pubkey)
}

/// What a hello proves for a key the access store counts one of the owner's
/// devices: the proved key, with the certificate's owner and deadline only
/// when it carries one. No owner check here and no deadline of its own: the
/// store decided membership, and ends it.
pub fn store_member_hello(v: &Value, cb: &[u8]) -> Result<Verified> {
    let device_pub = proved_key(v, cb)?;
    let cert = DeviceCert::from_json(&v["cert"]);
    Ok(Verified {
        device_pub,
        owner_pub: cert.as_ref().map(|c| c.user_pub).unwrap_or([0; 32]),
        cert_expires: cert.as_ref().map(|c| c.expires).unwrap_or(u64::MAX),
        claimed_name: v["name"].as_str().unwrap_or("peer").to_string(),
    })
}

/// The two keys a hello binds together must be the same key.
///
/// Without this a valid certificate for device X could front for device Y's
/// possession proof: two halves that are each fine and together are a lie.
pub fn ensure_same_device_key(possession_device_pub: [u8; 32], overlay_pub: [u8; 32]) -> Result<()> {
    if possession_device_pub != overlay_pub {
        bail!("fleet enrollment key mismatch: possession and overlay keys differ");
    }
    Ok(())
}

/// What a verified `fleet-hello` establishes about the peer.
#[derive(Debug, Clone)]
pub struct Verified {
    pub device_pub: [u8; 32],
    pub owner_pub: [u8; 32],
    pub cert_expires: u64,
    pub claimed_name: String,
}

/// Verify a `fleet-hello` against OUR owner key and THIS link's channel binding.
///
/// Order matters for what an error MEANS, not for what passes: all three checks
/// are required.
///
/// What this decides and what it does not. The possession proof is
/// `Announce::verify(cb)`: the sender holds the announced key, on THIS link. The
/// certificate says which owner the key claims and until when (the link's
/// deadline); it is no proof of membership, because a removed device still
/// holds a valid owner-signed one. Whether the key is a member is decided by
/// the access store alone (`DeviceStore::sibling_admissible`), by the key proved
/// here, never by this verdict.
pub fn verify_hello(
    v: &Value,
    cb: &[u8],
    my_owner_pub: &[u8; 32],
    now: u64,
) -> Result<Verified> {
    let ann = Announce::from_json(&v["announce"])?;
    // Possession of the announced key, bound to THIS link. Without the binding a
    // hello captured on one link would replay onto another.
    ann.verify(cb)?;
    let cert = DeviceCert::from_json(&v["cert"])
        .ok_or_else(|| anyhow!("fleet-hello carried no certificate"))?;
    let name = v["name"].as_str().unwrap_or("peer").to_string();
    bind_cert_to_possession(&cert, ann.pubkey, my_owner_pub, now, name)
}

/// For a `fleet-hello` that is ANOTHER owner's: the device key it proves on
/// THIS link, only when its certificate verifies. That is, possession of the
/// announced key is bound to `cb`, the certificate names that key, it is
/// signed by (chains to) the user key it names, it has not expired, and that
/// user key is not `my_owner_pub`. Anything that does not verify is an
/// error: an unverifiable or forged certificate is never "another owner".
/// It admits nothing; a caller only asks whether its access mesh counts the
/// returned key.
pub fn other_owner_hello(v: &Value, cb: &[u8], my_owner_pub: &[u8; 32], now: u64) -> Result<[u8; 32]> {
    let ann = Announce::from_json(&v["announce"])?;
    ann.verify(cb)?;
    let cert = DeviceCert::from_json(&v["cert"]).ok_or_else(|| anyhow!("fleet-hello carried no certificate"))?;
    other_owner_cert(&cert, ann.pubkey, my_owner_pub, now)?;
    Ok(ann.pubkey)
}

/// The certificate half of [`other_owner_hello`]. Pure but for the signature.
fn other_owner_cert(cert: &DeviceCert, proven_pubkey: [u8; 32], my_owner_pub: &[u8; 32], now: u64) -> Result<()> {
    ensure_same_device_key(cert.device_pub, proven_pubkey)?;
    if cert.user_pub == *my_owner_pub {
        bail!("the certificate is this owner's, not another owner's");
    }
    cert.verify_chain(&cert.user_pub, now)
}

/// The non-crypto half, split out so the binding rule is unit-testable without
/// forging signatures over a channel binding.
fn bind_cert_to_possession(
    cert: &DeviceCert,
    proven_pubkey: [u8; 32],
    my_owner_pub: &[u8; 32],
    now: u64,
    claimed_name: String,
) -> Result<Verified> {
    // The certificate must name the key that was just PROVEN on this link.
    ensure_same_device_key(cert.device_pub, proven_pubkey)?;
    // ... and it must chain to the owner key WE already hold. This is the step
    // that makes admission non-transitive: no peer's assertion is an input.
    cert.verify_chain(my_owner_pub, now)?;
    Ok(Verified {
        device_pub: cert.device_pub,
        owner_pub: cert.user_pub,
        cert_expires: cert.expires,
        claimed_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello_with(cert: Option<&DeviceCert>, seed: u8, cb: &[u8]) -> (Value, [u8; 32]) {
        let _ = seed;
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let id = filament_overlay::Identity::from_pkcs8(pkcs8.as_ref()).unwrap();
        let ann = id.announce(1, cb);
        (build_hello(&ann, cert, "peer"), id.public_key_bytes())
    }

    /// A device that joined through the access store holds no certificate; the
    /// key it proves on the link is all a hello then says, and the store says
    /// whose device it is.
    #[test]
    fn a_hello_without_a_certificate_still_proves_its_key_on_this_link() {
        let (hello, key) = hello_with(None, 5, b"link-a");
        assert!(hello.get("cert").is_none());
        assert_eq!(proved_key(&hello, b"link-a").unwrap(), key);
        assert!(proved_key(&hello, b"link-b").is_err(), "a hello replayed onto another link proves nothing");
        let v = store_member_hello(&hello, b"link-a").unwrap();
        assert_eq!((v.device_pub, v.cert_expires), (key, u64::MAX));
    }

    /// A certificate that names another key than the one proved never fronts.
    #[test]
    fn a_certificate_for_another_key_never_fronts_for_the_proved_one() {
        let other = cert([9; 32], [1; 32]);
        let (hello, key) = hello_with(Some(&other), 5, b"cb");
        assert_ne!(other.device_pub, key);
        assert!(proved_key(&hello, b"cb").is_err());
    }

    fn cert(device_pub: [u8; 32], user_pub: [u8; 32]) -> DeviceCert {
        DeviceCert { device_pub, user_pub, expires: u64::MAX, issued: 0, sig: [0; 64] }
    }

    /// "Another owner" is decided only by a certificate that verifies: a
    /// genuine other owner's cert is; a forged one (another owner's key
    /// written over a removed sibling's cert), this owner's own, one naming
    /// another device, and an expired one are not.
    #[test]
    fn another_owner_is_only_a_verified_certificate() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let me = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let other = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
        let me_pub: [u8; 32] = me.public_key().as_ref().try_into().unwrap();
        let other_pub: [u8; 32] = other.public_key().as_ref().try_into().unwrap();
        let dev = [7u8; 32];
        let genuine = DeviceCert::certify_with(&other, dev, 1_000, 10_000).unwrap();
        assert!(other_owner_cert(&genuine, dev, &me_pub, 2_000).is_ok());
        // A removed sibling's real cert (this owner's), its owner rewritten.
        let mut forged = DeviceCert::certify_with(&me, dev, 1_000, 10_000).unwrap();
        forged.user_pub = other_pub;
        assert!(other_owner_cert(&forged, dev, &me_pub, 2_000).is_err(), "a forged owner");
        let mine = DeviceCert::certify_with(&me, dev, 1_000, 10_000).unwrap();
        assert!(other_owner_cert(&mine, dev, &me_pub, 2_000).is_err(), "this owner's own");
        assert!(other_owner_cert(&genuine, [8; 32], &me_pub, 2_000).is_err(), "another device's cert");
        assert!(other_owner_cert(&genuine, dev, &me_pub, 20_000).is_err(), "expired");
    }

    #[test]
    fn rejects_cert_that_does_not_name_the_proven_key() {
        // A perfectly valid certificate for device [1;32], presented on a link
        // where device [2;32] proved possession. Must be refused BEFORE the
        // signature is even considered, so a real cert cannot front for another
        // device's proof.
        let err = bind_cert_to_possession(
            &cert([1; 32], [9; 32]), [2; 32], &[9; 32], 1_000, "peer".into(),
        ).unwrap_err();
        assert!(err.to_string().contains("key mismatch"), "got: {err}");
    }

    #[test]
    fn rejects_cert_chaining_to_another_owner() {
        // Possession is genuine and the cert names the right device, but it was
        // signed by somebody else's owner key. This is the non-transitivity
        // check: another fleet's certificate is not evidence in ours.
        let err = bind_cert_to_possession(
            &cert([1; 32], [8; 32]), [1; 32], &[9; 32], 1_000, "peer".into(),
        ).unwrap_err();
        assert!(err.to_string().contains("different user key"), "got: {err}");
    }

}
