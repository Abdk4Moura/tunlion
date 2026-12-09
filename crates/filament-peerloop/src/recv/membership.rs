//! Departure trust policy, with no network or store.
//!
//! The only thing that makes a depart advisory safe is that the signature is
//! bound to EXACTLY the message for the departing device key. The same device
//! key signs pairing and enrollment possession proofs, so verifying a signature
//! over whatever text the sender supplied would accept any of those replayed as
//! a departure. The expected text is rebuilt from the key, never taken from the
//! wire.

/// PROTOCOL LITERAL: the exact prefix a departing device signs. v2 binds the
/// owner it is addressed to and the time it was said, so a copy is useful to
/// no other owner and to nobody later.
pub const DEPART_MSG_PREFIX: &str = "filament-depart:v2:";

/// How far a depart request's time may be from the receiver's clock.
pub const DEPART_SKEW_SECS: u64 = 120;

/// The one message a depart request may carry for `device_pub`, addressed to
/// the owner `audience` at `at` (seconds since the epoch).
pub fn depart_message(device_pub: &[u8; 32], audience: &[u8; 32], at: u64) -> String {
    format!("{DEPART_MSG_PREFIX}{}:{}:{at}", hex::encode(device_pub), hex::encode(audience))
}

/// The owner and time a depart message for `device_pub` names, or None when
/// it is not a depart message for that key.
pub fn depart_terms(device_pub: &[u8; 32], msg: &str) -> Option<([u8; 32], u64)> {
    let rest = msg.strip_prefix(DEPART_MSG_PREFIX)?;
    let mut parts = rest.split(':');
    let (dev, aud, at) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || dev != hex::encode(device_pub) {
        return None;
    }
    let audience: [u8; 32] = hex::decode(aud).ok()?.try_into().ok()?;
    let at: u64 = at.parse().ok()?;
    (msg == depart_message(device_pub, &audience, at)).then_some((audience, at))
}

/// Accept only a depart message for `device_pub` (rebuilt from its terms,
/// never taken from the wire as is) and a valid possession signature over it.
/// A wrong text, another device's key, a replayed pairing signature or an
/// invalid signature is refused with the same fixed reason.
pub fn verify_depart(
    device_pub: &[u8; 32],
    msg: &str,
    sig: &[u8; 64],
) -> std::result::Result<(), &'static str> {
    if depart_terms(device_pub, msg).is_none() {
        return Err("message is not the depart message for that device key");
    }
    filament_id::verify_possession_sig(device_pub, msg.as_bytes(), sig)
        .map_err(|_| "signature does not verify for that device key")
}

/// A verified depart message is acted on only by the owner it names and only
/// near the time it names: a copy replayed later, or to another owner, is
/// refused.
pub fn depart_is_current(
    device_pub: &[u8; 32],
    msg: &str,
    owner: Option<&[u8; 32]>,
    now: u64,
) -> std::result::Result<(), &'static str> {
    let (audience, at) = depart_terms(device_pub, msg).ok_or("message is not the depart message for that device key")?;
    if owner != Some(&audience) {
        return Err("the depart request is addressed to another owner");
    }
    if now.abs_diff(at) > DEPART_SKEW_SECS {
        return Err("the depart request is not current");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn key(seed: [u8; 32]) -> (Ed25519KeyPair, [u8; 32]) {
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut public = [0u8; 32];
        public.copy_from_slice(kp.public_key().as_ref());
        (kp, public)
    }

    fn sign(kp: &Ed25519KeyPair, msg: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(kp.sign(msg).as_ref());
        out
    }

    const OWNER: [u8; 32] = [9u8; 32];

    #[test]
    fn a_forged_or_wrong_text_depart_is_refused() {
        let (kp, public) = key([4u8; 32]);
        let msg = depart_message(&public, &OWNER, 1000);
        assert!(verify_depart(&public, &msg, &sign(&kp, msg.as_bytes())).is_ok());

        // Replaying another signed text (a pairing-style possession proof)
        // under its own message must not count as a departure.
        let other = format!("filament-pair-proof:{}", hex::encode(public));
        let other_sig = sign(&kp, other.as_bytes());
        assert!(verify_depart(&public, &other, &other_sig).is_err());
        // The old timeless text is refused too.
        let old = format!("filament-depart:v1:{}", hex::encode(public));
        assert!(verify_depart(&public, &old, &sign(&kp, old.as_bytes())).is_err());

        // A different device key cannot sign for this one.
        let (forger, _) = key([5u8; 32]);
        assert!(verify_depart(&public, &msg, &sign(&forger, msg.as_bytes())).is_err());
    }

    #[test]
    fn a_depart_counts_only_for_its_owner_and_near_its_time() {
        let (_, public) = key([6u8; 32]);
        let msg = depart_message(&public, &OWNER, 1000);
        assert!(depart_is_current(&public, &msg, Some(&OWNER), 1000 + DEPART_SKEW_SECS).is_ok());
        assert!(depart_is_current(&public, &msg, Some(&OWNER), 1000 + DEPART_SKEW_SECS + 1).is_err(), "a replay later");
        assert!(depart_is_current(&public, &msg, Some(&[8u8; 32]), 1000).is_err(), "another owner");
        assert!(depart_is_current(&public, &msg, None, 1000).is_err(), "no owner here");
        let (_, other) = key([7u8; 32]);
        assert!(depart_is_current(&other, &msg, Some(&OWNER), 1000).is_err(), "another device's text");
    }
}
