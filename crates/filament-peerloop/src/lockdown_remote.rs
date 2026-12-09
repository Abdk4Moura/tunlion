//! Lockdown across the owner's own devices.
//!
//! Remote off: the owner, at one of their own devices, turns lockdown off on
//! another of them. The owner's daemon asks the target for a single-use
//! challenge over the existing authenticated link, the owner signs it at their
//! device with a credential that needs a person, and the target verifies it
//! against its own owner credential set before it clears lockdown. The target
//! answers only a proven same-owner sibling (a link whose fleet-hello it
//! verified), so nobody else can draw down its challenge table.
//!
//! State: each daemon tells its proven same-owner siblings, and nobody else,
//! whether it is locked down. It is information only: no access decision reads
//! it.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{json, Value};
use tokio::sync::oneshot;

/// Asks a sibling for a lockdown-off challenge.
pub const CHALLENGE_REQ: &str = "lockdown-challenge-req";
/// The answer: `nonce` and `device` (hex), or `refused`.
pub const CHALLENGE: &str = "lockdown-challenge";
/// Carries the owner's `approval` for the challenge.
pub const OFF: &str = "lockdown-off";
/// The answer: `ok`, or `refused`.
pub const OFF_RESULT: &str = "lockdown-off-result";
/// A sibling's lockdown state, information only: `lockdown: bool`.
pub const STATE: &str = "fleet-state";

/// What a target says to a peer that is not one of its owner's own devices.
pub const NOT_A_SIBLING: &str = "only the owner's own devices may turn lockdown off here";

type Waiters = Mutex<HashMap<(String, &'static str), oneshot::Sender<Value>>>;

fn waiters() -> &'static Waiters {
    static W: std::sync::OnceLock<Waiters> = std::sync::OnceLock::new();
    W.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Wait for the `kind` answer from the link `pid`. A newer wait for the same
/// pair replaces an older one.
pub fn expect(pid: &str, kind: &'static str) -> oneshot::Receiver<Value> {
    let (tx, rx) = oneshot::channel();
    waiters().lock().unwrap_or_else(|p| p.into_inner()).insert((pid.to_string(), kind), tx);
    rx
}

/// Hand an answer from the link `pid` to whoever waits for it. Returns
/// whether anyone did: an answer nobody asked for is dropped.
pub fn complete(pid: &str, kind: &'static str, v: Value) -> bool {
    match waiters().lock().unwrap_or_else(|p| p.into_inner()).remove(&(pid.to_string(), kind)) {
        Some(tx) => tx.send(v).is_ok(),
        None => false,
    }
}

/// The frame a target answers a challenge request with. Pure but for issuing
/// the challenge.
/// Who a challenge request counts against: the sibling's proven device key
/// (every link of one device counts as one requester), or the link itself
/// when no key is proven (such a link is never a sibling, so it gets none).
/// Pure.
pub fn requester(proven: Option<[u8; 32]>, pid: &str) -> String {
    match proven {
        Some(key) => format!("key:{}", hex::encode(key)),
        None => format!("link:{pid}"),
    }
}

pub fn challenge_answer(sibling: bool, device: Option<[u8; 32]>, requester: &str) -> Value {
    if !sibling {
        return json!({ "type": CHALLENGE, "refused": NOT_A_SIBLING });
    }
    match crate::access_gate::new_lockdown_challenge_for(requester) {
        Some(nonce) => json!({ "type": CHALLENGE, "nonce": hex::encode(nonce), "device": device.map(hex::encode) }),
        None => json!({ "type": CHALLENGE, "refused": "too many approvals are pending; try again in two minutes" }),
    }
}

/// Whether a challenge answer names the device the link to it proved
/// (`proven`): a sibling that answers with another device's challenge (one it
/// fetched from a locked-down device to relay the owner's approval there) is
/// refused. Pure.
pub fn check_named(answer: &Value, proven: Option<[u8; 32]>) -> Result<(), String> {
    let Some(proven) = proven else {
        return Err("the link to that device has no proven key".into());
    };
    if answer["device"].as_str() != Some(hex::encode(proven).as_str()) {
        return Err("the device answered with another device's challenge; nothing was signed".into());
    }
    Ok(())
}

/// The frame a target answers an approval with, after `approve` checked it.
pub fn off_answer(sibling: bool, approve: impl FnOnce() -> Result<(), String>) -> Value {
    if !sibling {
        return json!({ "type": OFF_RESULT, "refused": NOT_A_SIBLING });
    }
    match approve() {
        Ok(()) => json!({ "type": OFF_RESULT, "ok": true }),
        Err(why) => json!({ "type": OFF_RESULT, "refused": why }),
    }
}

/// The state frame for siblings.
pub fn state_frame(locked: bool) -> Value {
    json!({ "type": STATE, "lockdown": locked })
}

static STATES: Mutex<Option<HashMap<String, bool>>> = Mutex::new(None);

/// Record what the sibling `name` says of its lockdown. Information only.
pub fn note_state(name: &str, locked: bool) {
    STATES.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(HashMap::new).insert(name.to_string(), locked);
}

/// What each sibling last said of its lockdown, by name.
pub fn states() -> HashMap<String, bool> {
    STATES.lock().unwrap_or_else(|p| p.into_inner()).clone().unwrap_or_default()
}

/// Tell every proven same-owner sibling link this device's lockdown now.
pub async fn send_state(conn: &crate::conn::Conn, fleet_verified: &std::collections::HashSet<String>) {
    let frame = state_frame(crate::access_gate::lockdown());
    let links = conn.links.iter().map(|(pid, l)| (pid, fleet_verified.contains(pid) && l.fleet_admitted()));
    for pid in state_targets(links) {
        if let Some(t) = conn.transport_of(&pid) {
            let _ = t.send_control(&frame).await;
        }
    }
}

/// Which links get this device's lockdown state: proven same-owner siblings
/// only. Pure.
pub fn state_targets<'a>(links: impl Iterator<Item = (&'a String, bool)>) -> Vec<String> {
    links.filter(|(_, sibling)| *sibling).map(|(pid, _)| pid.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer that is not one of the owner's own devices gets no challenge
    /// (so it cannot fill the table) and its approval is not even checked.
    #[test]
    fn a_non_sibling_gets_no_challenge_and_no_hearing() {
        assert_eq!(challenge_answer(false, Some([1; 32]), "p")["refused"], NOT_A_SIBLING);
        let mut checked = false;
        let a = off_answer(false, || {
            checked = true;
            Ok(())
        });
        assert_eq!(a["refused"], NOT_A_SIBLING);
        assert!(!checked);
        let c = challenge_answer(true, Some([1; 32]), "p");
        assert_eq!(c["nonce"].as_str().map(str::len), Some(64));
        assert_eq!(off_answer(true, || Err("no".into()))["refused"], "no");
        assert_eq!(off_answer(true, || Ok(()))["ok"], true);
    }

    /// A sibling that relays another device's challenge (its nonce and key)
    /// for the owner to sign is refused: the answer must name the device the
    /// link proved.
    #[test]
    fn a_relayed_challenge_is_refused() {
        let x = [1; 32];
        let t = [2; 32];
        let own = json!({ "nonce": "00", "device": hex::encode(x) });
        let relayed = json!({ "nonce": "00", "device": hex::encode(t) });
        assert_eq!(check_named(&own, Some(x)), Ok(()));
        assert!(check_named(&relayed, Some(x)).unwrap_err().contains("another device's challenge"));
        assert!(check_named(&own, None).is_err());
    }

    /// The quota counts a device, not its links: two links of one sibling
    /// share its two challenges, so it cannot fill the siblings' share by
    /// opening more links.
    #[test]
    fn the_quota_counts_a_device_not_its_links() {
        let key = [9; 32];
        assert_eq!(requester(Some(key), "link-a"), requester(Some(key), "link-b"));
        assert_ne!(requester(Some(key), "link-a"), requester(Some([8; 32]), "link-a"));
        let r = requester(Some(key), "link-a");
        let mut issued = 0;
        for _ in 0..4 {
            if challenge_answer(true, Some([1; 32]), &requester(Some(key), "link-b"))["nonce"].is_string() {
                issued += 1;
            }
            if challenge_answer(true, Some([1; 32]), &r)["nonce"].is_string() {
                issued += 1;
            }
        }
        assert_eq!(issued, 2, "one device, however many links, holds two at once");
    }

    /// The state goes to siblings only, never to another peer.
    #[test]
    fn a_non_owner_peer_never_receives_the_state() {
        let links = [("sib".to_string(), true), ("stranger".to_string(), false)];
        assert_eq!(state_targets(links.iter().map(|(p, s)| (p, *s))), vec!["sib".to_string()]);
        assert_eq!(state_frame(true)["lockdown"], true);
    }

    /// An answer reaches only the waiter for its link and kind; one nobody
    /// asked for is dropped.
    #[tokio::test]
    async fn answers_reach_only_their_waiter() {
        let rx = expect("p1", CHALLENGE);
        assert!(!complete("p2", CHALLENGE, json!({})));
        assert!(!complete("p1", OFF_RESULT, json!({})));
        assert!(complete("p1", CHALLENGE, json!({ "nonce": "x" })));
        assert_eq!(rx.await.unwrap()["nonce"], "x");
    }
}
