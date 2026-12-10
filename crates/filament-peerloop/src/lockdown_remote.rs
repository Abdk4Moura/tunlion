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

/// The wire version of every frame below. v2: each request carries an `id`
/// its answer echoes (an answer nobody asked for is dropped), and the off
/// result names the target's key and its lockdown after. A frame of another
/// version is not read: a request is refused, an answer dropped. The CLI and
/// daemon of one release agree; mixed releases do not turn lockdown off.
pub const V: u64 = 2;

/// Asks a sibling for a lockdown-off challenge: `id`.
pub const CHALLENGE_REQ: &str = "lockdown-challenge-req";
/// The answer: `id`, and `nonce` and `device` (hex), or `refused`.
pub const CHALLENGE: &str = "lockdown-challenge";
/// Carries the owner's `approval` for the challenge: `id`.
pub const OFF: &str = "lockdown-off";
/// The answer: `id`, `device` (the target's key, hex) and `lockdown` (its
/// state after), and `refused` when it stays on.
pub const OFF_RESULT: &str = "lockdown-off-result";
/// A sibling's lockdown state, information only: `lockdown: bool`.
pub const STATE: &str = "fleet-state";

/// What a target says to a peer that is not one of its owner's own devices.
pub const NOT_A_SIBLING: &str = "only the owner's own devices may turn lockdown off here";

/// What a target says to a request of another wire version.
pub const OTHER_VERSION: &str = "that device runs another tunlion release; update both devices";

/// Pending answers, by link, kind and the request id the answer must echo.
type Waiters = Mutex<HashMap<(String, &'static str, String), oneshot::Sender<Value>>>;

fn waiters() -> &'static Waiters {
    static W: std::sync::OnceLock<Waiters> = std::sync::OnceLock::new();
    W.get_or_init(|| Mutex::new(HashMap::new()))
}

/// A fresh request id: 16 random bytes, hex. `None` when the system's
/// randomness fails: no request goes out with a predictable id.
pub fn new_id() -> Option<String> {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut b).ok()?;
    Some(hex::encode(b))
}

/// The request frame of `kind`, with its `id` and the wire version. Pure.
pub fn request(kind: &'static str, id: &str, approval: Option<&Value>) -> Value {
    let mut f = json!({ "type": kind, "v": V, "id": id });
    if let Some(a) = approval {
        f["approval"] = a.clone();
    }
    f
}

/// Wait for the `kind` answer that echoes `id` from the link `pid`.
pub fn expect(pid: &str, kind: &'static str, id: &str) -> oneshot::Receiver<Value> {
    let (tx, rx) = oneshot::channel();
    waiters().lock().unwrap_or_else(|p| p.into_inner()).insert((pid.to_string(), kind, id.to_string()), tx);
    rx
}

/// Hand an answer from the link `pid` to the request it echoes the id of.
/// Returns whether anyone waited for it: an answer of another version, with
/// no id, or with an id nobody on that link asked for is dropped and touches
/// no waiter.
pub fn complete(pid: &str, kind: &'static str, v: Value) -> bool {
    if v["v"].as_u64() != Some(V) {
        return false;
    }
    let Some(id) = v["id"].as_str() else {
        return false;
    };
    match waiters().lock().unwrap_or_else(|p| p.into_inner()).remove(&(pid.to_string(), kind, id.to_string())) {
        Some(tx) => tx.send(v).is_ok(),
        None => false,
    }
}

/// Stop waiting for the answer to `id` (it timed out). Pure but for the table.
pub fn give_up(pid: &str, kind: &'static str, id: &str) {
    waiters().lock().unwrap_or_else(|p| p.into_inner()).remove(&(pid.to_string(), kind, id.to_string()));
}

/// The link `pid` ended: its waiters learn it now, and what it said of its
/// lockdown goes, so `devices` shows no stale "locked down".
pub fn forget_link(pid: &str) {
    waiters().lock().unwrap_or_else(|p| p.into_inner()).retain(|(p, _, _), _| p != pid);
    if let Some(m) = STATES.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
        m.remove(pid);
    }
}

/// The answer frame of `kind` to `req`: the version and the id echoed. Pure.
fn answer(kind: &'static str, req: &Value) -> Value {
    json!({ "type": kind, "v": V, "id": req["id"] })
}

/// Why a request cannot be read: another version, or no id. Pure.
fn unreadable(req: &Value) -> Option<&'static str> {
    if req["v"].as_u64() != Some(V) || !req["id"].is_string() {
        return Some(OTHER_VERSION);
    }
    None
}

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

/// The frame a target answers a challenge request `req` from link `pid`
/// with: the challenge is bound to that link (only it can spend it) and
/// counts against `requester`'s quota (the device, however many links it
/// has). Pure but for issuing the challenge.
pub fn challenge_answer(sibling: bool, device: Option<[u8; 32]>, pid: &str, requester: &str, req: &Value) -> Value {
    let mut a = answer(CHALLENGE, req);
    if !sibling {
        a["refused"] = json!(NOT_A_SIBLING);
        return a;
    }
    if let Some(why) = unreadable(req) {
        a["refused"] = json!(why);
        return a;
    }
    match crate::access_gate::new_lockdown_challenge_for(pid, requester) {
        Some(nonce) => {
            a["nonce"] = json!(hex::encode(nonce));
            a["device"] = json!(device.map(hex::encode));
        }
        None => a["refused"] = json!("too many approvals are pending; try again in two minutes"),
    }
    a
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

/// The frame a target answers an approval `req` with, after `approve` checked
/// it: its own key and its lockdown now (`locked`, read after `approve`).
/// Only a proven same-owner sibling with a readable request learns either;
/// anyone else gets the refusal alone.
pub fn off_answer(
    sibling: bool,
    device: Option<[u8; 32]>,
    req: &Value,
    approve: impl FnOnce() -> Result<(), String>,
    locked: impl FnOnce() -> bool,
) -> Value {
    let mut a = answer(OFF_RESULT, req);
    let not_heard = if !sibling { Some(NOT_A_SIBLING) } else { unreadable(req) };
    if let Some(why) = not_heard {
        a["refused"] = json!(why);
        return a;
    }
    if let Err(why) = approve() {
        a["refused"] = json!(why);
    }
    a["device"] = json!(device.map(hex::encode));
    a["lockdown"] = json!(locked());
    a
}

/// Whether an off result shows lockdown off on the device the link proved
/// (`proven`): it names that key, says lockdown is off now, and refuses
/// nothing. Anything else is a refusal, with the target's reason when it
/// gave one. Pure.
pub fn check_off(result: &Value, proven: Option<[u8; 32]>) -> Result<(), String> {
    if let Some(why) = result["refused"].as_str() {
        return Err(why.to_string());
    }
    let Some(proven) = proven else {
        return Err("the link to that device has no proven key".into());
    };
    if result["device"].as_str() != Some(hex::encode(proven).as_str()) {
        return Err("the answer does not name the device the link reached".into());
    }
    if result["lockdown"].as_bool() != Some(false) {
        return Err("the device did not say its lockdown is off".into());
    }
    Ok(())
}

/// The state frame for siblings.
pub fn state_frame(locked: bool) -> Value {
    json!({ "type": STATE, "lockdown": locked })
}

/// What each sibling link last said of its lockdown: link -> (name, locked).
static STATES: Mutex<Option<HashMap<String, (String, bool)>>> = Mutex::new(None);

/// Record what the sibling `name`, on link `pid`, says of its lockdown.
/// Information only; it goes with the link ([`forget_link`]).
pub fn note_state(pid: &str, name: &str, locked: bool) {
    STATES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(pid.to_string(), (name.to_string(), locked));
}

/// What each sibling last said of its lockdown, by name, over the links for
/// which `live` still holds (a proven same-owner sibling now). A device on
/// two links is locked down if either said so.
pub fn states(live: impl Fn(&str) -> bool) -> HashMap<String, bool> {
    let mut out: HashMap<String, bool> = HashMap::new();
    for (pid, (name, locked)) in STATES.lock().unwrap_or_else(|p| p.into_inner()).iter().flatten() {
        if live(pid) {
            *out.entry(name.clone()).or_default() |= *locked;
        }
    }
    out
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

    fn req(kind: &'static str, id: &str) -> Value {
        request(kind, id, None)
    }

    /// A peer that is not one of the owner's own devices gets no challenge
    /// (so it cannot fill the table) and its approval is not even checked.
    #[test]
    fn a_non_sibling_gets_no_challenge_and_no_hearing() {
        let r = req(CHALLENGE_REQ, "i1");
        assert_eq!(challenge_answer(false, Some([1; 32]), "p", "p", &r)["refused"], NOT_A_SIBLING);
        let mut checked = false;
        let a = off_answer(false, Some([1; 32]), &r, || {
            checked = true;
            Ok(())
        }, || true);
        assert_eq!(a["refused"], NOT_A_SIBLING);
        assert!(!checked);
        let mut read = false;
        let a = off_answer(false, Some([1; 32]), &r, || Ok(()), || {
            read = true;
            true
        });
        assert!(a.get("lockdown").is_none() && a.get("device").is_none() && !read, "a non-sibling learns neither: {a}");
        let c = challenge_answer(true, Some([1; 32]), "p", "p", &r);
        assert_eq!(c["nonce"].as_str().map(str::len), Some(64));
        assert_eq!((c["id"].as_str(), c["v"].as_u64()), (Some("i1"), Some(V)), "the answer echoes the id");
        assert_eq!(off_answer(true, Some([1; 32]), &r, || Err("no".into()), || true)["refused"], "no");
        let ok = off_answer(true, Some([1; 32]), &r, || Ok(()), || false);
        assert_eq!(ok["lockdown"], false);
        assert_eq!(ok["device"], hex::encode([1u8; 32]));
        assert!(ok.get("refused").is_none());
    }

    /// A request of another version, or with no id, is refused unread.
    #[test]
    fn a_request_of_another_version_is_refused() {
        let old = json!({ "type": CHALLENGE_REQ });
        assert_eq!(challenge_answer(true, Some([1; 32]), "p-old", "p-old", &old)["refused"], OTHER_VERSION);
        let mut checked = false;
        let a = off_answer(true, Some([1; 32]), &json!({ "type": OFF, "v": V }), || {
            checked = true;
            Ok(())
        }, || true);
        assert_eq!(a["refused"], OTHER_VERSION);
        assert!(!checked);
        assert!(a.get("lockdown").is_none() && a.get("device").is_none(), "an unread request learns neither: {a}");
    }

    /// A forged result is not success: the daemon reads success only from an
    /// answer that names the device the link proved and says its lockdown
    /// is off, never from a missing refusal.
    #[test]
    fn a_forged_result_is_not_success() {
        let t = [2u8; 32];
        let forged = json!({ "type": OFF_RESULT, "v": V, "id": "i", "ok": true });
        assert!(check_off(&forged, Some(t)).is_err(), "a bare ok is no proof");
        let other = json!({ "v": V, "id": "i", "device": hex::encode([3u8; 32]), "lockdown": false });
        assert!(check_off(&other, Some(t)).unwrap_err().contains("does not name"));
        let still = json!({ "v": V, "id": "i", "device": hex::encode(t), "lockdown": true });
        assert!(check_off(&still, Some(t)).unwrap_err().contains("did not say"));
        let refused = json!({ "device": hex::encode(t), "lockdown": false, "refused": "no" });
        assert_eq!(check_off(&refused, Some(t)), Err("no".into()));
        let real = off_answer(true, Some(t), &req(OFF, "i"), || Ok(()), || false);
        assert_eq!(check_off(&real, Some(t)), Ok(()));
        assert!(check_off(&real, None).is_err());
        // What the daemon tells the CLI: `ok` is its own finding.
        let reply = |v: &Value| crate::daemon_ctl::remote_lockdown_reply(OFF_RESULT, v, Some(t));
        assert_eq!(reply(&forged)["ok"], false, "a forged ok is not passed on");
        assert_eq!(reply(&still)["ok"], false);
        assert_eq!(reply(&real)["ok"], true);
        assert_eq!(reply(&real)["lockdown"], false);
        let c = crate::daemon_ctl::remote_lockdown_reply(CHALLENGE, &json!({ "nonce": "00", "device": hex::encode(t), "ok": false }), Some(t));
        assert_eq!((c["ok"].as_bool(), c["link_device"].as_str()), (Some(true), Some(hex::encode(t).as_str())));
        let c = crate::daemon_ctl::remote_lockdown_reply(CHALLENGE, &json!({ "nonce": "00", "device": hex::encode([3u8; 32]) }), Some(t));
        assert_eq!(c["ok"], false);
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
        let req = |i: u32| serde_json::json!({ "type": CHALLENGE_REQ, "v": V, "id": format!("q{i}") });
        let mut issued = vec![];
        for i in 0..4 {
            for link in ["quota-link-a", "quota-link-b"] {
                let a = challenge_answer(true, Some([1; 32]), link, &r, &req(i));
                if let Some(n) = a["nonce"].as_str() {
                    issued.push((link, n.to_string()));
                }
            }
        }
        assert_eq!(issued.len(), 2, "one device, however many links, holds two at once");
        // Each challenge stays bound to the link that drew it (#1132).
        for (link, n) in &issued {
            let nonce: [u8; 32] = hex::decode(n).unwrap().try_into().unwrap();
            let other = if *link == "quota-link-a" { "quota-link-b" } else { "quota-link-a" };
            assert!(!crate::access_gate::lockdown_challenge_pending(&nonce, Some(other)), "another link of the same device spent it");
            assert!(crate::access_gate::take_lockdown_challenge(&nonce, Some(link)));
        }
    }

    /// The state goes to siblings only, never to another peer.
    #[test]
    fn a_non_owner_peer_never_receives_the_state() {
        let links = [("sib".to_string(), true), ("stranger".to_string(), false)];
        assert_eq!(state_targets(links.iter().map(|(p, s)| (p, *s))), vec!["sib".to_string()]);
        assert_eq!(state_frame(true)["lockdown"], true);
    }

    /// A state goes with its link: once the link ends, or stops being a
    /// proven sibling, `devices` no longer shows it locked down.
    #[test]
    fn a_stale_state_goes_with_its_link() {
        note_state("st-l1", "st-desk", true);
        note_state("st-l2", "st-lap", true);
        assert_eq!(states(|_| true).get("st-desk"), Some(&true));
        assert_eq!(states(|p| p != "st-l2").get("st-lap"), None, "a link no longer a sibling");
        forget_link("st-l1");
        assert_eq!(states(|_| true).get("st-desk"), None, "the link ended");
        assert_eq!(states(|_| true).get("st-lap"), Some(&true));
        forget_link("st-l2");
    }

    /// An answer reaches only the waiter for its link, kind and request id;
    /// an unsolicited one (no id, an id nobody asked for, another version)
    /// is dropped and leaves the real waiter in place.
    #[tokio::test]
    async fn answers_reach_only_their_waiter() {
        let rx = expect("p1", CHALLENGE, "id-1");
        let ans = |id: &str, nonce: &str| json!({ "type": CHALLENGE, "v": V, "id": id, "nonce": nonce });
        assert!(!complete("p2", CHALLENGE, ans("id-1", "x")), "another link");
        assert!(!complete("p1", OFF_RESULT, ans("id-1", "x")), "another kind");
        assert!(!complete("p1", CHALLENGE, json!({ "type": CHALLENGE, "v": V, "nonce": "forged" })), "no id");
        assert!(!complete("p1", CHALLENGE, ans("id-2", "forged")), "an id nobody asked for");
        assert!(!complete("p1", CHALLENGE, json!({ "type": CHALLENGE, "id": "id-1", "nonce": "forged" })), "another version");
        assert!(complete("p1", CHALLENGE, ans("id-1", "x")));
        assert_eq!(rx.await.unwrap()["nonce"], "x");
        assert!(!complete("p1", CHALLENGE, ans("id-1", "again")), "answered once");
    }

    /// An unsolicited result cannot complete or replace a pending wait: two
    /// requests on one link each get their own answer.
    #[tokio::test]
    async fn an_unsolicited_result_completes_nothing() {
        let a = expect("p3", OFF_RESULT, "a");
        let b = expect("p3", OFF_RESULT, "b");
        let forged = json!({ "type": OFF_RESULT, "v": V, "id": "c", "device": "00", "lockdown": false });
        assert!(!complete("p3", OFF_RESULT, forged));
        assert!(complete("p3", OFF_RESULT, json!({ "v": V, "id": "b", "lockdown": true })));
        assert!(complete("p3", OFF_RESULT, json!({ "v": V, "id": "a", "lockdown": false })));
        assert_eq!(a.await.unwrap()["lockdown"], false);
        assert_eq!(b.await.unwrap()["lockdown"], true);
    }

    /// A link that ends wakes its waiters at once.
    #[tokio::test]
    async fn a_link_end_wakes_its_waiters() {
        let rx = expect("p4", CHALLENGE, "x");
        forget_link("p4");
        assert!(rx.await.is_err());
    }
}
