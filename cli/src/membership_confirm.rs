//! After a membership change is written (a removal, a freeze, a grant, a join
//! by an owned key), the command returns when every member this device holds a
//! link to has CONFIRMED it applied, and names the rest as "not told yet".
//!
//! The daemon does the waiting (`access-sync`): it sends its fingerprint to
//! each live link, asking for the member's own back; a member whose answer
//! equals ours holds the change (anti-entropy hashes the applied store). The
//! wait ends on those answers or on a link dying: no timer. A member with no
//! link here, or whose link died first, is told by gossip when it comes back.

/// The words for the members not confirmed: `None` when every one was. Pure.
pub(crate) fn not_told_words(members: &[([u8; 32], String)], confirmed: &[[u8; 32]]) -> Option<String> {
    let mut names: Vec<&str> = members
        .iter()
        .filter(|(k, _)| !confirmed.contains(k))
        .map(|(_, n)| n.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    let n = names.len();
    (n > 0).then(|| {
        format!(
            "{n} device{} will get the change when {} reconnect{}: {}",
            if n == 1 { "" } else { "s" },
            if n == 1 { "it" } else { "they" },
            if n == 1 { "s" } else { "" },
            names.join(", ")
        )
    })
}

fn keys_of(reply: &serde_json::Value, field: &str) -> Vec<[u8; 32]> {
    reply[field]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .filter_map(|h| hex::decode(h).ok()?.try_into().ok())
        .collect()
}

/// The owner's other devices and join-key members, by the name this device
/// shows them under (the one resolver's list).
fn members_here() -> Vec<([u8; 32], String)> {
    crate::device_names::known_devices()
        .into_iter()
        .filter(|k| !k.is_self)
        .filter_map(|k| k.key.map(|key| (key, k.name)))
        .filter(|(key, _)| crate::device_names::is_mesh_member_key(key))
        .collect()
}

/// Tell the daemon here the store changed, wait for the members to confirm,
/// and say who was not told. With no daemon here nobody is told by this
/// device now: say so.
pub(crate) async fn after_change() {
    let members = members_here();
    let words = match crate::ctl::try_access_sync().await {
        Some(reply) => not_told_words(&members, &keys_of(&reply, "confirmed")),
        None if members.is_empty() => None,
        None => not_told_words(&members, &[]).map(|w| format!("{w}; no daemon runs here to tell them now")),
    };
    if let Some(words) = words {
        crate::ui::say(&format!("  {words}"));
    }
}

/// The store here changed and this command still has work to do (the
/// `add --for device` ceremony signs the Enrol, then waits for the device's
/// acknowledgement): tell the daemon at once, so the members' fanout starts on
/// this write rather than on the daemon's periodic round, and do not wait for
/// their confirmations. With no daemon here there is no one to tell.
pub(crate) async fn store_changed_here() {
    let _ = crate::ctl::notify_access_sync().await;
}

/// [`store_changed_here`] from a blocking signing thread (the ceremony signs
/// off the event loop, where Touch ID may prompt).
pub(crate) fn store_changed_here_blocking() {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.block_on(store_changed_here());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ceremony's Enrol is written in the CLI process; the daemon learns of
    /// it only when told. The one door that signs it tells the daemon right
    /// after the write, so the owner's fanout starts on the write (it waited
    /// 0.3 to 8.6 s for the periodic round on a live netns fleet, 2026-12-19;
    /// telling it from the ceremony loop instead still came about 1.9 s late;
    /// gate: cli/tests/enrol-pickup-gates.sh).
    #[test]
    fn the_ceremony_tells_the_daemon_when_its_enrol_is_written() {
        let src = include_str!("pair_cmd.rs");
        let door = "impl filament_peerloop::pair_host::EnrolSigner for TerminalEnrolSigner";
        assert_eq!(src.matches(door).count(), 1, "one door signs the ceremony's Enrol");
        let body = &src[src.find(door).unwrap()..];
        let body = &body[..body.find("\n}\n").expect("the impl ends")];
        let written = body.find("ps.insert_signed(&signed)").expect("the door writes the Enrol");
        let told = body.find("membership_confirm::store_changed_here_blocking()").expect("the door tells the daemon");
        assert!(written < told, "the daemon is told after the write, in the door itself");
    }

    /// The members a change did not reach are named, sorted, once; a change
    /// every member confirmed says nothing.
    #[test]
    fn the_members_not_confirmed_are_named() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let members = vec![(a, "boxa".to_string()), (b, "boxb".to_string()), (c, "boxc".to_string())];
        assert_eq!(not_told_words(&members, &[a, b, c]), None);
        let words = not_told_words(&members, &[b]).unwrap();
        assert_eq!(words, "2 devices will get the change when they reconnect: boxa, boxc");
        assert_eq!(not_told_words(&members, &[a, b]).unwrap(), "1 device will get the change when it reconnects: boxc");
        assert!(!words.contains("boxb"), "{words}");
    }
}
