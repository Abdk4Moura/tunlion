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
/// device now: say so. Told through the one notifier,
/// [`tunlion_client::tell_daemon_access_changed`].
pub(crate) async fn after_change() {
    let members = members_here();
    let dir = crate::platform::Paths::config_dir();
    let reply = match tokio::task::spawn_blocking(move || {
        tunlion_client::tell_daemon_access_changed(&dir, tunlion_client::Confirm::Wait)
    })
    .await
    {
        Ok(reply) => reply,
        Err(_) => crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::CouldNotStart),
    };
    let words = match reply {
        crate::ctl::DaemonReply::Answered(reply) => not_told_words(&members, &keys_of(&reply, "confirmed")),
        _ if members.is_empty() => None,
        crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning) => {
            not_told_words(&members, &[]).map(|w| format!("{w}; no daemon runs here to tell them now"))
        }
        crate::ctl::DaemonReply::Refused(why) => not_told_words(&members, &[]).map(|w| format!("{w}; the daemon here refused: {why}")),
        crate::ctl::DaemonReply::NoAnswer(why) => not_told_words(&members, &[]).map(|w| format!("{w}; {why}")),
    };
    if let Some(words) = words {
        crate::ui::say(&format!("  {words}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
