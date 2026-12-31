//! A signed request in words, and the `Request` a device signs to ask for a
//! router's network: one copy for the command line and the phone. Pure.

use tunlion_access::requests::Asked;
use tunlion_objects::{DeviceKey, Grant, GrantVerb, Grantee, Object, Prefix, Target};

/// What a request asks, in the words every surface uses.
///
/// - `phone asks to use studio's network 192.168.1.0/24`
/// - `phone asks to use studio as exit node`
/// - `phone asks to open a shell on studio`
pub fn ask_words(asker: &str, target: &str, asked: &Asked) -> String {
    match asked {
        Asked::Route(_) if asked.is_exit() => format!("{asker} asks to use {target} as exit node"),
        Asked::Route(p) => format!("{asker} asks to use {target}'s network {p}"),
        Asked::Use(v) => {
            let what = match v {
                tunlion_access::Verb::Shell => "open a shell on",
                tunlion_access::Verb::Folders => "open folders on",
                tunlion_access::Verb::Files => "send files to",
            };
            format!("{asker} asks to {what} {target}")
        }
    }
}

/// What an exit node does to `asker`'s traffic: the one copy of the sentence.
pub fn exit_consequence(asker: &str, router: &str) -> String {
    format!("all of {asker}'s internet traffic would go out through {router}")
}

/// The line under an exit ask: what approving it does, and what signs it.
pub fn exit_warning(asker: &str, router: &str) -> String {
    format!("{}; approving needs a passkey, Touch ID or the recovery phrase", exit_consequence(asker, router))
}

/// The `Request` device `me` signs to ask to use `router`'s network for
/// `prefix` for `secs` seconds. Its note carries the machine line `ask:route`
/// (or `ask:exit`) and the asked `--for` token `wants`.
pub fn route_request(me: DeviceKey, router: DeviceKey, prefix: Prefix, wants: &str, secs: u64, now: u64) -> Object {
    let word = if prefix.is_empty() { "exit" } else { "route" };
    Object::Request {
        grant: Grant {
            accounts: None,
            intro: None,
            from: Grantee::Device(me),
            verb: GrantVerb::Route(prefix),
            target: Target::Device(router),
            until: Some(now.saturating_add(secs)),
        },
        at: now,
        note: Some(format!("ask:{word} for:{wants}")),
    }
}
