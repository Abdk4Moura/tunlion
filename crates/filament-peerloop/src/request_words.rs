//! A signed request's words (`cli/src/request_words.rs`, included here) for
//! the model's `Asked`, and the `Request` a device signs to ask for a router's
//! network: one copy for the command line and the phone. Pure.

use tunlion_access::requests::Asked;
use tunlion_objects::{DeviceKey, Grant, GrantVerb, Grantee, Object, Prefix, Target};

use crate::access_store::RequestRow;

#[path = "../../../cli/src/request_words.rs"]
mod words;
pub use words::{exit_consequence, exit_warning};

/// [`words::ask_words`] for what a signed request asks.
pub fn ask_words(asker: &str, target: &str, asked: &Asked) -> String {
    let network;
    let ask = match asked {
        Asked::Route(_) if asked.is_exit() => words::Ask::Exit,
        Asked::Route(p) => {
            network = p.to_string();
            words::Ask::Network(&network)
        }
        Asked::Use(v) => match v {
            tunlion_access::Verb::Shell => words::Ask::Shell,
            tunlion_access::Verb::Folders => words::Ask::Folders,
            tunlion_access::Verb::Files => words::Ask::Files,
        },
        Asked::Run { .. } => words::Ask::Run(None),
    };
    words::ask_words(asker, target, ask)
}

/// What a run ask asks, account and all.
pub fn run_words(asker: &str, account: &str, target: &str) -> String {
    words::ask_words(asker, target, words::Ask::Run(Some(account)))
}

/// [`ask_words`] for a held row: a run names its account.
pub fn row_words(asker: &str, target: &str, row: &RequestRow) -> String {
    match &row.run {
        Some((account, _)) => run_words(asker, account, target),
        None => ask_words(asker, target, &row.held.verb),
    }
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
