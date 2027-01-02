//! A signed request in words, one copy for the command line, the desktop and
//! the phone. Data in, words out: it depends on nothing, so a workspace that
//! links none of the crates includes this file by path. Pure.

/// What a request asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask<'a> {
    /// A device as the exit node.
    Exit,
    /// A router's network, as `192.168.1.0/24`.
    Network(&'a str),
    Shell,
    Folders,
    Files,
}

/// What a request asks, in the words every surface uses.
///
/// - `phone asks to use studio's network 192.168.1.0/24`
/// - `phone asks to use studio as exit node`
/// - `phone asks to open a shell on studio`
pub fn ask_words(asker: &str, target: &str, ask: Ask) -> String {
    let what = match ask {
        Ask::Exit => return format!("{asker} asks to use {target} as exit node"),
        Ask::Network(network) => return format!("{asker} asks to use {target}'s network {network}"),
        Ask::Shell => "open a shell on",
        Ask::Folders => "open folders on",
        Ask::Files => "send files to",
    };
    format!("{asker} asks to {what} {target}")
}

/// What an exit node does to `asker`'s traffic.
pub fn exit_consequence(asker: &str, router: &str) -> String {
    format!("all of {asker}'s internet traffic would go out through {router}")
}

/// The line under an exit ask: what approving it does, and what signs it.
pub fn exit_warning(asker: &str, router: &str) -> String {
    format!("{}; approving needs a passkey, Touch ID or the recovery phrase", exit_consequence(asker, router))
}

/// Why a device that the core gives no way to answer may not.
pub const OWNER_APPROVES_ONLY: &str = "only the owner approves this, with owner proof: approve it on one of the owner's devices";
pub const OWNER_DECLINES_ONLY: &str = "only the owner declines this, with owner proof: decline it on one of the owner's devices";
