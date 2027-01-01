//! Why a peer said no to a shell-class open, and what to do about it.
//!
//! The acceptor knows the precise cause of a refusal (serving is off, this
//! device holds no grant there, the grant was revoked, the certificate was
//! revoked, the invitation ceiling excludes it, the configured user drop cannot
//! run), and it knows the name it has filed the initiator under. The initiator
//! knows neither, and before this module it guessed: a device with no shell
//! grant on a peer that WAS serving shells read "shell serving is off there;
//! run `tunlion up --shell`", which sent the user to fix the one thing that was
//! already right.
//!
//! So the refusal now carries a reason CODE (`code`) and the acceptor's name for
//! the initiator (`as`) next to the human `err`, and the initiator maps the code
//! to exactly one remedy. Older peers send only `err`; for those the code is
//! recovered from the canonical reason strings below, which are the only
//! strings an acceptor of this build produces for these causes.
//!
//! Wire: additive fields on `l2-close` and `shell-bootstrap-deny`. An older
//! initiator ignores them and still prints `err`.

use serde_json::Value;

// The WIRE vocabulary moved to `filament_peerloop::refusal` with the mount
// endpoint that builds refusals from the library. Every CLI call site keeps its
// old path through this re-export; the remedy/explain text below stays here,
// because it names commands only the CLI accepts.
pub(crate) use filament_peerloop::refusal::{
    Code, Refusal, Reinvite, UNRECOGNIZED_REASON, expires_text, from_frame,
    name_from_reason, reinvite_from_frame, reinvite_from_reason, reinvite_suffix,
};

/// For an expiry, attach the re-invite the owner can run (read from this
/// device's record of the peer). A no-op for every other cause. This stayed in
/// the CLI because it reads `identity_state::reinvite_for`, a host store.
pub(crate) fn with_reinvite_for(mut r: Refusal, idev: Option<&[u8; 32]>) -> Refusal {
    if r.code == Code::Expired && r.reinvite.is_none() {
        r.reinvite = idev.and_then(crate::identity_state::reinvite_for);
    }
    r
}

/// Quote a device name for a copy-pasteable command when it needs it.
/// A name as one command word. Moved to `filament-peerloop::consent`; every
/// caller in this module keeps the same rule.
pub(crate) use filament_peerloop::consent::word;

/// The device that joined this mesh with a join key and is named `peer`
/// here, if `peer` is one: the one resolver turns the name into a key, and
/// the key finds the member.
fn key_member(peer: &str) -> Option<filament_peerloop::authkey_access::KeyMember> {
    let key = crate::device_names::key_named(&crate::device_names::known_devices(), &crate::device_names::given_names_here(), peer)?;
    crate::device_names::key_members_here().into_iter().find(|m| m.device == key)
}

/// What a remedy needs to know about `peer` beyond its name, as data: the
/// hint is printed from it, and an offer to sign the grant can be built from
/// the same facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PeerFacts {
    /// This device and `peer` are both members of this device's mesh, so an
    /// owner-proof grant between them counts. A device that is only paired
    /// with `peer` is not: a grant for it is made under the pairing, on
    /// `peer`. A device that joined with a join key is a member like an
    /// enrolled one.
    pub in_mesh: bool,
    /// The groups of the join key `peer` joined with, if it joined with one.
    pub key_groups: Option<Vec<String>>,
}

/// [`PeerFacts`] for `peer`, read from this device's stores.
pub(crate) fn peer_facts(peer: &str) -> PeerFacts {
    let member = key_member(peer);
    let key_groups = member.as_ref().map(|m| m.groups.clone());
    let theirs = crate::device_names::cert_named(peer).map(|c| c.device_pub).or(member.map(|m| m.device));
    let in_mesh = theirs.is_some_and(|k| in_my_mesh(&k));
    PeerFacts { in_mesh, key_groups }
}

/// Are this device and the device with key `theirs` both members of this
/// device's mesh (so an owner-proof grant between them counts)?
pub(crate) fn in_my_mesh(theirs: &[u8; 32]) -> bool {
    use filament_peerloop::access_store::member_keys;
    let Ok(mine) = crate::overlay::overlay_pubkey_bytes() else { return false };
    crate::access_book::read(|ps| {
        let members = member_keys(ps.store(), Some(&mine), ps.local_state(), crate::identity::now_secs());
        members.contains(&mine) && members.contains(theirs)
    })
    .unwrap_or(false)
}

/// The sentence a plain ssh client is shown when THIS device refuses a login
/// on its built-in ssh server: who (`who`, this device's name for the
/// peer), as which account, why (the refusal's own words, the ones `tunlion
/// shell` prints for it), and what would allow it, from the same grant
/// spelling every remedy uses. One line, no colour: it lands on a plain ssh
/// client's stderr. `named`: the login asked for `account` by name (else it is
/// this device's default account, which a grant with no account covers).
pub(crate) fn ssh_refusal_sentence(r: &Refusal, who: &str, account: &str, named: bool, in_mesh: bool) -> String {
    let here = crate::display_name();
    let why = filament_peerloop::refusal::strip_request_suffix(&r.reason);
    let on = if named { format!("{account}@{here}") } else { here.clone() };
    let allow = match r.code {
        Code::ShellOff | Code::NotGranted | Code::Revoked | Code::OwnerShell if in_mesh => {
            format!("; to allow it, run with owner proof: {}", grant_shell_cmd(&word(who), &word(&on)))
        }
        Code::ShellOff | Code::NotGranted | Code::Revoked | Code::OwnerShell => {
            format!("; to allow it, run on {here}: {}", grant_shell_cmd(&word(who), &word(&on)))
        }
        _ => String::new(),
    };
    format!("tunlion: {who} may not log in to {here} as {account}: {why}{allow}")
}

/// What lets THIS device open a shell on `peer`: for a device of the same
/// mesh, the owner-proof grant; for one it is only paired with, the ask its
/// owner approves there (which is made under the pairing).
pub(crate) fn shell_remedy_command(peer: &crate::device_names::DeviceAddr) -> String {
    let f = peer_facts(peer.address_form());
    if f.in_mesh {
        owner_grant_shell_text(peer, &crate::device_names::this_device_name(), &f)
    } else {
        format!("tunlion shell {} --request", word(&peer.shown()))
    }
}

/// How a grant command names `peer` as its target: a device that joined
/// with a join key in exactly one group by that group (a runner's name lasts
/// only as long as the runner); any other device by the name it has here,
/// including a key-joined one in several groups, where picking one would be
/// a guess. Both are names `grant` resolves; never a key, never a
/// placeholder. Pure.
pub(crate) fn grant_target_for(peer: &crate::device_names::DeviceAddr, key_groups: Option<&[String]>) -> String {
    match key_groups {
        Some([g]) => word(&format!("group:{g}")),
        _ => word(&peer.shown()),
    }
}

/// The owner-proof grant that lets THIS device open a shell on `peer`, as
/// the sentence every refusal prints: that it asks for owner proof (a
/// passkey, the phrase, or the queue), the command, and, for a group, how far
/// it reaches. `me` is this device by the name the owner knows it by (the
/// refusal's `as`: the name `peer` lists it under, as the owner's `devices`
/// does), never this host's name, which no device of the owner's may know.
/// `Engine::groups` puts in a group every device a tag puts there and every
/// device any key joins into it, now and later. No trailing punctuation
/// after the command, so it pastes as printed. Pure.
pub(crate) fn owner_grant_shell_text(peer: &crate::device_names::DeviceAddr, me: &str, f: &PeerFacts) -> String {
    let target = grant_target_for(peer, f.key_groups.as_deref());
    let cmd = grant_shell_cmd(&word(me), &target);
    match target.strip_prefix("group:") {
        Some(g) => format!(
            "with owner proof, on any of its devices: {cmd}  (this covers every device in group {g}, now and later, not only '{peer}')",
            peer = peer.shown()
        ),
        None => format!("with owner proof, on any of its devices: {cmd}"),
    }
}

/// `text` with only its command coloured: from `tunlion ` to the two spaces
/// that start an aside, or to the end. The rest of a sentence is not a
/// command and is not painted as one.
pub(crate) fn paint_command(text: &str) -> String {
    let Some(a) = text.find("tunlion ") else { return text.to_string() };
    let end = text[a..].find("  (").map_or(text.len(), |e| a + e);
    format!("{}{}{}", &text[..a], crate::ui::paint(crate::ui::Tone::Brand, &text[a..end]), &text[end..])
}

/// The grant `peer`'s owner runs ON `peer` to let this device open a shell
/// there: `grant` with no `--on` is that device's own grant, signed by it
/// with no owner proof, and `me` is the name `peer` files this device under
/// (the refusal's `as`). It counts for a member of `peer`'s mesh, and for a
/// paired device under the pairing. Pure.
pub(crate) fn grant_there_cmd(me: &str) -> String {
    format!("tunlion grant {} shell", word(me))
}

/// The grant command that lets `subject` open a shell on `target` (each one
/// command word). One spelling for every remedy; `grant_cmd`'s tests run it.
pub(crate) fn grant_shell_cmd(subject: &str, target: &str) -> String {
    format!("tunlion grant {subject} shell --on {target}")
}

/// The command, run on THIS device, that lets the device known here as
/// `subject` open a shell here.
pub(crate) fn owner_grant_shell_here(subject: &str) -> String {
    grant_shell_cmd(&word(subject), &word(&crate::display_name()))
}

/// The owner-proof command that lets THIS device connect to the services
/// `peer` publishes (a grant on a device covers every service it publishes;
/// which one was refused is not known here). Always the device, never its
/// group: a group target does not cover a device's services (only a
/// `svcgroup:` does), so `--on group:ci` would grant nothing here.
pub(crate) fn owner_grant_connect_on(peer: &crate::device_names::DeviceAddr) -> String {
    format!(
        "run here (it asks for owner proof): tunlion grant {} connect --on {}",
        word(&crate::display_name()),
        word(&peer.shown())
    )
}

/// The peer's refusal as the daemon relayed it, as a typed [`Refused`]: its
/// words and the code and name its frame carried.
pub(crate) fn from_client(said: tunlion_client::PeerRefusal) -> filament_peerloop::refusal::Refused {
    filament_peerloop::refusal::Refused {
        reason: said.reason,
        code: said.code.as_deref().and_then(Code::from_wire),
        as_name: said.as_name,
        rule: None,
    }
}

/// [`explain`] for a refusal the peer sent: its own code and name.
pub(crate) fn explain_refused(verb: &str, peer: &crate::device_names::DeviceAddr, refused: &filament_peerloop::refusal::Refused) -> String {
    explain(verb, peer, &refused.reason, refused.code, refused.as_name.as_deref().or(name_from_reason(&refused.reason).as_deref()))
}

/// The refusal heads: the only place the words "refused" and "denied by" are
/// put in front of a reason. `'peer' refused verb: why`, as printed when a
/// peer said no; `verb refused by 'peer'`, the title of a problem block; and
/// `verb refused: why`, for a path that has no peer name in hand.
pub(crate) fn head(peer: &crate::device_names::DeviceAddr, verb: &str, why: &str) -> String {
    format!("'{peer}' refused {verb}: {why}", peer = peer.shown())
}

/// `'peer' refused: why`, for a refusal before any verb was asked.
pub(crate) fn refused_before_any_verb(peer: &crate::device_names::DeviceAddr, why: &str) -> String {
    format!("'{peer}' refused: {why}", peer = peer.shown())
}

/// `'peer' refused what`: a sentence with its reason on the next line.
pub(crate) fn refused_what(peer: &crate::device_names::DeviceAddr, what: &str) -> String {
    format!("'{peer}' refused {what}", peer = peer.shown())
}

/// `verb refused by 'peer'`: the title over a refusal's remedy.
pub(crate) fn refused_by(verb: &str, peer: &crate::device_names::DeviceAddr) -> String {
    format!("{verb} refused by '{peer}'", peer = peer.shown())
}

/// `verb refused: why`, with no peer to name.
pub(crate) fn bare(verb: &str, why: &str) -> String {
    format!("{verb} refused: {why}")
}

/// The remedy for a refusal by `peer`: (what to do, the exact command, if any).
/// The command is always one the CLI accepts (see the parse test below).
/// `me` is the name `peer` knows this device by (the acceptor's `as`), else
/// this device's own display name, which is what a pairing files it under.
#[cfg(test)]
pub(crate) fn remedy(code: Code, peer: &crate::device_names::DeviceAddr, me: &str) -> (String, Option<String>) {
    remedy_with(code, peer, me, None)
}

/// [`remedy`], with the re-invite read from the refusal's reason string: the
/// one form every path has, so every path gives the same remedy.
pub(crate) fn remedy_from_reason(code: Code, peer: &crate::device_names::DeviceAddr, me: &str, reason: &str) -> (String, Option<String>) {
    remedy_with(code, peer, me, reinvite_from_reason(reason).as_ref())
}

/// [`remedy`], with what the acceptor said about an ended invitation.
pub(crate) fn remedy_with(
    code: Code,
    peer: &crate::device_names::DeviceAddr,
    me: &str,
    reinvite: Option<&Reinvite>,
) -> (String, Option<String>) {
    remedy_for_device(code, peer, me, reinvite, this_device_was_a_member())
}

/// Was THIS device ever a mesh member (its own access store)? The imperative
/// shell around [`remedy_code`]. Unit tests see a device that never was one, so
/// no test's answer depends on another test's config dir; `remedy_code` and
/// [`remedy_for_device`] are tested for both answers.
#[cfg(not(test))]
fn this_device_was_a_member() -> bool {
    crate::auth_keys::ever_a_member()
}
#[cfg(test)]
fn this_device_was_a_member() -> bool {
    false
}

/// The code whose remedy fits THIS device. An ended access (`Expired`, or a
/// key membership's `MembershipEnded`) on a device that was never a mesh
/// member here was an invitation's or a pairing's end: the invitation's
/// re-admission steps. On a mesh member (enrolled, key-joined, departed) it
/// never advises a reset: that would wipe an enrolled device. Pure.
pub(crate) fn remedy_code(code: Code, ever_a_member: bool) -> Code {
    match code {
        Code::Expired | Code::MembershipEnded if ever_a_member => Code::MembershipEnded,
        Code::Expired | Code::MembershipEnded => Code::Expired,
        c => c,
    }
}

/// [`remedy_with`] for a device whose mesh membership history is given.
pub(crate) fn remedy_for_device(
    code: Code,
    peer: &crate::device_names::DeviceAddr,
    me: &str,
    reinvite: Option<&Reinvite>,
    ever_a_member: bool,
) -> (String, Option<String>) {
    remedy_for(code, peer, me, reinvite, ever_a_member, &peer_facts(peer.address_form()))
}

/// [`remedy_for_device`] with what is known about `peer` given. Pure but for
/// this device's name.
pub(crate) fn remedy_for(
    code: Code,
    peer: &crate::device_names::DeviceAddr,
    me: &str,
    reinvite: Option<&Reinvite>,
    ever_a_member: bool,
    facts: &PeerFacts,
) -> (String, Option<String>) {
    let code = remedy_code(code, ever_a_member);
    let me_w = word(me);
    match code {
        // Not a grant (nothing to grant to an ended principal) and not the
        // ceiling re-enrolment (the ceiling was fine): the same invitation
        // again, with the same capabilities and the same lifetime.
        // ONE remedy for an expiry, whichever verb met it: exec knew the
        // re-invite (ceiling + lifetime) and printed the steps, forward only
        // had the reason string and said "with a fresh invitation". The steps
        // are the same either way; only the add line's --allow/--expires need
        // the acceptor's record, and are left at their defaults without it.
        Code::Expired => (
            format!(
                "the invitation or pairing that admitted this device has ended, so '{peer}' refuses everything from it. Only its owner can admit it again:\n    {}",
                reinvite_steps(peer, &me_w, reinvite).join("\n    "),
                peer = peer.shown()
            ),
            None,
        ),
        // What the access rested on ended: a key membership (a runner that
        // left, a key that expired, an admission that lapsed), an enrolment
        // or an introduction. Nothing to run on THIS device, and never a
        // reset: this device may be an enrolled member (dvps), and a reset
        // would wipe it. The owner restores access, or a new runner joins.
        Code::MembershipEnded => (
            format!(
                "what this access rested on has ended on '{peer}': a membership through a join key (the device left, its key expired or its admission lapsed), an enrolment, or an introduction. Nothing on this device needs to change. A runner that left does not come back: start a new one from a fresh config directory. Otherwise its owner can grant access again with owner proof.",
                peer = peer.shown()
            ),
            None,
        ),
        // A grant is a signed object: on that device (`tunlion grant <device>
        // shell` there), or with owner proof for a member of the mesh.
        Code::ShellOff | Code::NotGranted if facts.in_mesh => (
            format!(
                "this device holds no shell grant on '{peer}'. Its owner can grant one {}",
                owner_grant_shell_text(peer, me, facts),
                peer = peer.shown()
            ),
            None,
        ),
        // Only paired with it: an owner-proof grant would rest on no
        // introduction there. What works is an ask its owner approves there,
        // or pairing again with shell allowed.
        Code::ShellOff | Code::NotGranted => (
            format!(
                "this device holds no shell grant on '{peer}'. Ask for one (tunlion shell {} --request), or its owner runs on '{peer}': {}  (or pairs this device again there with `tunlion add --for person --allow transfer,shell`)",
                word(&peer.shown()),
                grant_there_cmd(me),
                peer = peer.shown()
            ),
            None,
        ),
        Code::TunnelOff if facts.in_mesh => (
            format!(
                "this device holds no grant to open that port on '{peer}'. Its owner can grant it what '{peer}' publishes: {}",
                owner_grant_connect_on(peer),
                peer = peer.shown()
            ),
            None,
        ),
        Code::TunnelOff => (
            format!(
                "this device holds no grant to open that port on '{peer}'. Its owner can share that port with this device there; a pairing grants only what it allowed.",
                peer = peer.shown()
            ),
            None,
        ),
        Code::Revoked => (
            format!(
                "shell for this device was revoked on '{peer}', or switched off there. Only its owner can restore it.",
                peer = peer.shown()
            ),
            None,
        ),
        Code::CertRevoked => (
            format!(
                "'{peer}' froze or revoked this device. Only its owner can lift a freeze, with owner proof.",
                peer = peer.shown()
            ),
            None,
        ),
        // Not one command: a grant cannot widen a ceiling, and a joined device
        // refuses a second invitation while it holds the first, so
        // `add --for <me> --allow shell` alone dead-ended on this device. The
        // steps that work are the full re-enrolment, each on the machine that
        // runs it (cli/tests/reenrol-advice-gates.sh follows them).
        Code::OwnerShell => (
            format!(
                "'{peer}' is a primary device: it opens a shell only to a device granted one on '{peer}' itself. Its owner can grant '{me}' a shell there; nothing on this device needs to change.",
                peer = peer.shown()
            ),
            None,
        ),
        Code::Ceiling => (
            format!(
                "shell is outside this device's invitation ceiling, and a grant cannot widen one. \
                 To give it shell, enrol it again with shell in its invitation:\n    \
                 {}",
                ceiling_steps(peer, &me_w).join("\n    ")
            ),
            None,
        ),
        // The reason names the lock that refused; no command here changes it.
        Code::Account => (String::new(), None),
        Code::UserDropUnavailable => (
            format!(
                "'{peer}' is set to run shells as a separate account (--shell-user), which needs it to run as root. On '{peer}', restart `tunlion up` as root, or drop --shell-user.",
                peer = peer.shown()
            ),
            None,
        ),
        // No grant can fix this and no command run here can either: the
        // acceptor holds no record of this device, so only its owner can let
        // it back in, by pairing or enrolling it again.
        Code::Unrecognized => (
            format!(
                "'{peer}' holds no record of this device (it was forgotten there), so no grant applies. Only the owner of '{peer}' can let it back in, by pairing or enrolling it again.",
                peer = peer.shown()
            ),
            None,
        ),
        Code::StaleCert => (
            format!(
                "'{peer}' rejected this device's certificate because it is not signed by the current owner authority.\n  \
                 To re-enrol this device (keeping its key):\n    \
                 1. On '{peer}': tunlion add {me_w}\n    \
                 2. Here: tunlion join <code>",
                 peer = peer.shown()
            ),
            None,
        ),
        // Nothing granted anywhere lifts a lockdown, and no request reaches a
        // card: only someone at that device turns it off. Files still work.
        Code::Lockdown => (lockdown_text(peer), None),
        // Nothing is wrong with this device or its access: the peer could
        // not decide while another program there held its store.
        Code::Busy => (
            format!("'{peer}' could not decide just now: another program there holds its access store. Try again in a moment.", peer = peer.shown()),
            None,
        ),
    }
}

/// The lockdown refusal (requests spec 2.6): what the target refuses, who can
/// turn it off and the command they run there, then the files line. It does
/// not say what kind of device the target is. Pure.
pub(crate) fn lockdown_text(peer: &crate::device_names::DeviceAddr) -> String {
    lockdown_lines(peer).join("\n")
}

/// [`lockdown_text`] as its two lines, for a caller that indents them.
pub(crate) fn lockdown_lines(peer: &crate::device_names::DeviceAddr) -> [String; 2] {
    let text = lockdown_text_raw(peer);
    let (a, b) = text.split_once('\n').unwrap_or((&text, ""));
    [a.to_string(), b.to_string()]
}

/// The lockdown text when `reason` is a lockdown refusal, else `None`.
pub(crate) fn lockdown_refusal(peer: &crate::device_names::DeviceAddr, refused: &filament_peerloop::refusal::Refused) -> Option<[String; 2]> {
    (refused.code == Some(Code::Lockdown)).then(|| lockdown_lines(peer))
}

fn lockdown_text_raw(peer: &crate::device_names::DeviceAddr) -> String {
    lockdown_text_for(peer, is_own_device(peer.address_form()))
}

/// The lockdown refusal for `peer`: the command that turns it off from here
/// only when `peer` is one of this device's owner's own devices (C4); anyone
/// else reads that only its owner can. Pure.
pub(crate) fn lockdown_text_for(peer: &crate::device_names::DeviceAddr, own: bool) -> String {
    let w = word(&peer.shown());
    let way = if own {
        format!("To turn it off from your own device:  {LOCKDOWN_OFF_CMD} --device {w}")
    } else {
        "Only its owner can turn lockdown off.".to_string()
    };
    format!("{peer} is in lockdown, so it refuses shells and folders. {way}\nSending files still works:  tunlion send <file> --to {w}", peer = peer.shown())
}

/// Whether `peer` is one of the devices of this device's own owner: the
/// access store says the owner enrolled it.
#[cfg(not(test))]
fn is_own_device(peer: &str) -> bool {
    crate::device_names::owner_device_named(peer)
}
#[cfg(test)]
fn is_own_device(_peer: &str) -> bool {
    true
}

/// The command that turns lockdown off, printed exactly as it parses
/// (`{lockdown_off_cmd}` in the requests spec).
pub(crate) const LOCKDOWN_OFF_CMD: &str = "tunlion set lockdown off";

/// The re-enrolment that widens this device's ceiling, as `on X:  command`
/// lines in the order they must run. `--allow` replaces the default ceiling,
/// so the defaults (transfer, mount) are carried over.
///
/// Every command runs EXACTLY as printed from a script: the confirmations
/// carry `-y`/`--yes` (a pipe has no terminal to answer them, and the old
/// `add` and `down` lines failed there), and the last step starts the daemon
/// again, without which the next `exec` waited 45 s for a device that was
/// not listening. The one line that is not a command (moving the invitation)
/// is in parentheses. cli/tests/reenrol-advice-gates.sh runs these lines.
pub(crate) fn ceiling_steps(peer: &crate::device_names::DeviceAddr, me: &str) -> Vec<String> {
    let invite = format!("{me}-invite.txt");
    let (mw, iw) = (word(me), word(&invite));
    let owner = format!("on '{peer}':", peer = peer.shown());
    let here = "on this device:".to_string();
    let w = owner.len().max(here.len());
    let pad = " ".repeat(w);
    vec![
        format!("{owner:<w$}  tunlion devices forget {mw} -y"),
        format!("{pad}  tunlion add --for {mw} --allow transfer,mount,shell --out {iw} --yes"),
        format!("{pad}  (copy {invite} to this device)"),
        format!("{here:<w$}  tunlion down -y"),
        format!("{pad}  tunlion reset -y"),
        format!("{pad}  tunlion join --invite-file {iw} --name {mw}"),
        format!("{pad}  tunlion up --detach"),
    ]
}

/// The steps that admit an expired device again, each on the machine that
/// runs it, preserving its capabilities and its lifetime. The forget frees the
/// name; the device must reset, because a joined device refuses a second
/// invitation while it holds the first.
/// Why the reset: `join` refuses on a device that still holds a device
/// certificate (identity_flow::join_cmd), and an expired guest still holds
/// its old one. Without the acceptor's record of the invitation (`r` None)
/// the add line keeps its defaults rather than guessing the capabilities.
pub(crate) fn reinvite_steps(peer: &crate::device_names::DeviceAddr, me: &str, r: Option<&Reinvite>) -> Vec<String> {
    let invite = format!("{me}-invite.txt");
    let (mw, iw) = (word(me), word(&invite));
    let owner = format!("on '{peer}':", peer = peer.shown());
    let here = "on this device:".to_string();
    let w = owner.len().max(here.len());
    let pad = " ".repeat(w);
    let same = r
        .map(|r| {
            let allow = if r.ceiling.is_empty() { String::new() } else { format!(" --allow {}", r.ceiling.join(",")) };
            format!("{allow} --expires {}", expires_text(r.lifetime))
        })
        .unwrap_or_default();
    vec![
        format!("{owner:<w$}  tunlion devices forget {mw} -y"),
        format!("{pad}  tunlion add --for {mw}{same} --out {iw} --yes"),
        format!("{pad}  (copy {invite} to this device)"),
        format!("{here:<w$}  tunlion down -y"),
        format!("{pad}  tunlion reset -y"),
        format!("{pad}  tunlion join --invite-file {iw} --name {mw}"),
        format!("{pad}  tunlion up --detach"),
    ]
}

/// The refusal for access that ended, at its own end or by its owner:
/// "'mac' refused exec: your shell access on 'mac' ended at 16:05 UTC" (or
/// "... was ended by its owner", the one sentence of
/// [`filament_peerloop::refusal::access_ended_sentence`]), then one line on
/// how to ask again. Never the revoked-certificate text, which is for a
/// device cut from the mesh, and never the "no shell access" block, which is
/// for access there never was. Pure.
pub(crate) fn ended_text(
    verb: &str,
    peer: &crate::device_names::DeviceAddr,
    action: &str,
    end: filament_peerloop::access_gate::GrantEnded,
    now: u64,
) -> String {
    let said = filament_peerloop::refusal::access_ended_sentence(action, &peer.shown(), end, now);
    let head = head(peer, verb, &said);
    let (text, ask) = ended_remedy(verb, peer, action);
    format!("{head}\n  {text} {ask}")
}

/// The remedy for access that ended: how to ask again for the grant that
/// ended (`action`), whichever verb met the end. A forward to a port that
/// rode the shell grant asks for the shell, as exec does. Pure.
pub(crate) fn ended_remedy(verb: &str, peer: &crate::device_names::DeviceAddr, action: &str) -> (String, String) {
    let ask = if action == "shell" && verb == "exec" {
        format!("run the same exec again with --request after the device name, or: {}", crate::access_ask::ask_cmd(&peer))
    } else if action == "shell" {
        crate::access_ask::ask_cmd(&peer)
    } else {
        format!("ask its owner to grant {action} again, on '{peer}'", peer = peer.shown())
    };
    ("To ask for it again,".to_string(), ask)
}

/// This device as the refusing device's owner knows it, for a command the
/// owner runs: the refusal's `as`, unless that is only a key name (a device
/// known there by its key, a join-key member), then the name the refusal's
/// words give it (the owner's listing name, `Refusal::from_verdict_named`),
/// else this device's own name. Pure but for the last.
pub(crate) fn me_as_listed(as_name: Option<&str>, reason: &str) -> String {
    let keyish = |n: &str| filament_peerloop::device_ref::DeviceRef::is_key_name(n);
    let said = name_from_reason(reason).filter(|n| !keyish(n));
    match as_name {
        Some(a) if !keyish(a) => a.to_string(),
        Some(a) => said.unwrap_or_else(|| a.to_string()),
        None => said.unwrap_or_else(crate::device_names::this_device_name),
    }
}

/// [`explain`] from a whole refusal frame: the code, the acceptor's name for
/// us, and (for an expiry) the re-invite it sent.
pub(crate) fn explain_frame(verb: &str, peer: &crate::device_names::DeviceAddr, v: &Value, reason_key: &str) -> String {
    let reason = v[reason_key].as_str().unwrap_or("closed");
    let (code, as_name) = from_frame(v, reason_key);
    explain_with(verb, peer, reason, code, as_name.as_deref(), reinvite_from_frame(v).as_ref())
}

/// One user-facing explanation: "<verb> refused by 'peer': reason" plus the
/// matching remedy. `as_name` falls back to this device's display name.
pub(crate) fn explain(verb: &str, peer: &crate::device_names::DeviceAddr, reason: &str, code: Option<Code>, as_name: Option<&str>) -> String {
    explain_with(verb, peer, reason, code, as_name, None)
}

pub(crate) fn explain_with(
    verb: &str,
    peer: &crate::device_names::DeviceAddr,
    reason: &str,
    code: Option<Code>,
    as_name: Option<&str>,
    reinvite: Option<&Reinvite>,
) -> String {
    // Requests go by key; the sentence names the device.
    let shown = peer.shown();
    let peer = shown.as_str();
    let Some(code) = code else {
        return head(&crate::device_names::DeviceAddr::new(peer), verb, &reason);
    };
    // Lockdown: the spec's sentence replaces the wire's "this device is in
    // lockdown" (here the target is, not this device), with no remedy list.
    if code == Code::Lockdown {
        return lockdown_text(&crate::device_names::DeviceAddr::new(peer));
    }
    // One sentence: the lock that refused, from the acceptor's own words.
    if code == Code::Account {
        return head(&crate::device_names::DeviceAddr::new(peer), verb, &reason);
    }
    // An older peer's "serving is off" carried its own (wrong) command, which
    // would sit above the right one; say the cause in this build's words.
    let reason = match code {
        Code::ShellOff | Code::TunnelOff => Refusal::new(code, None).reason,
        _ => reason.to_string(),
    };
    // Access that reached its end on schedule says so, with when: it is not
    // a revoke, and the remedy is asking again (#881).
    if let Some((action, end)) = filament_peerloop::refusal::grant_ended_from_reason(&reason) {
        return ended_text(verb, &crate::device_names::DeviceAddr::new(peer), &action, end, crate::capability::now_secs());
    }
    let head = head(&crate::device_names::DeviceAddr::new(peer), verb, &reason);
    let me = me_as_listed(as_name, &reason);
    // The frame's fields when it had them, else what the reason carries:
    // the same acceptor record either way.
    let reinvite = reinvite.cloned().or_else(|| reinvite_from_reason(&reason));
    match remedy_with(code, &crate::device_names::DeviceAddr::new(peer), &me, reinvite.as_ref()) {
        (text, Some(cmd)) => format!("{head}\n  {text}\n    {cmd}"),
        (text, None) => format!("{head}\n  {text}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Code; 15] = [
        Code::ShellOff,
        Code::TunnelOff,
        Code::NotGranted,
        Code::Revoked,
        Code::CertRevoked,
        Code::OwnerShell,
        Code::Ceiling,
        Code::UserDropUnavailable,
        Code::Account,
        Code::Unrecognized,
        Code::Expired,
        Code::MembershipEnded,
        Code::Lockdown,
        Code::StaleCert,
        Code::Busy,
    ];

    /// An ended membership (a key member that left, expired or lapsed; an
    /// ended enrolment or introduction) is refused with its own code, and its
    /// remedy never tells the asking device to reset or join again: that
    /// device may be an enrolled member, and a reset would wipe it.
    /// The lockdown refusal is the requests spec's 2.6 text: no card, who
    /// can turn it off and the command they run there, then the files line;
    /// it says nothing of what kind of device the target is.
    #[test]
    fn a_lockdown_refusal_names_the_way_off_and_files() {
        let (text, cmd) = remedy_for(Code::Lockdown, &crate::device_names::DeviceAddr::new("desk"), "laptop", None, true, &PeerFacts::default());
        assert_eq!(cmd, None);
        assert_eq!(
            text,
            "desk is in lockdown, so it refuses shells and folders. To turn it off from your own device:  tunlion set lockdown off --device desk\nSending files still works:  tunlion send <file> --to desk"
        );
        assert!(!text.contains("primary"), "{text}");
        assert!(<crate::Cli as clap::Parser>::try_parse_from(LOCKDOWN_OFF_CMD.split_whitespace()).is_ok());
        let remote = format!("{LOCKDOWN_OFF_CMD} --device desk");
        assert!(<crate::Cli as clap::Parser>::try_parse_from(remote.split_whitespace()).is_ok());
        // Anyone but the owner's own devices reads prose, no command.
        let other = lockdown_text_for(&crate::device_names::DeviceAddr::new("desk"), false);
        assert!(other.contains("Only its owner can turn lockdown off.") && !other.contains("--device"), "{other}");
        let wire = filament_peerloop::refusal::Refusal::from_verdict(
            filament_peerloop::access_gate::Verdict::refused(tunlion_access::Reason::Lockdown),
            "shell",
            None,
        );
        assert_eq!(wire.code, Code::Lockdown);
    }

    #[test]
    fn an_ended_membership_never_advises_a_reset() {
        let _cfg = crate::tests::scratch_config_dir("an_ended_membership_never_advises_a_rese");
        let r = Refusal::from_verdict(
            filament_peerloop::access_gate::Verdict::refused(tunlion_access::Reason::Cascade),
            "shell",
            Some("dvps".into()),
        );
        assert_eq!(r.code, Code::Expired);
        let (text, cmd) =
            remedy_for_device(r.code, &crate::device_names::DeviceAddr::new("e6d8ea7639d488fdb004"), "dvps", reinvite_from_reason(&r.reason).as_ref(), true);
        assert!(cmd.is_none());
        for bad in ["reset", "join --invite-file", "invitation", "tunlion down"] {
            assert!(!text.contains(bad), "{bad}: {text}");
        }
        assert!(text.contains("e6d8ea7639d488fdb004"), "{text}");
    }

    /// The same ended chain on a device that was never a mesh member (it was
    /// admitted by an invitation or a pairing) gets the invitation's
    /// re-admission steps, the same for every verb (exec, forward).
    #[test]
    fn an_ended_chain_on_an_invited_device_gives_the_invitation_steps() {
        let _cfg = crate::tests::scratch_config_dir("an_ended_chain_on_an_invited_device_give");
        assert_eq!(remedy_code(Code::MembershipEnded, false), Code::Expired);
        assert_eq!(remedy_code(Code::Expired, false), Code::Expired);
        assert_eq!(remedy_code(Code::Expired, true), Code::MembershipEnded);
        assert_eq!(remedy_code(Code::MembershipEnded, true), Code::MembershipEnded);
        assert_eq!(remedy_code(Code::NotGranted, false), Code::NotGranted);
        let expired = remedy_for_device(Code::Expired, &crate::device_names::DeviceAddr::new("alpha"), "guest", None, false);
        for what in ["shell", "forward"] {
            let r = Refusal::from_verdict(
                filament_peerloop::access_gate::Verdict::refused(tunlion_access::Reason::Cascade),
                what,
                Some("guest".into()),
            );
            let got = remedy_for_device(r.code, &crate::device_names::DeviceAddr::new("alpha"), "guest", reinvite_from_reason(&r.reason).as_ref(), false);
            assert_eq!(got, expired, "{what}");
            for step in ["tunlion devices forget ", "tunlion add --for ", "tunlion reset -y", "tunlion join --invite-file ", "tunlion up --detach"] {
                assert!(got.0.contains(step), "{what} lacks {step}: {}", got.0);
            }
            assert!(!got.0.contains("with a fresh invitation"), "{}", got.0);
        }
    }

    /// A shell an owner device refused for want of a grant reads, on every
    /// path, as prose naming both devices, with no command and no key.
    #[test]
    fn an_owner_device_refusal_names_devices_and_prints_no_command() {
        let _cfg = crate::tests::scratch_config_dir("an_owner_device_refusal_names_devices_an");
        let v = filament_peerloop::access_gate::Verdict::refused(tunlion_access::Reason::OwnerShell);
        let r = filament_peerloop::refusal::Refusal::from_verdict(v, "shell", Some("laptop".into()));
        assert_eq!(r.code, Code::OwnerShell);
        let text = explain("exec", &crate::device_names::DeviceAddr::new("desk"), &r.reason, Some(r.code), Some("laptop"));
        let want = "'desk' is a primary device: it opens a shell only to a device granted one on 'desk' itself. Its owner can grant 'laptop' a shell there; nothing on this device needs to change.";
        assert_eq!(text.lines().nth(1).map(str::trim), Some(want), "{text}");
        assert_eq!(text.lines().count(), 2, "one head and one line of prose: {text}");
        assert!(!text.contains("tunlion "), "no command to copy: {text}");
        assert_eq!(remedy_from_reason(r.code, &crate::device_names::DeviceAddr::new("desk"), "laptop", &r.reason), (want.to_string(), None));
        // Any other missing grant keeps its own remedy.
        let none = filament_peerloop::refusal::Refusal::from_verdict(
            filament_peerloop::access_gate::Verdict::refused(tunlion_access::Reason::NoGrant),
            "shell",
            Some("laptop".into()),
        );
        assert_eq!(none.code, Code::NotGranted);
        assert_ne!(remedy_from_reason(none.code, &crate::device_names::DeviceAddr::new("desk"), "laptop", &none.reason).0, want);
    }

    #[test]
    fn a_missing_grant_is_not_reported_as_serving_off() {
        let _cfg = crate::tests::scratch_config_dir("a_missing_grant_is_not_reported_as_servi");
        let r = Refusal::from_verdict(
            filament_peerloop::access_gate::Verdict::refused(tunlion_access::Reason::NoGrant),
            "shell",
            Some("p1-b".into()),
        );
        assert_eq!(r.code, Code::NotGranted);
        assert!(!r.reason.contains("serving is off"), "{}", r.reason);
        assert!(r.reason.contains("not granted"), "{}", r.reason);
        let msg = explain("exec", &crate::device_names::DeviceAddr::new("p1-a"), &r.reason, Some(r.code), r.as_name.as_deref());
        // p1-a is not in this (empty) mesh: only paired, so the remedy is the
        // ask its owner approves, or pairing again, never an owner-proof grant
        // that would rest on no introduction there.
        assert!(msg.contains("tunlion shell p1-a --request"), "{msg}");
        assert!(msg.contains("tunlion add --for person --allow transfer,shell"), "{msg}");
        // The grant that does work: run on p1-a itself, naming this device as
        // p1-a files it. shell-gates gateA1b runs the printed line as typed on
        // the refusing device, and gateB opens the shell through that grant.
        assert!(msg.contains("its owner runs on 'p1-a': tunlion grant p1-b shell"), "{msg}");
        assert!(!msg.contains(" --on "), "no owner-proof grant for a device outside the mesh: {msg}");
        assert!(!msg.contains("pending add grant"), "{msg}");
        assert!(!msg.contains("up --shell"), "{msg}");
    }

    /// #881: what the person reads for each cause. A lapse says it ended
    /// and when, with how to ask again; a revoked grant says the grant was
    /// revoked; only a freeze or revoked certificate says so and names
    /// `unfreeze`.
    #[test]
    fn a_lapse_reads_as_an_end_and_only_a_cert_revoke_as_a_revoked_certificate() {
        let _cfg = crate::tests::scratch_config_dir("a_lapse_reads_as_an_end_and_only_a_cert_");
        let now = 1_796_032_800; // Mon 30 Nov 10:00 UTC
        let reason = filament_peerloop::refusal::owner_grant_ended_reason("shell", now - 300);
        let lapse = explain("exec", &crate::device_names::DeviceAddr::new("work-macbook-pro"), &reason, Some(Code::NotGranted), Some("dvps"));
        assert!(lapse.starts_with("'work-macbook-pro' refused exec: your shell access on 'work-macbook-pro' ended at "), "{lapse}");
        assert!(lapse.contains("To ask for it again") && lapse.contains("tunlion shell work-macbook-pro --request"), "{lapse}");
        assert!(!lapse.contains("froze"), "{lapse}");
        assert_eq!(lapse.lines().count(), 2, "one sentence and one line of how to ask again: {lapse}");
        assert_eq!(
            ended_text("exec", &crate::device_names::DeviceAddr::new("mac"), "shell", filament_peerloop::access_gate::GrantEnded::At(now - 300), now).lines().next().unwrap(),
            "'mac' refused exec: your shell access on 'mac' ended at 09:55 UTC"
        );
        // End now on a live grant reads as an end, in the same one sentence
        // (agent demo 2027-01-01: it read "shell not granted to '0af3c...'
        // here" and four lines of remedies naming this host).
        let by_owner = filament_peerloop::refusal::owner_grant_revoked_reason("shell");
        let ended = explain("exec", &crate::device_names::DeviceAddr::new("build-box"), &by_owner, Some(Code::NotGranted), Some("agent"));
        assert_eq!(ended.lines().next().unwrap(), "'build-box' refused exec: your shell access on 'build-box' was ended by its owner");
        assert_eq!(ended.lines().count(), 2, "{ended}");
        assert!(!ended.contains("not granted") && !ended.contains("No shell access"), "{ended}");
        // The live close for a withdrawn grant: a revoke of the grant.
        let withdrawn = explain("exec", &crate::device_names::DeviceAddr::new("mac"), crate::capability::REVOKED_REASON, Some(Code::Revoked), Some("dvps"));
        assert!(withdrawn.contains("shell for this device was revoked on 'mac'"), "{withdrawn}");
        assert!(!withdrawn.contains("froze"), "{withdrawn}");
        // A freeze or revoked certificate, and only that, says so.
        let cert = explain("exec", &crate::device_names::DeviceAddr::new("mac"), "device revoked", Some(Code::CertRevoked), Some("dvps"));
        assert!(cert.contains("froze or revoked this device") && cert.contains("owner proof"), "{cert}");
        // Never granted: the plain missing grant.
        let never = explain("exec", &crate::device_names::DeviceAddr::new("mac"), "shell not granted to 'dvps' here", Some(Code::NotGranted), None);
        assert!(!never.contains("ended at") && !never.contains("froze"), "{never}");
        // The heads-up a command prints before an end.
        let note = crate::exec_send::ends_soon_line(&crate::device_names::DeviceAddr::new("mac"), now + 8 * 60, now);
        assert_eq!(note, "note: your shell access on 'mac' ends in 8 min, at 10:08 UTC. After that, ask again: the same exec with --request after the device name, or tunlion shell mac --request");
    }


    /// E3: "refused exec: shell serving is off there; run `tunlion up --shell`
    /// on that device" followed by "grant this device: tunlion grant alpha
    /// shell" was two contradictory fixes. Serving is off exactly when no
    /// device holds a grant, so the
    /// grant is the one fix, and the reason says why rather than prescribing
    /// a different command.
    #[test]
    fn serving_off_says_why_and_gives_only_the_grant() {
        let _cfg = crate::tests::scratch_config_dir("serving_off_says_why_and_gives_only_the_");
        for (code, reason) in [
            (Code::ShellOff, crate::capability::SHELL_OFF_REASON),
            (Code::TunnelOff, crate::capability::TUNNEL_OFF_REASON),
        ] {
            assert!(!reason.contains("up --shell"), "{reason}");
            assert!(!reason.contains("TUNLION_L2"), "{reason}");
            let msg = explain("exec", &crate::device_names::DeviceAddr::new("beta"), reason, Some(code), Some("alpha"));
            assert!(!msg.contains("up --shell"), "{msg}");
            // beta is only paired here (no mesh): the ask and pairing again,
            // or (a port) its owner sharing it; no owner-proof grant.
            assert!(!msg.contains(" --on "), "no owner-proof grant for a device outside the mesh: {msg}");
            if code == Code::ShellOff {
                assert!(msg.contains("tunlion shell beta --request"), "{msg}");
            } else {
                assert!(msg.contains("share that port"), "{msg}");
            }
        }
    }

    /// The ceiling remedy is a sequence, and every step in it is a command the
    /// CLI accepts, in the order that works: the old single step (`add --for
    /// <me> --allow shell`) produced an invitation the joined device refused.
    #[test]
    fn the_ceiling_remedy_is_the_full_reenrolment_and_every_step_parses() {
        let _cfg = crate::tests::scratch_config_dir("the_ceiling_remedy_is_the_full_reenrolme");
        use clap::Parser;
        let steps = ceiling_steps(&crate::device_names::DeviceAddr::new("p1-a"), "p1-b");
        let cmds: Vec<String> = steps
            .iter()
            .filter_map(|l| l.find("tunlion ").map(|i| l[i..].to_string()))
            .collect();
        assert_eq!(
            cmds,
            [
                "tunlion devices forget p1-b -y",
                "tunlion add --for p1-b --allow transfer,mount,shell --out p1-b-invite.txt --yes",
                "tunlion down -y",
                "tunlion reset -y",
                "tunlion join --invite-file p1-b-invite.txt --name p1-b",
                "tunlion up --detach",
            ]
        );
        // Every line is a command or a parenthesised instruction: nothing a
        // script would run by mistake.
        for l in &steps {
            assert!(l.contains("tunlion ") || l.trim_start().starts_with('(') || l.contains("  ("), "{l}");
        }
        for cmd in &cmds {
            let argv: Vec<&str> = cmd.split_whitespace().collect();
            assert!(crate::Cli::try_parse_from(&argv).is_ok(), "step does not parse: {cmd}");
        }
        assert!(steps[0].contains("on 'p1-a':") && steps[3].contains("on this device:"));
        let msg = explain("exec", &crate::device_names::DeviceAddr::new("p1-a"), crate::capability::CEILING_REASON, Some(Code::Ceiling), Some("p1-b"));
        for cmd in &cmds {
            assert!(msg.contains(cmd.as_str()), "{msg}");
        }
    }

    /// An expired device is told it EXPIRED and when, never that the
    /// capability is outside its ceiling, and its remedy is the same
    /// invitation again: the original caps (no mount added) and --expires.
    #[test]
    fn an_expiry_names_the_time_and_reinvites_with_the_same_caps() {
        let _cfg = crate::tests::scratch_config_dir("an_expiry_names_the_time_and_reinvites_w");
        use clap::Parser;
        let at = 1_760_384_363; // 2025-10-13 19:39:23 UTC
        let r = Refusal::final_cause(Some(&crate::capability::expired_reason(at)), Some("guest-b".into())).unwrap();
        assert_eq!(r.code, Code::Expired);
        assert!(r.reason.starts_with("access expired at 2025-10-13 19:39:23 UTC"), "{}", r.reason);
        assert!(!r.reason.contains("ceiling"), "{}", r.reason);
        assert_eq!(crate::capability::expired_at_from_reason(&r.reason), Some(at));
        let inv = Reinvite { ceiling: vec!["transfer".into(), "shell".into()], lifetime: 240 };
        let mut f = Refusal { reinvite: Some(inv.clone()), ..r }.close_frame(9);
        assert_eq!(f["code"], "expired");
        assert_eq!(reinvite_from_frame(&f), Some(inv));
        let msg = explain_frame("exec", &crate::device_names::DeviceAddr::new("owner-a"), &f, "err");
        assert!(msg.contains("expired at"), "{msg}");
        assert!(msg.contains("--allow transfer,shell --expires 4m"), "{msg}");
        assert!(!msg.contains("mount"), "the re-invite must not add mount: {msg}");
        for cmd in msg.lines().filter_map(|l| l.find("tunlion ").map(|i| l[i..].to_string())) {
            let argv: Vec<&str> = cmd.split_whitespace().collect();
            assert!(crate::Cli::try_parse_from(&argv).is_ok(), "step does not parse: {cmd}");
        }
        // A hostile ceiling never reaches the printed command.
        f["ceiling"] = serde_json::json!(["shell; rm -rf /"]);
        assert_eq!(reinvite_from_frame(&f), None);
    }

    /// RC lab item 9: the same expiry read "forget + add + reset" from exec and
    /// "with a fresh invitation" from forward (which carries no re-invite).
    /// Both now give the same steps; only the add line's flags differ.
    #[test]
    fn an_expiry_has_one_remedy_with_or_without_the_reinvite() {
        let _cfg = crate::tests::scratch_config_dir("an_expiry_has_one_remedy_with_or_without");
        use clap::Parser;
        let reason = crate::capability::expired_reason(1_760_384_363);
        let with = explain_with("exec", &crate::device_names::DeviceAddr::new("owner-a"), &reason, Some(Code::Expired), Some("guest-b"),
            Some(&Reinvite { ceiling: vec!["transfer".into()], lifetime: 240 }));
        let without = explain("forward", &crate::device_names::DeviceAddr::new("owner-a"), &reason, Some(Code::Expired), Some("guest-b"));
        let cmds = |m: &str| -> Vec<String> {
            m.lines().filter_map(|l| l.find("tunlion ").map(|i| l[i..].to_string())).collect()
        };
        let (a, b) = (cmds(&with), cmds(&without));
        assert_eq!(a.len(), 6, "{with}");
        assert_eq!(b.len(), 6, "{without}");
        for (x, y) in a.iter().zip(&b) {
            if x.starts_with("tunlion add ") {
                assert!(x.contains("--allow transfer --expires 4m"), "{x}");
                assert_eq!(y, "tunlion add --for guest-b --out guest-b-invite.txt --yes");
            } else {
                assert_eq!(x, y);
            }
            let argv: Vec<&str> = y.split_whitespace().collect();
            assert!(crate::Cli::try_parse_from(&argv).is_ok(), "step does not parse: {y}");
        }
        assert!(!without.contains("fresh invitation."), "{without}");
    }

    /// Lab pass: exec's expiry refusal said `add --for guest --allow
    /// transfer,shell --expires 2m ...` while send's said `add --for guest
    /// --out guest-invite.txt --yes`. The reason string now carries the
    /// re-invite, so a path holding only the reason (send's file-decline,
    /// forward, mount) prints exactly what exec prints from the frame.
    #[test]
    fn every_expiry_path_builds_the_same_remedy_from_the_reason() {
        let _cfg = crate::tests::scratch_config_dir("every_expiry_path_builds_the_same_remedy");
        let inv = Reinvite { ceiling: vec!["transfer".into(), "shell".into()], lifetime: 120 };
        let reason = format!("{}{}", crate::capability::expired_reason(1_760_384_363), reinvite_suffix(&inv));
        assert_eq!(reinvite_from_reason(&reason), Some(inv.clone()));
        assert_eq!(crate::capability::expired_at_from_reason(&reason), Some(1_760_384_363));
        // exec: the frame's fields. send/forward/mount: the reason alone.
        let mut f = Refusal::expired(1_760_384_363, Some("guest".into()), Some(inv.clone())).close_frame(3);
        f["err"] = serde_json::json!(reason.clone());
        let by_frame = explain_frame("exec", &crate::device_names::DeviceAddr::new("owner"), &f, "err");
        let by_reason = explain("send", &crate::device_names::DeviceAddr::new("owner"), &reason, Some(Code::Expired), Some("guest"));
        let adds = |m: &str| m.lines().find(|l| l.contains("tunlion add ")).map(|l| l.trim().to_string());
        assert_eq!(adds(&by_frame), adds(&by_reason), "{by_frame}\n---\n{by_reason}");
        assert!(adds(&by_reason).unwrap().contains("--allow transfer,shell --expires 2m"), "{by_reason}");
        let (text, _) = remedy_from_reason(Code::Expired, &crate::device_names::DeviceAddr::new("owner"), "guest", &reason);
        assert!(text.contains("--allow transfer,shell --expires 2m"), "{text}");
        // Hostile or malformed suffixes are no re-invite, never a fragment.
        assert_eq!(reinvite_from_reason("access expired at x (it allowed shell; rm -rf / for 2m)"), None);
        assert_eq!(reinvite_from_reason("access expired at x (it allowed shell for soon)"), None);
        assert_eq!(reinvite_from_reason(&crate::capability::expired_reason(1)), None);
    }

    /// Every suggested command is one the CLI ACCEPTS, not merely one with the
    /// right words in it (the `a_suggested_forward_command_parses` precedent).
    #[test]
    fn every_remedy_command_parses() {
        let _cfg = crate::tests::scratch_config_dir("every_remedy_command_parses");
        use clap::Parser;
        for c in ALL {
            for me in ["p1-b", "user@p1-b"] {
                if let (_, Some(cmd)) = remedy(c, &crate::device_names::DeviceAddr::new("p1-a"), me) {
                    let argv: Vec<&str> = cmd.split_whitespace().collect();
                    assert!(
                        crate::Cli::try_parse_from(&argv).is_ok(),
                        "remedy for {c:?} does not parse: {cmd}"
                    );
                    assert!(cmd.contains(me), "remedy must name this device as the peer knows it: {cmd}");
                }
            }
        }
    }
}
