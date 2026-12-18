//! Creating an identity, joining, and the certificate and principal state behind them.
//!
//! `init_experience` walks a new device through minting its identity and showing the
//! recovery phrase, `confirm_recovery_phrase` is the check inside that flow,
//! `join_cmd` claims a code, `local_device_cert` and `principal_from_records` read
//! the resulting local state, and `open_enrollment` is the fleet side of joining.
//!
//! Six scattered blocks. One member is definition-gated, `offer_l3_grant`, and its
//! only caller is the `#[cfg(l3)]` statement inside init_experience, which travels
//! with the body; and
//! The only gate is on the `l3`
//! module import, because anyhow::{ Result, bail };
use crate::UiCapability;
use crate::capability_list_summary;
use crate::conn::Conn;
use crate::display_name;
use crate::enrollment::enroll_cmd;
use crate::fmt_short_duration;
use crate::format_approval_expiry;
use crate::identity;
#[cfg(l3)]
use crate::l3;
use crate::local_device_cert_path;
use crate::net::Transport;
use crate::parse_invitation;
use crate::prompt_line;
use crate::read_owner_only_fd;
use crate::read_owner_only_file;
use crate::settings;
use crate::ui;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Resolve the persisted principal record for a device cert. The pure rule
/// moved to `filament_peerloop::recv::store` with the store it reads; this
/// name stays so every caller keeps resolving.
pub(crate) use filament_peerloop::recv::store::principal_from_records;

/// This device's own access has ended: its certificate (for an invited device,
/// the invitation's end) is at or past `now`. Read without verifying, because an
/// expired certificate fails verification and that expiry is the very fact asked
/// about. None when there is no certificate, it is not ours, or it has no end.
pub(crate) fn own_access_ended_at(now: u64) -> Option<u64> {
    let ours = crate::overlay::overlay_pubkey_bytes().ok()?;
    let cert = crate::devices_store::store().own_cert_ignoring_expiry(&ours)?;
    own_access_ended(&cert, &ours, now)
}

/// Pure half of [`own_access_ended_at`]. One second of grace covers a link the
/// serving side closed in the same second it cut the session.
pub(crate) fn own_access_ended(cert: &identity::DeviceCert, ours: &[u8; 32], now: u64) -> Option<u64> {
    (cert.device_pub == *ours && cert.expires != 0 && cert.expires <= now.saturating_add(1)).then_some(cert.expires)
}

/// The end the serving side named, once it is at or past `now` (one second of
/// grace, as for a certificate's end).
pub(crate) fn told_end_reached(told_end: Option<u64>, now: u64) -> Option<u64> {
    told_end.filter(|e| *e != 0 && *e <= now.saturating_add(1))
}

/// The error for a link to `peer` that died while this device's own access had
/// just ended. The serving side cuts the session and closes the link at its
/// deadline; when the close outruns the cut message, the link loss is that cut,
/// so it reads as the expiry (exit 4), never as an unreachable peer (exit 6).
///
/// `told_end` is the end the serving side named when it accepted the session
/// (its `ends`): a grant of the owner's has no certificate end to read, so the
/// end it was told is the one that counts, with the same second of grace.
pub(crate) fn link_died_error(peer: &str, detail: &str, told_end: Option<u64>) -> anyhow::Error {
    let now = identity::now_secs();
    if let Some(at) = own_access_ended_at(now) {
        return anyhow::anyhow!(crate::refusal::head(&crate::device_names::DeviceAddr::new(peer), "to continue", &crate::capability::expired_reason_for(at, None)));
    }
    // Only an exec asks this: the end it was told is its shell grant's.
    match told_end_reached(told_end, now) {
        Some(at) => anyhow::anyhow!(crate::refusal::head(&crate::device_names::DeviceAddr::new(peer), "to continue", &filament_peerloop::refusal::owner_grant_ended_reason("shell", at))),
        None => anyhow::anyhow!("link to '{peer}' died {detail}", peer = crate::device_names::shown(&peer)),
    }
}

/// This device's stored certificate. A read: it never makes a key or a
/// certificate (only `setup`, `join` and a pairing do), so `status`, `devices`
/// and every other look leave a fresh directory empty.
pub(crate) fn local_device_cert() -> Option<identity::DeviceCert> {
    let key = crate::overlay::existing_pubkey_bytes()?;
    crate::devices_store::store().local_device_cert(Some(&key), &crate::display_name_of(Some(&key)))
}

/// Restores the pre-U1 precondition for scripts that want to fail fast: with
/// this set (any value but empty or `0`), a verb that needs an identity bails
/// with the old "run `tunlion setup` first" instead of minting one.
pub(crate) const NO_IMPLICIT_INIT_ENV: &str = "TUNLION_NO_IMPLICIT_INIT";

/// Whether the opt-out above is set (any value except empty and `0`).
///
/// The INSPECT surfaces read this instead of calling the accessor and letting
/// it fail. `tunlion id` and the bare tour screen answered pre-U1 without an
/// identity and exited 0; if the opt-out turned either into an error, U1 would
/// have taken a working read-only answer away from exactly the scripts that
/// asked for the old behaviour, which is the opposite of what an opt-out is
/// for.
pub(crate) fn implicit_init_disabled() -> bool {
    std::env::var_os(NO_IMPLICIT_INIT_ENV).is_some_and(|v| !v.is_empty() && v != "0")
}

/// What every read-only command says on a device with no identity. The two
/// commands named are the only two ways to get one deliberately; `setup` makes
/// this device the owner, `join` makes it a member of someone else's mesh.
pub(crate) const NO_IDENTITY_MSG: &str =
    "no identity yet; run `tunlion setup` or `tunlion join <invitation>`";

/// `devices` on a device that paired by code and has no identity of its own.
/// The way to make it one of someone's devices runs from THEIR owner device.
pub(crate) fn paired_only_hint(me: &str) -> String {
    let me = crate::refusal::word(me);
    format!(
        "this device is paired, not yet one of anyone's devices. If it is yours: on your primary device run `tunlion add {me}`, then `tunlion join <code>` here"
    )
}

/// `up` on a device with no identity AND nothing paired: such a daemon serves
/// no one, and `up --detach` used to exit 0 and run while `--help` says 9 is
/// "no identity". A device with no identity that HAS code-paired devices is
/// the legitimate receive-only daemon (gates 7/14, C12 live pairing, and every
/// gate that pairs by secret), so that one still runs.
pub(crate) const UP_NEEDS_IDENTITY_MSG: &str =
    "no identity yet, and no paired devices: a daemon here would serve no one. \
     Run `tunlion setup` (makes this your first device) or `tunlion join <code-or-invitation>` first, then `tunlion up`";

/// Pure: may `up` start? `devices_json` is the device store's text, if any.
pub(crate) fn up_refused_for_identity(has_identity: bool, devices_json: Option<&str>) -> bool {
    if has_identity {
        return false;
    }
    match devices_json {
        None => true,
        // An unreadable store is not "nothing paired": leave it to the
        // corrupt-state handling that names the file.
        Some(raw) => serde_json::from_str::<Vec<Value>>(raw).is_ok_and(|a| a.is_empty()),
    }
}

/// [`UP_NEEDS_IDENTITY_MSG`] as the exit-9 error when `up` would serve no one.
pub(crate) fn up_needs_identity() -> Option<anyhow::Error> {
    // A config directory that cannot even be made (a path past PATH_MAX, a
    // HOME that does not exist) is the real cause, and the daemon lock below
    // names it precisely (hostile-env gates L and H): no opinion here.
    let dir = settings::config_dir();
    if !dir.is_dir() && crate::platform::create_private_dir_all(&dir).is_err() {
        return None;
    }
    let no_devices = crate::devices_store::store()
        .devices_snapshot()
        .is_ok_and(|a| a.is_empty());
    // A device that joined an access mesh (`setup`, `join <code>`, or an auth
    // key) has members to serve.
    let in_mesh = filament_peerloop::access_store::PersistentAccessStore::exists(&dir);
    (!(has_identity() || in_mesh) && no_devices).then(|| {
        crate::exit_codes::err(crate::exit_codes::ExitKind::NoIdentity, UP_NEEDS_IDENTITY_MSG)
    })
}

/// Does this device have an identity: an owner key, or a joined certificate?
/// Reads only. `join` refuses a device for which this is true, which is why
/// nothing that merely LOOKS at the identity may make it true.
pub(crate) fn has_identity() -> bool {
    filament_peerloop::access_store::PersistentAccessStore::has_files(&settings::config_dir())
        || local_device_cert_path().exists()
}

/// An identity, or a current membership in an access mesh (a device that
/// joined with a join key has neither an owner key nor a certificate, and is
/// a member all the same). What the read-only verbs (`status`, `devices`) ask
/// before answering "no identity". Reads only.
pub(crate) fn has_identity_or_membership() -> bool {
    has_identity() || crate::auth_keys::self_membership().is_some()
}

/// The read-only answer on a device with no identity: say so, mint nothing,
/// and fail with `ExitKind::NoIdentity` (exit 9). Under `--json` the answer is
/// the failure envelope with `"identity": null` (and `"configured": false`,
/// the field `id --json` has always carried) on stdout.
pub(crate) fn no_identity(json: bool) -> anyhow::Error {
    use crate::exit_codes::{ExitKind, json_error, reported};
    if json {
        let mut v = json_error(ExitKind::NoIdentity, NO_IDENTITY_MSG, None);
        v["identity"] = Value::Null;
        v["configured"] = json!(false);
        ui::json_out(&v);
    } else {
        ui::critical(NO_IDENTITY_MSG);
    }
    reported(ExitKind::NoIdentity)
}

/// The owner-device signing key this device holds, for a verb that signs with
/// it (`add --for`, both `grant` paths). It NEVER mints one: the owner key is
/// made by `tunlion setup` and nowhere else (registry-only owner authority,
/// a8e60322), because an owner key minted on the side would have no recovery
/// phrase anyone saw. On a device with no identity (`Bootstrap`) it refuses
/// with "no identity. Run `tunlion setup` first" (rc-polish gate A holds the
/// sentence); a device holding only a passkey, or no owner authority, is told
/// what it holds instead. A command that only looks never calls this.
pub(crate) fn ensure_owner_device_signer(_json: bool) -> Result<ring::signature::Ed25519KeyPair> {
    let dir = settings::config_dir();
    match filament_peerloop::owner_authority::owner_authority(&dir) {
        filament_peerloop::owner_authority::OwnerAuthority::OwnerDevice => {
            filament_peerloop::owner_authority::load_owner_device_signer(&dir).map_err(|e| anyhow::anyhow!("{e}"))
        }
        filament_peerloop::owner_authority::OwnerAuthority::PasskeyHere => {
            bail!(
                "this device only holds a Touch ID / passkey owner key; \
                 minting an invitation file requires an owner-device key \
                 (use `tunlion add --for device --via code` or add an owner-device key via `tunlion owner`)"
            );
        }
        filament_peerloop::owner_authority::OwnerAuthority::Bootstrap => {
            bail!("no identity. Run `tunlion setup` first");
        }
        ref auth => {
            let msg = match crate::dispatch::own_device_choice_for_authority(auth) {
                Err(msg) => msg,
                Ok(()) => "this device holds no owner-device signing key".to_string(),
            };
            bail!("{msg}");
        }
    }
}

/// `devices` on a device with no identity and nothing stored answers like `id`
/// (exit 9, `no_identity`): there is no list to show, so exit 0 with an empty
/// screen said "fine" where `status` and `id` said "not set up". A keyless
/// device that paired by code has records, and lists them. Pure.
pub(crate) fn devices_has_nothing_to_list(has_identity: bool, entries: usize) -> bool {
    !has_identity && entries == 0
}

/// The owner fingerprint a joined device's certificate names, when the device
/// holds one. Presence decides, not validity: an expired certificate, or one
/// whose device key no longer matches, is still an identity init must not
/// silently write over. An unreadable one is reported as "unknown".
fn joined_owner_fingerprint() -> Option<String> {
    let path = local_device_cert_path();
    if !path.exists() {
        return None;
    }
    let fp = std::fs::read_to_string(&path)
        .ok()
        .and_then(|r| serde_json::from_str::<Value>(&r).ok())
        .and_then(|v| identity::DeviceCert::from_json(&v["cert"]))
        .map(|c| owner_fingerprint_of(&c.user_pub))
        .unwrap_or_else(|| "unknown".to_string());
    Some(fp)
}

/// The 8-hex fingerprint of an owner public key, as `id` renders it. Pure.
pub(crate) fn owner_fingerprint_of(user_pub: &[u8; 32]) -> String {
    hex::encode(user_pub).chars().take(8).collect()
}

/// What `tunlion reset` destroys, in the words the join refusals use. Kept
/// next to them so the two refusals cannot drift apart.
const RESET_DESTROYS: &str = "it permanently deletes this device's identity key, its paired devices, grants and ssh host-key pins, and nothing else";

/// `join` on a device that already owns an identity. It used to stop at "join
/// starts from a clean Tunlion identity", which names no way to get one.
pub(crate) fn join_refusal_with_identity(fingerprint: &str) -> String {
    format!(
        "this device already has identity {fingerprint}, and join enrols a device that has none. \
         To join anyway, first run `tunlion down` then `tunlion reset` ({RESET_DESTROYS}; \
         keep the recovery phrase if you may want identity {fingerprint} back), then run join again"
    )
}

/// `join` on a device that already joined someone.
pub(crate) fn join_refusal_already_joined() -> String {
    format!(
        "this device has already joined an identity. To join another, first run `tunlion down` \
         then `tunlion reset` ({RESET_DESTROYS}), then run join again"
    )
}

/// `setup` on a device that already joined someone. Setup mints an owner key
/// and a mesh; a joined device holds a certificate from another owner and no
/// mesh store of its own, so the store check alone let a scripted
/// `setup ... -y` turn it into the owner of a new mesh. `-y` answers setup's
/// own prompts; it is not consent to replace an identity.
pub(crate) fn setup_refusal_already_joined(owner_fp: Option<&str>) -> String {
    let whose = owner_fp.map(|fp| format!(" {fp}")).unwrap_or_default();
    format!(
        "this device already joined identity{whose} (it holds a device certificate from that owner), and setup never replaces an identity; see `tunlion id`. \
         To start over on this device, first run `tunlion down` then `tunlion reset` ({RESET_DESTROYS}), then run setup again"
    )
}

/// What the person handed `join`: the one accept entry takes a code, an
/// invitation, or the path to an invitation file, and works out which.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum JoinInput {
    /// A pairing code (normalized): the code ceremony, as `join <code>`.
    Code(String),
    /// A path to an invitation file.
    File(PathBuf),
    /// Invitation material itself (pasted).
    Invitation(String),
    /// A one-time TRANSFER code: that is `receive`, not `join`.
    TransferCode(String),
    /// None of those.
    Unknown,
}

/// Classify what was typed or pasted at the accept prompt. Pure: the file
/// test is injected. Order matters: an invitation is recognized by its
/// prefix before anything normalizes it, and a path that exists wins over a
/// code-shaped name, the same rule `join <arg>` applies.
pub(crate) fn classify_join_input(raw: &str, is_file: &dyn Fn(&str) -> bool) -> JoinInput {
    let t = raw.trim();
    if t.is_empty() {
        return JoinInput::Unknown;
    }
    if t.starts_with(crate::file_io::INVITE_PREFIX) {
        return JoinInput::Invitation(t.to_string());
    }
    if is_file(t) {
        return JoinInput::File(PathBuf::from(t));
    }
    let code = crate::pake::norm_code(t);
    let code = code.trim_matches('-');
    if crate::token_is_pairing_code(code) {
        return JoinInput::Code(code.to_string());
    }
    if crate::regex_lite_code(code) {
        return JoinInput::TransferCode(code.to_string());
    }
    JoinInput::Unknown
}

/// `join <arg>` where <arg> names a file that is not there: the refusal, or
/// None when <arg> may be a code (or a file was also given another way). A
/// code is letters, digits and dashes, so anything with a path separator or a
/// dot is a file name, never a code. Pure.
pub(crate) fn join_missing_file_msg(arg: &str, other_source: bool) -> Option<String> {
    let looks_like_path = arg.contains('/') || arg.contains('\\') || arg.contains('.');
    if other_source || !looks_like_path || std::path::Path::new(arg).exists() {
        return None;
    }
    Some(format!(
        "no invitation file at '{arg}'. Check the path, or copy the file here first; a pairing code looks like brave-otter-3141"
    ))
}

/// The refusal for an accept input that is none of the things `join` takes.
pub(crate) fn join_input_not_recognized() -> String {
    "that is not a pairing code, an invitation, or a file that exists. A pairing code looks like \
     brave-otter-3141 (run `tunlion join brave-otter-3141`); an invitation starts with \
     `filament-invite:` (run `tunlion join` and paste it, or `tunlion join <file>`)"
        .to_string()
}

/// The refusal for a transfer code given to `join`.
pub(crate) fn join_transfer_code_msg(code: &str) -> String {
    format!(
        "'{code}' is a one-time transfer code (from `tunlion send`), not a pairing code. To receive the transfer:  tunlion receive {code}"
    )
}

/// The one accept prompt at a terminal: the same live entry as every other
/// code prompt (dashes as you type, lowercase, bad characters refused, colour
/// judgement), which also takes a pasted invitation or a file path. Invitation
/// material is never drawn, so there is nothing to clear afterwards.
fn prompt_accept_input() -> Result<Zeroizing<String>> {
    match crate::codeentry::run_accept("  join / code or invitation:  ")? {
        crate::codeentry::Outcome::Submitted(s) | crate::codeentry::Outcome::Claim(s) => Ok(Zeroizing::new(s)),
        crate::codeentry::Outcome::Empty | crate::codeentry::Outcome::Cancelled => Err(crate::cancelled()),
        crate::codeentry::Outcome::Interrupted => {
            crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED)
        }
    }
}

/// `join` with nothing on the command line, at a terminal: ask once, then run
/// whichever ceremony the answer belongs to. The guided menu's single accept
/// entry ("I have a code or an invitation") lands here.
pub(crate) async fn join_guided(
    caps: &UiCapability,
    server: &str,
    relay: bool,
    name: Option<String>,
    to: Option<String>,
) -> Result<()> {
    let raw = prompt_accept_input()?;
    match classify_join_input(raw.as_str(), &|p| std::path::Path::new(p).is_file()) {
        JoinInput::Code(code) => {
            ui::say(&ui::paint(
                ui::Tone::Dim,
                &format!("  same as  tunlion join {code}"),
            ));
            crate::pair_cmd::pair_cmd(server, Some(code), name, None, relay, false, Vec::new(), None, false, false, Vec::new())
                .await
        }
        JoinInput::File(path) => join_cmd(caps, server, relay, Some(path), None, name, to, None).await,
        JoinInput::Invitation(material) => {
            join_cmd(caps, server, relay, None, None, name, to, Some(Zeroizing::new(material))).await
        }
        JoinInput::TransferCode(code) => Err(crate::exit_codes::err(
            crate::exit_codes::ExitKind::Usage,
            join_transfer_code_msg(&code),
        )),
        JoinInput::Unknown => Err(crate::exit_codes::err(
            crate::exit_codes::ExitKind::Usage,
            join_input_not_recognized(),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn join_cmd(
    caps: &UiCapability,
    server: &str,
    relay: bool,
    invite_file: Option<PathBuf>,
    invite_fd: Option<i32>,
    name: Option<String>,
    to: Option<String>,
    // Invitation material already read (the guided accept prompt).
    material: Option<Zeroizing<String>>,
) -> Result<()> {
    let role = crate::identity_role::Role::current();
    if let (true, Some(fp)) = (role.is_owner(), role.fingerprint()) {
        bail!("{}", join_refusal_with_identity(&fp));
    }
    if role.is_joined() {
        bail!("{}", join_refusal_already_joined());
    }
    let invitation = if let Some(m) = material {
        m
    } else {
        Zeroizing::new(if let Some(path) = invite_file.as_deref() {
            read_owner_only_file(path)?
        } else if let Some(fd) = invite_fd {
            read_owner_only_fd(fd)?
        } else {
            bail!(
                "non-interactive join requires a code (`join <code>`), --invite-file <path>, or --invite-fd <fd>"
            );
        })
    };
    // A CODE where an invitation was expected (saved to a file, or handed
    // over a descriptor): it is not a malformed invitation, it is the other
    // way in. Say exactly what to run rather than "unknown format".
    if let JoinInput::Code(code) = classify_join_input(invitation.as_str(), &|_| false) {
        bail!(
            "that holds a pairing code ({code}), not an invitation. Accept it with:  tunlion join {code}"
        );
    }
    let inv = parse_invitation(invitation.as_str())?;
    if inv.expires <= identity::now_secs() {
        bail!("this invitation has expired");
    }
    let owner_name = to.or_else(|| Some(inv.owner_name.clone()));
    let proposed_name = name.unwrap_or_else(crate::display_name);
    if caps.interactive {
        // Default to the existing hostname; --name is an optional override,
        // not a required onboarding question.
        eprintln!();
        eprintln!("  {}", ui::paint(ui::Tone::Brand, "JOIN"));
        eprintln!("  as       {proposed_name}");
        eprintln!(
            "  owner    {}",
            owner_name.as_deref().unwrap_or("invitation issuer")
        );
        eprintln!("  ceiling  {}", capability_list_summary(&inv.caps));
        eprintln!(
            "  budget   {} (key allows up to {})",
            fmt_short_duration(inv.max_offline),
            fmt_short_duration(inv.max_offline)
        );
        // #183.2: a raw epoch on the one screen where a person decides whether
        // to accept a grant is illegible; the mint side already formats it.
        eprintln!("  expires  {}", format_approval_expiry(inv.expires));
        eprintln!(
            "  proof    the ceiling and budget are persisted and reloaded before reconnect authorization"
        );
        let confirmation = prompt_line("\n  Press Enter to join, or type cancel: ")?;
        if confirmation.eq_ignore_ascii_case("cancel") {
            bail!("cancelled");
        }
    }
    enroll_cmd(
        server,
        inv,
        owner_name,
        relay,
        Some(&proposed_name),
        caps.json,
    )
    .await
}

/// Register a pending enrollment and send the request over a freshly-ready link.
///
/// Both enrollment commands opened their `ChannelReady` arm with exactly this,
/// and differed only in whether they printed a line afterwards. Two copies of a
/// ceremony step is how the two halves drift apart: one gets a fix, the other
/// keeps the bug, which this file has already recorded happening between `mount`
/// and `pty`.
pub(crate) async fn open_enrollment(
    conn: &mut Conn,
    pid: &str,
    t: &Arc<dyn Transport>,
    enroll_seed: [u8; 32],
    device_pub: [u8; 32],
    ak: &filament_cap::ephemeral::Invitation,
) {
    // SAME THREE STEPS the invitation path already performs (mark ready,
    // register pending, send the request), and now the same credential on the
    // wire. This branch used to send `auth_key` (an AuthKey JSON) and register
    // through `register_enrollment_legacy`, purely because `ephemeral mint`
    // wrote a different artifact than `add --for` did. The daemon carried a
    // reader for each. One credential means one of everything.
    conn.mark_ready(pid, t, true);
    crate::ephemeral::register_enrollment(pid.to_string(), enroll_seed, device_pub, ak.clone());
    let payload = {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ak.to_payload())
    };
    let _ = t
        .send_control(&json!({
            "type": "identity-auth-key-enroll-request",
            "auth_key_v2": payload,
            "device_pub": hex::encode(device_pub),
        }))
        .await;
}

/// The recovery QR prefix and the reading of typed or scanned words live in
/// `filament-id`, so the library's restore reads a sheet exactly as `id
/// recover` does.
pub(crate) use crate::identity::{recovery_words, RECOVERY_QR_PREFIX};

#[cfg(test)]
mod recovery_qr_tests {
    use super::*;

    const WORDS: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn bare_words_pass_through() {
        assert_eq!(recovery_words(WORDS), WORDS);
        assert_eq!(recovery_words(&format!("  {WORDS}\n")), WORDS);
    }

    #[test]
    fn the_qr_export_text_restores() {
        let qr = format!("{RECOVERY_QR_PREFIX}{WORDS}");
        assert_eq!(recovery_words(&qr), WORDS);
        assert_eq!(recovery_words(&format!("{qr}\n")), WORDS);
        // And the stripped words really restore to the same registry identity as the bare phrase.
        let expected = tunlion_owner_proof::phrase::RecoveryPhrase::parse(WORDS)
            .unwrap()
            .signing_key()
            .public_key();
        let restored = tunlion_owner_proof::phrase::RecoveryPhrase::parse(recovery_words(&qr))
            .unwrap()
            .signing_key()
            .public_key();
        assert_eq!(restored, expected);
    }

    /// Pinned by the SHA-256 of the original prefix
    /// (`printf '%s' 'filament-recovery:v1:' | sha256sum`).
    #[test]
    fn recovery_qr_prefix_is_frozen() {
        use sha2::{Digest, Sha256};
        let got: String = Sha256::digest(RECOVERY_QR_PREFIX.as_bytes())
            .as_slice()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, "bf1a055f157070e84038dd122108ee8f7c68d621bd4118125f40fa1632e0495c");
    }
}

#[cfg(test)]
mod join_input_tests {
    use super::{classify_join_input, JoinInput};
    use std::path::PathBuf;

    /// Eval item 1: the one accept prompt tells a code from an invitation
    /// from a file, so nobody has to know which reader to open.
    #[test]
    fn the_accept_prompt_tells_code_invitation_and_file_apart() {
        let none = |_: &str| false;
        assert_eq!(
            classify_join_input("comic-otter-1950", &none),
            JoinInput::Code("comic-otter-1950".into())
        );
        // As a person types it: spaces, capitals, stray whitespace.
        assert_eq!(
            classify_join_input("  Comic Otter 1950\n", &none),
            JoinInput::Code("comic-otter-1950".into())
        );
        assert_eq!(
            classify_join_input("filament-invite:v2:AbC_d-0", &none),
            JoinInput::Invitation("filament-invite:v2:AbC_d-0".into())
        );
        let file = |p: &str| p == "invite.txt";
        assert_eq!(classify_join_input("invite.txt", &file), JoinInput::File(PathBuf::from("invite.txt")));
        assert_eq!(
            classify_join_input("brave-otter-314", &none),
            JoinInput::TransferCode("brave-otter-314".into())
        );
        assert_eq!(classify_join_input("hello", &none), JoinInput::Unknown);
        assert_eq!(classify_join_input("", &none), JoinInput::Unknown);
        // A transfer code is sent to the verb that takes it.
        assert!(super::join_transfer_code_msg("brave-otter-314").contains("tunlion receive brave-otter-314"));
    }

    /// Launch matrix: `join inv.txt` with no such file answered "that code
    /// doesn't look right". A name with a dot or a slash is a file, never a
    /// code, so a missing one is reported as a missing file.
    #[test]
    fn a_missing_invitation_file_is_reported_as_missing_not_as_a_bad_code() {
        let msg = super::join_missing_file_msg("no-such-dir/inv.txt", false).expect("missing file refused");
        assert!(msg.contains("no invitation file at 'no-such-dir/inv.txt'"), "{msg}");
        assert!(super::join_missing_file_msg("inv-missing.txt", false).is_some());
        // Codes, including a browser's three-digit one, still reach the ceremony.
        assert_eq!(super::join_missing_file_msg("brave-otter-3141", false), None);
        assert_eq!(super::join_missing_file_msg("fond-llama-112", false), None);
        // A file given another way is not second-guessed.
        assert_eq!(super::join_missing_file_msg("inv.txt", true), None);
    }
}

#[cfg(test)]
mod join_refusal_tests {
    use super::{join_refusal_already_joined, join_refusal_with_identity, setup_refusal_already_joined};

    /// Both refusals name the command that clears the way, and what it costs.
    #[test]
    fn join_refusals_name_reset_and_what_it_destroys() {
        for msg in [
            join_refusal_with_identity("420953f3"),
            join_refusal_already_joined(),
            setup_refusal_already_joined(Some("420953f3")),
            setup_refusal_already_joined(None),
        ] {
            assert!(msg.contains("`tunlion reset`"), "{msg}");
            assert!(msg.contains("`tunlion down`"), "{msg}");
            assert!(msg.contains("identity key") && msg.contains("paired devices"), "{msg}");
        }
        assert!(join_refusal_with_identity("420953f3").contains("420953f3"));
    }
}

#[cfg(test)]
mod first_run_tests {
    use super::*;
    use clap::Parser;

    /// Every `tunlion ...` command in `text` (placeholders like `<x>` filled
    /// with a token) must be accepted by clap: a hint that does not parse is a
    /// hint that fails the person who follows it.
    fn assert_commands_parse(text: &str) -> usize {
        let mut n = 0;
        for (i, _) in text.match_indices("tunlion ") {
            let cmd: String = text[i..]
                .split(['`', ';', ',', '(', ')'])
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let argv: Vec<String> = cmd
                .split_whitespace()
                .take_while(|t| *t != "&&")
                .map(|t| if t.starts_with('<') { "x".to_string() } else { t.to_string() })
                .collect();
            if argv.len() < 2 {
                continue;
            }
            // Runs as printed: nothing tunlion knows is left to type in.
            let fill = crate::tests::must_fill_in(&cmd);
            assert!(fill.is_empty(), "hint `{cmd}` needs {fill:?} typed in");
            crate::Cli::try_parse_from(&argv)
                .unwrap_or_else(|e| panic!("hint `{cmd}` does not parse: {e}"));
            n += 1;
        }
        n
    }

    #[test]
    fn the_receiver_notes_offer_only_what_works_and_parse() {
        let note = crate::add_for::receiver_not_running_note(false);
        assert!(note.contains("tunlion up --detach") && !note.contains("--install"), "{note}");
        let note = crate::add_for::receiver_not_running_note(true);
        assert!(note.contains("tunlion up --install"), "{note}");
        assert_eq!(assert_commands_parse(&note), 1);
    }

    #[test]
    fn the_no_identity_answer_names_two_commands_that_parse() {
        assert!(NO_IDENTITY_MSG.starts_with("no identity yet"));
        // The paired-only hint never sends a paired device to `setup`.
        let hint = paired_only_hint("studio");
        assert!(!hint.contains("init"), "{hint}");
        assert!(hint.contains("tunlion add studio") && hint.contains("tunlion join <code>"), "{hint}");
        assert_eq!(assert_commands_parse(NO_IDENTITY_MSG), 2);
    }

    /// `id` only looks. It used to mint, and `join` then refused the machine.
    #[test]
    fn id_never_mints_an_identity() {
        let src = tunlion_source_scan::source!("dispatch.rs");
        let arm = src
            .split_once("Cmd::Id { action }")
            .expect("the id arm must exist")
            .1;
        let arm = arm.split("\n        Cmd::").next().unwrap_or(arm);
        assert!(!arm.contains("bootstrap_registry"), "`tunlion id` must not create an identity");
        assert!(arm.contains("no_identity("), "`tunlion id` answers no_identity instead");
    }
}

#[cfg(test)]
mod rc_identity_gate_tests {
    use super::{up_refused_for_identity, UP_NEEDS_IDENTITY_MSG};

    /// RC lab item 5: `up` with no identity and nothing paired is refused;
    /// the receive-only daemon of a code-paired device still runs.
    #[test]
    fn up_is_refused_only_when_it_would_serve_no_one() {
        assert!(up_refused_for_identity(false, None));
        assert!(up_refused_for_identity(false, Some("[]")));
        assert!(!up_refused_for_identity(false, Some(r#"[{"name":"boxA","secret":"ab"}]"#)));
        assert!(!up_refused_for_identity(true, None));
        assert!(!up_refused_for_identity(false, Some("not json")), "a corrupt store is reported elsewhere");
        assert!(UP_NEEDS_IDENTITY_MSG.contains("tunlion setup"));
    }

}

#[cfg(test)]
mod own_access_tests {
    use super::*;

    fn cert(device_pub: [u8; 32], expires: u64) -> identity::DeviceCert {
        identity::DeviceCert { device_pub, user_pub: [9; 32], expires, issued: 1, sig: [0; 64] }
    }

    #[test]
    fn ended_only_for_our_own_certificate_at_or_past_its_end() {
        let ours = [7u8; 32];
        assert_eq!(own_access_ended(&cert(ours, 1000), &ours, 1000), Some(1000));
        assert_eq!(own_access_ended(&cert(ours, 1000), &ours, 999), Some(1000), "one second of grace");
        assert_eq!(own_access_ended(&cert(ours, 1000), &ours, 998), None);
        assert_eq!(own_access_ended(&cert([8; 32], 1000), &ours, 2000), None, "not our certificate");
        assert_eq!(own_access_ended(&cert(ours, 0), &ours, 2000), None, "no end");
    }

    /// The race this exists for: the serving side cut the session and closed the
    /// link in the same moment. With our access ended, the link loss must read as
    /// the expiry (exit 4), not as an unreachable peer (exit 6).
    #[test]
    fn a_link_lost_at_a_grants_told_end_is_denied_in_the_grants_words() {
        let msg = format!("'laptop' refused to continue: {}", filament_peerloop::refusal::owner_grant_ended_reason("shell", 1000));
        assert_eq!(crate::exit_codes::classify_text(&msg), crate::exit_codes::ExitKind::Denied, "{msg}");
        assert!(!msg.contains("invitation"), "{msg}");
    }

    #[test]
    fn the_end_we_were_told_counts_once_reached() {
        assert_eq!(told_end_reached(Some(1000), 1000), Some(1000));
        assert_eq!(told_end_reached(Some(1000), 999), Some(1000), "one second of grace");
        assert_eq!(told_end_reached(Some(1000), 990), None, "not yet");
        assert_eq!(told_end_reached(None, 2000), None);
        assert_eq!(told_end_reached(Some(0), 2000), None);
    }

    #[test]
    fn a_link_lost_after_our_access_ended_is_denied_not_unreachable() {
        let msg = format!(
            "'laptop' refused to continue: {}",
            crate::capability::expired_reason_for(1000, None)
        );
        assert_eq!(crate::exit_codes::classify_text(&msg), crate::exit_codes::ExitKind::Denied);
        let plain = "link to 'laptop' died during exec (the connection is closed)";
        assert_eq!(crate::exit_codes::classify_text(plain), crate::exit_codes::ExitKind::Unreachable);
    }
}

/// The inbox `setup` records: always absolute. With HOME set (and no other
/// choice) it is `~/Tunlion`. With HOME unset, an explicit config dir is a
/// complete location this invocation owns, so the inbox goes under it
/// (`<config dir>/inbox`) and the password database is not consulted. With
/// neither there is no right default: refuse and say how to choose. Pure over
/// its inputs and the current directory (a relative config dir is made
/// absolute against it).
pub(crate) fn setup_inbox(home_known: bool, config_fallback: Option<std::path::PathBuf>) -> Result<std::path::PathBuf> {
    match config_fallback {
        Some(dir) => Ok(absolute_path(&dir)?.join("inbox")),
        None if home_known => Ok(crate::default_drop_dir()),
        None => Err(anyhow::anyhow!(
            "cannot choose an inbox: HOME is not set and no config directory was given. Set HOME or TUNLION_CONFIG_DIR, or first choose where received files go with `tunlion set drop-dir` and an absolute directory",
        )),
    }
}

/// `p` made absolute against the current directory (what a person typing a
/// relative path meant). A stored relative path would name a different
/// directory from every directory the daemon is started in.
pub(crate) fn absolute_path(p: &std::path::Path) -> Result<std::path::PathBuf> {
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    Ok(std::env::current_dir()
        .map_err(|e| anyhow::anyhow!("cannot resolve the relative path {}: the current directory is unreadable: {e}", p.display()))?
        .join(p))
}

#[cfg(test)]
mod setup_inbox_tests {
    use super::{absolute_path, setup_inbox};
    use std::path::PathBuf;

    /// `env -u HOME tunlion setup` with a config dir puts the inbox under it;
    /// with no home anywhere it refuses; whatever it records is absolute.
    #[test]
    fn setup_never_records_a_relative_inbox() {
        let cfg = std::env::temp_dir().join("cfg-fallback");
        assert_eq!(setup_inbox(false, Some(cfg.clone())).unwrap(), cfg.join("inbox"));
        assert_eq!(setup_inbox(true, Some(cfg.clone())).unwrap(), cfg.join("inbox"), "HOME unset: the config dir, not the password database");
        let rel = setup_inbox(false, Some(PathBuf::from("rel-cfg"))).unwrap();
        assert_eq!(rel, std::env::current_dir().unwrap().join("rel-cfg").join("inbox"));
        let err = setup_inbox(false, None).unwrap_err().to_string();
        assert!(err.contains("HOME is not set"), "{err}");
        assert!(setup_inbox(true, None).unwrap().is_absolute());
        assert_eq!(absolute_path(&PathBuf::from("x")).unwrap(), std::env::current_dir().unwrap().join("x"));
    }
}
