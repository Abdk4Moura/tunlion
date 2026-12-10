//! The pairing command (`tunlion pair`), lifted out of `main.rs`.
//!
//! The ceremony itself (signaling, the nameplate claim, SPAKE2, the identity
//! exchange, the enrolment offer and grant, and the one store of the paired
//! device) runs in the library: `filament_peerloop::pair`. This module is the
//! terminal around it: the guided entry, the server or LAN choice, and every
//! line the person sees, which the driver asks for through `PairEvents`
//! (`CliPairEvents` below). The pure frame helpers are re-exported from the
//! library under their old names, so other modules and the tests here read
//! the one copy.
//!
//! `looks_like_pake_code` deliberately did NOT come with it: it has eleven call
//! sites outside pairing, so it stays in the crate root and is imported.
use crate::net::{self, Ev};
use crate::pair_code::{Begin, Carrier as PairCarrier, PairCode};
use crate::{
    cancelled, codeentry, devices_path, display_name, fleet_ui, identity, interactive_allowed,
    load_owner_key, local_device_cert, looks_like_pake_code, mk_uid, regex_lite_code, shutdown,
    test_hooks, ui,
};
#[allow(unused_imports)]
pub(crate) use filament_peerloop::pair::frames::*;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;


/// The line saying who certified this device in a code pairing. The name is
/// the other device's claim: cleaned (no control or format characters, at
/// most 64 characters) and quoted, so it cannot rewrite this line or the
/// consent prompt after it, with colour on or off. Pure apart from colour.
fn certified_by_line(raw_owner: &str) -> String {
    let name = format!("\"{}\"", filament_peerloop::own_enrol::claimed_name(raw_owner));
    format!("Certified by {}'s owner key", ui::paint(ui::Tone::Bold, &name))
}


/// The one-line dim banner shown right before we open the guided entry on a
/// MALFORMED arg, so the user knows WHY the prompt appeared and how to make it
/// fail fast in scripts.
fn malformed_entry_banner(arg: &str) {
    ui::say(&ui::paint(
        ui::Tone::Dim,
        &format!(
            "couldn't parse '{arg}', opening guided entry · set TUNLION_NONINTERACTIVE=1 to fail fast in scripts"
        ),
    ));
}

/// Set by `add --for person` before the ceremony: the operator asked for a
/// person, so a peer that turns out to hold this identity is reported as kept,
/// not silently re-filed.
pub(crate) static FOR_PERSON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by `add --for KIND --via code --json`: a program shows the code (the
/// desktop app's Make a code), so no terminal is needed, the code is one
/// event line, and the result line names the outcome. That program holds
/// this command's stdin as a pipe: when it closes (the program ended, by any
/// means), the code is withdrawn.
pub(crate) static FOR_PROGRAM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static STDIN_WATCHED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static STDIN_CLOSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);


/// Does `records` hold a device named `who` certified by `owner_pub`? Pure.
pub(crate) fn names_own_device(records: &[Value], who: &str, owner_pub: &[u8; 32]) -> bool {
    records.iter().any(|r| {
        r["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(who))
            && identity::DeviceCert::from_json(&r["deviceCert"]).is_some_and(|c| &c.user_pub == owner_pub)
    })
}

/// `add --for person --name <who>` where <who> is already one of this
/// identity's devices: the refusal, or None when it is not.
pub(crate) fn person_names_own_device(who: &str) -> Option<String> {
    let owner = load_owner_key()
        .map(|k| k.public_key_bytes())
        .or_else(|| local_device_cert().map(|c| c.user_pub))?;
    let records: Vec<Value> = std::fs::read_to_string(devices_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    names_own_device(&records, who, &owner).then(|| person_own_device_msg(who))
}

/// The refusal text. Pure.
pub(crate) fn person_own_device_msg(who: &str) -> String {
    let w = crate::refusal::word(who);
    format!(
        "'{who}' is already one of your devices (it holds your identity's certificate), so it cannot be added as a person. \
         To pair it as your device:  tunlion add {w}. To make it someone else's, remove it from your fleet first:  \
         tunlion devices forget {w} -y  (then on it: tunlion down --yes && tunlion reset)"
    )
}

#[cfg(test)]
mod relationship_tests {
    use super::*;

    /// Eval item 3: on a `--for person` pairing both sides printed "filed as
    /// EXTERNAL ... tunlion down --yes && tunlion reset" although EXTERNAL is
    /// what was asked for. The notice is for an asked-for OWN device only.
    #[test]
    fn the_external_notice_is_only_for_an_own_device_that_was_not() {
        assert!(external_notice_applies(true, false, false, false, true));
        // --for person, a plain add, and the claiming side never asked for theirs.
        assert!(!external_notice_applies(false, false, false, false, true));
        // Same identity, joined, or certified by us: not external at all.
        assert!(!external_notice_applies(true, true, false, false, true));
        assert!(!external_notice_applies(true, false, true, false, true));
        assert!(!external_notice_applies(true, false, false, true, true));
    }

    /// `add --for person --name u2-a` where u2-a holds our certificate is
    /// refused up front with the reason and the commands that do apply.
    #[test]
    fn a_person_pairing_cannot_name_one_of_your_devices() {
        let owner = [7u8; 32];
        let cert = |user: [u8; 32]| {
            serde_json::json!({
                "devicePub": hex::encode([1u8; 32]),
                "userPub": hex::encode(user),
                "sig": hex::encode([0u8; 64]),
                "expires": 10u64,
                "issued": 0u64,
            })
        };
        let records = vec![
            serde_json::json!({"name": "u2-a", "deviceCert": cert(owner)}),
            serde_json::json!({"name": "carol", "deviceCert": cert([8u8; 32])}),
            serde_json::json!({"name": "plain"}),
        ];
        assert!(names_own_device(&records, "u2-a", &owner));
        assert!(names_own_device(&records, "U2-A", &owner));
        assert!(!names_own_device(&records, "carol", &owner));
        assert!(!names_own_device(&records, "plain", &owner));
        assert!(!names_own_device(&records, "nobody", &owner));
        let msg = person_own_device_msg("u2-a");
        assert!(msg.contains("already one of your devices"), "{msg}");
        assert!(msg.contains("tunlion add u2-a"), "{msg}");
    }
}



/// Record a pairing by code in this device's access store: a `Pair` for
/// `subject` and a grant for each capability in `allowed` that names one,
/// made under it, for `ttl` seconds (`--expires`) or the default lifetime.
/// Returns when they end (UTC seconds). Creates the store when
/// this device has none: an introduction needs one, and holds no mesh.

pub(crate) fn introduce_paired(subject: &[u8; 32], allowed: &[String], browser: bool, ttl: Option<u64>) -> Result<u64> {
    filament_peerloop::pair::introduce_paired(
        &filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path()),
        &crate::settings::config_dir(),
        crate::host_impl::cli_log().as_ref(),
        subject,
        allowed,
        browser,
        ttl,
    )
}


/// Say the outcome. Returns the error to exit with when what was asked for
/// did not happen (exit 1), None otherwise.
fn report_enrolment_outcome(o: &EnrolOutcome, peer: &str) -> Option<anyhow::Error> {
    let w = crate::refusal::word(peer);
    match o {
        EnrolOutcome::Fine => None,
        EnrolOutcome::OwnerNotEnrolled { offer_seen, failed_proof } => {
            let why = if *failed_proof {
                format!("{peer} offered its key, but the offer did not prove it holds that key, so nothing was signed")
            } else if *offer_seen {
                format!("{peer} offered its key, but it was not certified")
            } else {
                format!("{peer} never offered its device key (it may run an older tunlion, or the connection dropped)")
            };
            ui::caution(
                &format!("{peer} is paired, but it did NOT become one of your devices"),
                Some(why.as_str()),
                &[format!("update tunlion on {peer}, then run `tunlion add {w}` here and `tunlion join <code>` on {peer}")],
            );
            Some(crate::exit_codes::reported_because(
                crate::exit_codes::ExitKind::Other,
                format!("{peer} is paired, but it did not become one of your devices"),
            ))
        }
        EnrolOutcome::OwnerBrowserNotFleet => {
            // A browser pairing is a success. Say what it is and what it is
            // not, in one line, instead of the native "did NOT become" failure.
            ui::say(&format!(
                "  {peer} is paired \u{b7} a browser reaches this device through what this pairing granted it, but cannot join your fleet, so it is not one of your devices"
            ));
            None
        }
        EnrolOutcome::OwnerUnconfirmed => {
            ui::caution(
                &format!("{peer} was certified here, but it did not confirm it stored the certificate"),
                Some("if `tunlion devices` on it does not list this device under your devices, add it again"),
                &[format!("`tunlion add {w}` here, then `tunlion join <code>` on {peer}")],
            );
            None
        }
        EnrolOutcome::DeviceNoAnswer => {
            ui::caution(
                &format!("{peer} did not answer whether this device is one of its owner's devices, so this is only a pairing"),
                None,
                &[format!(
                    "to make it one: on {peer} run `tunlion add {}`, then the `tunlion join` line it prints, here",
                    crate::refusal::word(&crate::display_name())
                )],
            );
            None
        }
        EnrolOutcome::DeviceGrantRefused(why) => {
            ui::caution(
                &format!("{peer} sent a certificate this device could not accept, so this is only a pairing"),
                Some(why.as_str()),
                &[format!(
                    "on {peer}: `tunlion add {}`, then the `tunlion join` line it prints, here",
                    crate::refusal::word(&crate::display_name())
                )],
            );
            Some(crate::exit_codes::reported_because(
                crate::exit_codes::ExitKind::Other,
                format!("{peer} sent a certificate this device could not accept"),
            ))
        }
    }
}

/// A capability list in the words a person uses. Pure.
pub(crate) fn plain_caps(caps: &[String]) -> String {
    let words: Vec<String> = caps
        .iter()
        .map(|c| match c.as_str() {
            "transfer" | "send" => "send you files".to_string(),
            "mount" => "open your shared folder".to_string(),
            "shell" => "open a shell here (it acts as you)".to_string(),
            other => other.to_string(),
        })
        .collect();
    match words.len() {
        0 => "do nothing yet".to_string(),
        1 => words[0].clone(),
        n => format!("{} and {}", words[..n - 1].join(", "), words[n - 1]),
    }
}

/// The line under the code that says what the other device becomes. Pure.
pub(crate) fn code_screen_promise(
    name: Option<&str>,
    will_certify: bool,
    for_person: bool,
    owner_can_ask: bool,
    caps: &[String],
) -> String {
    let who = name.map(|n| ui::paint(ui::Tone::Bold, n)).unwrap_or_else(|| "The device that joins".to_string());
    let (head, detail) = if will_certify {
        (
            format!("{who} will be one of {} devices", ui::paint(ui::Tone::Bold, "YOUR")),
            format!("certified with your owner key \u{b7} it may {}", plain_caps(caps)),
        )
    } else if for_person {
        (format!("{who} will be a person's device, not one of yours"), "you can send each other files".to_string())
    } else if owner_can_ask {
        (format!("{who} will be paired"), "you can send each other files \u{b7} if it is yours, you will be asked here".to_string())
    } else {
        (format!("{who} will be paired"), "you can send each other files".to_string())
    };
    format!("  {head}\n  {}", ui::paint(ui::Tone::Dim, &detail))
}

/// One step of a pairing, as `  ✓ Step`. Pure.
pub(crate) fn step_line(text: &str) -> String {
    format!("  {} {text}", ui::paint(ui::Tone::Ok, ui::glyph_ok()))
}






/// The final line of a pairing that made the peer one of your devices: on the
/// owner side (we certified it) or on the device that was certified. Pure.
pub(crate) fn enrolled_final_line(peer: &str, this_device_joined: bool) -> String {
    let p = ui::paint(ui::Tone::Bold, peer);
    if this_device_joined {
        format!("Done. This device and {p} are your devices")
    } else {
        format!("Done. {p} is one of your devices")
    }
}

/// The question, its stakes, and the two answers. Pure, so the wording is pinned.
pub(crate) fn own_device_question(name: &str) -> (String, String, Vec<String>) {
    (
        format!("Is {name} one of your devices?"),
        "Yes certifies it with your owner key. A code only proves someone typed it, not whose device it is.".to_string(),
        vec![format!("Yes, {name} is mine"), "No, just pair (files only)".to_string()],
    )
}

/// Ask at the owner device whether the peer is one of its devices. Enter
/// alone keeps the safe answer (No); Esc and Ctrl-C mean No too.
fn ask_is_own_device(name: &str) -> bool {
    let (question, stakes, items) = own_device_question(name);
    ui::say("");
    ui::say(&format!("  {}", ui::paint(ui::Tone::Bold, &question)));
    ui::say(&ui::paint(ui::Tone::Dim, &format!("  {stakes}")));
    matches!(
        codeentry::pick_opts("", &items, codeentry::PickOpts { initial: 1, ..Default::default() }),
        Ok(codeentry::Picked::Item(0))
    )
}



/// `--expires` for the spoken-code path, parsed and bounded exactly like the
/// invitation path (`add --out`). Every pairing by code records an
/// introduction that ends (the `Pair` and the grants made under it), so the
/// value always bounds something: that introduction, and for an enrolment
/// also the certificate.
pub(crate) fn code_pair_ttl(expires: Option<&str>) -> Result<Option<u64>> {
    let Some(raw) = expires else {
        return Ok(None);
    };
    let ttl = crate::file_io::parse_mint_ttl(raw)?;
    if ttl == 0 || ttl > 30 * 24 * 3600 {
        bail!("invitations must expire between 1 second and 30 days");
    }
    Ok(Some(ttl))
}

/// What `tunlion grant <device> <capability>` does about a device's enrolment
/// ceiling. Only a DELEGATED device has one (`principal_ceiling_for` is None
/// for every other record), and for it a grant can neither widen the ceiling
/// nor add what it already holds. `grant` decides with this, and the pairing
/// hint below asks the same question, so the hint cannot name a command that
/// `grant` would then refuse.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GrantVsCeiling {
    /// No ceiling binds this device: proceed.
    Proceed,
    /// The ceiling already holds it; a bare grant would add nothing.
    AlreadyCovered,
    /// Outside the ceiling (or resource-scoped under one): only a new
    /// invitation carrying it can add it.
    OutsideCeiling,
}

pub(crate) fn grant_vs_ceiling(
    ceiling: Option<&[String]>,
    capability: &str,
    resource_scoped: bool,
) -> GrantVsCeiling {
    match ceiling {
        None => GrantVsCeiling::Proceed,
        Some(c) if !resource_scoped && c.iter().any(|x| x == capability) => {
            GrantVsCeiling::AlreadyCovered
        }
        Some(_) => GrantVsCeiling::OutsideCeiling,
    }
}

/// The one line printed after enrolling a device without shell: how to give it
/// one, as a command that parses AND that `grant` accepts for this device.
/// `caps` is what the enrolment recorded; `ceiling` is what binds it
/// (`principal_ceiling_for`): None for an owner's own device, which takes a
/// plain `grant` (a first-time-user test was told to re-add a device that
/// `tunlion grant p5-b shell` served at once). Only a delegated device whose
/// ceiling excludes shell is sent to a new invitation.
pub(crate) fn shell_not_granted_hint(
    name: &str,
    caps: &[String],
    ceiling: Option<&[String]>,
) -> Option<String> {
    if caps.iter().any(|c| c == "shell") {
        return None;
    }
    match grant_vs_ceiling(ceiling, "shell", false) {
        GrantVsCeiling::AlreadyCovered => None,
        GrantVsCeiling::Proceed => Some(format!(
            "shell was not granted to {}; to grant it later, run here: {}",
            crate::refusal::word(name),
            crate::refusal::owner_grant_shell_here(name)
        )),
        GrantVsCeiling::OutsideCeiling => {
            let mut allow: Vec<String> = ceiling.unwrap_or(caps).to_vec();
            allow.push("shell".to_string());
            let allow = allow.join(",");
            Some(format!(
                "shell was not granted, and a grant cannot widen this device's ceiling; to allow a terminal later, re-add it with shell:  tunlion add --for {} --allow {allow}",
                crate::refusal::word(name)
            ))
        }
    }
}

/// `internal` means: issue the peer an owner-signed certificate and admit it to
/// this mesh. `posture` is the ceiling to grant it, empty meaning the
/// same-person default. Both are decided by the operator at the moment of
/// adding, because that is when they know what the machine is for.
/// The one store gate: a host that owns a PairCode may not store without the
/// token its signaling ceremony acquired. A joiner with no local code has
/// nothing to consume and is allowed.
fn signal_store_has_token(code: Option<&PairCode>, token: Option<u64>) -> bool {
    code.is_none() || token.is_some()
}

/// The outcome of trying to acquire the signaling carrier's token. These are
/// exactly the three states the event loop needs: keep going, retry later, and
/// stop because a carrier already consumed the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignalingClaimStart {
    Started,
    Waiting,
    Blocked,
}

/// Release the signaling claim (if any) this command still owns after its
/// event loop. `fail` checks the current token under the same lock as
/// `confirm`, so an abandoned claim is released while a consumed winner and a
/// newer carrier's token are untouched. The existing bounded backoff applies.
pub(crate) fn release_owned_signaling_claim(
    code: Option<&PairCode>,
    token: Option<u64>,
    now: Instant,
) {
    if let (Some(code), Some(token)) = (code, token) {
        code.fail(token, now);
    }
}

/// Take a signaling token through the code's single CAS. Used by the PairUsed
/// handler and by the first PAKE frame, so a missing or delayed PairUsed is a
/// retry, never an implicit token.
pub(crate) fn start_signaling_claim(
    code: &PairCode,
    token: &mut Option<u64>,
    now: Instant,
) -> SignalingClaimStart {
    match code.begin(PairCarrier::Signaling, now) {
        Begin::Started(t) => {
            *token = Some(t);
            SignalingClaimStart::Started
        }
        Begin::Busy => SignalingClaimStart::Waiting,
        Begin::Closed => SignalingClaimStart::Blocked,
    }
}

/// Run the one store only after this carrier's claim is still current. A host
/// that owns a code with no token stores nothing; a stale or already-consumed
/// token stores nothing; only the winning token reaches `store`.
pub(crate) fn store_after_signaling_claim<T>(
    code: Option<&PairCode>,
    token: Option<u64>,
    now: Instant,
    store: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if !signal_store_has_token(code, token) {
        bail!("pairing store without a signaling claim token");
    }
    if let Some(code) = code {
        let token = token.expect("checked token presence");
        if !code.confirm(token, now) {
            bail!("this code was already used by a nearby device");
        }
    }
    store()
}

pub(crate) async fn pair_cmd(
    server: &str,
    mut code: Option<String>,
    name: Option<String>,
    mut word: Option<String>,
    relay: bool,
    internal: bool,
    posture: Vec<String>,
    // `--expires`, already parsed and bounded (`code_enrolment_ttl`): the
    // lifetime of the certificate an `internal` pairing issues. None keeps the
    // default certificate lifetime.
    enrol_ttl: Option<u64>,
    // `add <name>` on a terminal: the person has said who, and nothing else is
    // worth asking before the code is on screen. Skips the guided "choose words"
    // entry (Enter there only ever meant "generate them") and puts the file
    // alternative on the code screen instead, where it is relevant.
    quick: bool,
    // `--nearby`: use the LAN carrier only, with no signaling attempt.
    nearby: bool,
) -> Result<()> {
    pair_with_purpose(server, code, name, word, relay, internal, posture, enrol_ttl, quick, None, nearby).await
}

pub(crate) async fn temporary_cmd(
    server: &str,
    mut spec: filament_peerloop::access::AccessSpec,
    lifetime: filament_peerloop::access::Lifetime,
    relay: bool,
) -> Result<()> {
    spec.validate()?;
    crate::access_ui::settle_shell_account(&mut spec)?;
    pair_with_purpose(server, None, None, None, relay, false, Vec::new(), None, true, Some((spec, lifetime)), false).await
}

#[allow(clippy::too_many_arguments)]
async fn pair_with_purpose(
    server: &str,
    mut code: Option<String>,
    name: Option<String>,
    mut word: Option<String>,
    relay: bool,
    internal: bool,
    posture: Vec<String>,
    enrol_ttl: Option<u64>,
    quick: bool,
    temporary_spec: Option<(filament_peerloop::access::AccessSpec, filament_peerloop::access::Lifetime)>,
    nearby: bool,
) -> Result<()> {
    // What a pairing allows is what it grants: a value that names no grant is
    // refused before a code is shown, never dropped after saying it was given.
    for cap in &posture {
        if filament_peerloop::access_gate::verb_of_request(cap).is_none() {
            crate::bail_usage!(
                "unknown --allow value '{cap}': a pairing can allow transfer (files), mount (folders) or shell"
            );
        }
    }
    // `add --for KIND --via code --json`: a program is there to read the code
    // (its event line) and show it to the person, so it is not refused for
    // want of a terminal. Temporary access and a plain pair still are.
    let for_program = crate::exit_codes::json_mode() && FOR_PROGRAM.load(std::sync::atomic::Ordering::Relaxed) && temporary_spec.is_none();
    if code.is_none() && word.is_none() && !interactive_allowed() && !for_program {
        let (message, exit_code) = fleet_ui::pair_ui::err_pair_interactive();
        eprintln!("{message}");
        std::process::exit(exit_code);
    }
    // INTERACTIVE GATE (scripts safe by default, see `interactive_allowed`).
    //   * `pair` with no code AND no --word -> guided CREATE entry. Empty submit
    //     falls back to today's auto-mint; typed words become the chosen password.
    //   * `pair <malformed>` (a positional that isn't a valid claim shape) ->
    //     banner, then guided CLAIM entry PRE-FILLED with the normalized input.
    // When the gate is closed we keep EXACTLY today's behavior below.
    //
    // If the guided CREATE entry runs, it mints the nameplate ONCE here and shows
    // it in the preview; we carry it forward so the code we actually create uses
    // the SAME number the user saw (no shown-one-number, got-another mismatch).
    let mut preview_nameplate: Option<String> = None;
    if word.is_none() && interactive_allowed() {
        let malformed = code.as_deref().filter(|c| {
            // A "valid claim shape" is words + a trailing dash-group; anything that
            // split_code can't peel into (nameplate, non-empty words) is malformed.
            let normalized = crate::pake::norm_code(c);
            let (np, pw) = crate::pake::split_code(&normalized);
            pw.is_empty() || np.is_empty()
        });
        match (&code, malformed) {
            // `add <name>`: generated words, no entry. --word still chooses them.
            (None, _) if quick => {}
            // No code at all -> CREATE entry.
            (None, _) => {
                let auto_np = crate::pake::words::mint_pair_nameplate();
                match codeentry::run(
                    "  add / choose words  ",
                    codeentry::Mode::Create,
                    "",
                    &auto_np,
                )? {
                    codeentry::Outcome::Submitted(words) => {
                        word = Some(words);
                        // Reuse the SAME nameplate we just previewed, so the code
                        // we mint matches the number the user saw.
                        preview_nameplate = Some(auto_np);
                    }
                    // They typed a code they were GIVEN. Accept it, exactly as
                    // `join <code>` does, instead of minting a second code from
                    // its words that nobody on the other side is waiting on.
                    codeentry::Outcome::Claim(given) => {
                        ui::say(&ui::paint(
                            ui::Tone::Dim,
                            &format!("  accepting the code you were given:  tunlion join {given}"),
                        ));
                        code = Some(given);
                    }
                    // Empty submit -> fall through to auto-mint, but still keep the
                    // previewed nameplate so an empty (auto-words) create reuses it.
                    codeentry::Outcome::Empty => preview_nameplate = Some(auto_np),
                    codeentry::Outcome::Cancelled => return Err(cancelled()),
                    codeentry::Outcome::Interrupted => {
                        crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED)
                    }
                }
            }
            // Malformed positional -> banner + prefilled CLAIM entry.
            (Some(raw), Some(_)) => {
                malformed_entry_banner(raw);
                let prefill = crate::pake::norm_code(raw);
                match codeentry::run("  add / code  ", codeentry::Mode::Claim, &prefill, "")? {
                    codeentry::Outcome::Submitted(c) | codeentry::Outcome::Claim(c) => code = Some(c),
                    // Empty submit on a claim-fix means "give up on this code".
                    codeentry::Outcome::Empty => return Err(cancelled()),
                    codeentry::Outcome::Cancelled => return Err(cancelled()),
                    codeentry::Outcome::Interrupted => {
                        crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED)
                    }
                }
            }
            // A well-formed positional -> no prompt, proceed as today.
            (Some(_), None) => {}
        }
    }
    // STEERING: --word lets the creator choose the SPAKE2 password. The positional
    // `code` arg still means "claim", so --word + a code is contradictory.
    if word.is_some() && code.is_some() {
        bail!(
            "--word chooses your OWN pairing words (creator); it can't be combined with a code to claim. Drop one."
        );
    }
    // A custom phrase must clear the password gate (Decision #3) BEFORE we touch
    // the network. Normalize with the SHARED norm_code so the echoed/created code
    // is exactly what SPAKE2 will hash, then validate against the blocklist.
    let custom_words: Option<String> = match &word {
        Some(w) => {
            let (words, _np) = crate::pake::split_chosen_code(&crate::pake::norm_code(w));
            if let Err(why) = crate::pake::words::validate_chosen_password(&words, &display_name())
            {
                bail!("'{w}' is too weak: {why}");
            }
            Some(words)
        }
        None => None,
    };
    // Debug lines (ICE, link adoption, source locations) are not part of a
    // pairing's output; when a SAVED setting turned them on, say so once.
    if let Some(note) = ui::saved_debug_note() {
        ui::say(&note);
    }
    if internal {
        if code.is_none() {
            let requested = if posture.is_empty() { default_device_ceiling() } else { posture.clone() };
            crate::enrollment_review::show(identity::enrollment::Relationship::OwnDevice, &requested);
        }
        // Action-first setup: use the existing atomic, owner-only key store.
        // Guided cancellation and invalid input above cannot mint an identity.
        crate::identity_flow::ensure_user_key(false)?;
    }
    let for_person = FOR_PERSON.load(std::sync::atomic::Ordering::Relaxed);
    let my_uid = mk_uid("p");
    let transport_context = crate::transport_context::for_root(&crate::settings::config_dir())?;
    // The home screen may already have opened this connection while the
    // person was choosing (preconnect.rs); otherwise connect now, as always.
    // `--nearby` never touches the server. A plain code also falls back to the
    // LAN carrier when signaling is unreachable; owner enrolment and temporary
    // access stay server-only because this carrier issues neither.
    let plain_pair = !internal && temporary_spec.is_none() && !for_person;
    if nearby {
        if internal || temporary_spec.is_some() || for_person {
            bail!("--nearby carries a plain pairing only; this operation needs the server");
        }
        return match &code {
            Some(c) => crate::lan_pair::join_standalone(c, name, true).await,
            None => {
                let words = custom_words.clone().unwrap_or_else(crate::pake::words::mint_words);
                let np = preview_nameplate.clone().unwrap_or_else(crate::pake::words::mint_pair_nameplate);
                crate::lan_pair::host_standalone(words, np).await
            }
        };
    }
    let (sio, tx, rx) = match crate::preconnect::take(server).await {
        Some(warm) => warm,
        None => {
            let (tx, rx) = mpsc::unbounded_channel::<Ev>();
            match net::connect_signaling(&transport_context, server, tx.clone()).await {
                Ok(sio) => (sio, tx, rx),
                Err(e) if plain_pair => {
                    ui::say(&ui::paint(ui::Tone::Dim, &format!("  server unreachable ({e:#}); trying the local network")));
                    return match &code {
                        Some(c) => crate::lan_pair::join_standalone(c, name, false).await,
                        None => {
                            let words = custom_words.clone().unwrap_or_else(crate::pake::words::mint_words);
                            let np = preview_nameplate.clone().unwrap_or_else(crate::pake::words::mint_pair_nameplate);
                            crate::lan_pair::host_standalone(words, np).await
                        }
                    };
                }
                Err(e) => return Err(e),
            }
        }
    };
    // A code that looks like a one-time TRANSFER code (word-word-NNN, 2-3 digit
    // trailing) typed into `pair`, which runs the PAKE pairing ceremony,
    // redirect clearly before the handshake stalls against a peer that isn't
    // pairing. ADVISORY only (by trailing-number width); PAKE still authenticates.
    if let Some(c) = &code {
        if regex_lite_code(c) && !looks_like_pake_code(c) {
            bail!(
                "'{c}' looks like a one-time TRANSFER code (from `tunlion send --code`), not a pairing code.\n  \
                 To receive that transfer: run `tunlion receive {c}`\n  \
                 An add code ends in a 4-digit number, e.g. `brave-otter-3141`."
            );
        }
    }
    {
        let tx = tx.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            // Bounded force-exit guarantee: the Interrupted bail unwinds and drops
            // the peers, and a webrtc/quinn drop can itself deadlock. Arm a
            // watchdog so Ctrl-C always exits promptly regardless.
            shutdown::arm_force_exit(130, shutdown::grace());
            let _ = tx.send(Ev::Interrupted);
        });
    }
    let temporary = temporary_spec
        .map(|(spec, lifetime)| crate::temporary_session::Session::host(spec, lifetime))
        .transpose()?
        .map(|session| Box::new(session) as Box<dyn filament_peerloop::pair::TemporaryAccess>);
    // Once the code is CLAIMED, the ceremony must finish in seconds. 60s is
    // generous (covers a slow cross-NAT WebRTC with its 3x15s establishment
    // retries); TUNLION_PAIR_GRACE_SECS shortens it for gate 17b.
    let ceremony_budget = Duration::from_secs(
        std::env::var("TUNLION_PAIR_GRACE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60),
    );
    let request = filament_peerloop::pair::PairRequest {
        server: server.to_string(),
        code,
        name,
        my_name: display_name(),
        my_uid,
        relay,
        internal,
        for_person,
        posture: posture.clone(),
        enrol_ttl,
        custom_words,
        preview_nameplate,
        can_ask: interactive_allowed() && !crate::exit_codes::json_mode(),
        ceremony_budget,
        // Gate 17b hook: connect but never complete, so the ceremony budget fires
        // deterministically (same-machine pairs otherwise finish in ~1s).
        stall: test_hooks::pair_stall(),
    };
    let env = filament_peerloop::pair::PairEnv {
        store: crate::devices_store::store(),
        overlay: filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path()),
        access_dir: crate::settings::config_dir(),
        transport_context,
        log: crate::host_impl::cli_log(),
        host: crate::host_impl::cli_host(),
    };
    let mut events = CliPairEvents {
        server: server.to_string(),
        internal,
        for_person,
        for_program,
        quick,
        plain_pair,
        posture,
    };
    let end = filament_peerloop::pair::drive(
        request,
        &env,
        filament_peerloop::pair::PairSignaling { sio, tx, rx },
        temporary,
        &mut events,
    )
    .await?;
    let filament_peerloop::pair::PairEnd::Paired(out) = end else {
        return Ok(());
    };
    // This device was certified as someone's own device: it may take that
    // owner's mesh only if its person says yes here (never in a pipe or for a
    // program).
    if let Some(inv) = out.own_inviter.filter(|_| out.joined_mesh && !for_program && interactive_allowed()) {
        if let Err(e) = crate::own_device::consent_and_record(&out.owner_name, inv, filament_peerloop::own_enrol::ClaimedBy::OtherDevice) {
            ui::say(&format!("  {e:#}"));
        }
    }
    // The owner's own device, certified here: its Enrol needs owner proof, one
    // touch now or the pending queue.
    if let Some(device) = out.issued_device.filter(|_| internal && !for_person && !for_program && interactive_allowed()) {
        if let Err(e) = crate::own_device::enrol_joined(&out.name, device).await {
            ui::say(&format!("  {} is not enrolled in your mesh: {e:#}", out.name));
        }
    }
    offer_background_after_pairing();
    Ok(())
}

/// The CLI's screens for a pairing: every line `tunlion add` and `tunlion
/// join <code>` print, driven by the library's pairing driver.
struct CliPairEvents {
    server: String,
    internal: bool,
    for_person: bool,
    for_program: bool,
    quick: bool,
    plain_pair: bool,
    posture: Vec<String>,
}

#[async_trait::async_trait]
impl filament_peerloop::pair::PairEvents for CliPairEvents {
    fn owner_key(&self) -> Option<identity::UserKey> {
        load_owner_key()
    }
    fn map_store_error(&self, error: anyhow::Error) -> anyhow::Error {
        crate::devices_store::map_error(error)
    }
    fn lift_key_revocation(&self, key: &[u8; 32]) -> Result<Option<u64>> {
        crate::fleet_support::lift_key_revocation(key).map(|lifted| lifted.first().map(|(_, at, _)| *at))
    }
    fn drop_identity_expose(&self) -> bool {
        test_hooks::drop_identity_expose()
    }
    fn stop_reason(&self) -> Option<String> {
        STDIN_CLOSED.load(std::sync::atomic::Ordering::Relaxed).then(|| {
            "the program showing the code went away (its pipe closed), so the code ended; the server frees it at its timeout".to_string()
        })
    }
    fn temporary_recipient(
        &mut self,
        binding: filament_peerloop::send::ceremony::TemporaryBinding,
    ) -> Result<Box<dyn filament_peerloop::pair::TemporaryAccess>> {
        Ok(Box::new(crate::temporary_session::Session::recipient(binding)))
    }

    fn joining(&mut self, code: &str) {
        ui::say(&format!("  Joining with code {}", ui::paint(ui::Tone::Brand, code)));
    }
    fn using_words(&mut self, code: &str) {
        ui::say(&format!("  using your words: {}", ui::paint(ui::Tone::Brand, code)));
    }
    async fn code_ready(
        &mut self,
        screen: filament_peerloop::pair::CodeScreen<'_>,
    ) -> Option<Box<dyn filament_peerloop::pair::SideCarrier>> {
        let full = screen.full;
        ui::timing("pairing code shown");
        // Under --json, a program shows the code (the desktop app's
        // Make a code): one event line ahead of the result, as
        // `send --json` does for its code.
        if crate::exit_codes::json_mode() {
            ui::json_event(&code_event(full));
        }
        // The program showing the code holds our stdin: its end
        // (the window closed, crashed or was killed) withdraws the
        // code, so no code outlives the screen that shows it.
        if self.for_program && crate::platform::stdin_is_pipe() && !STDIN_WATCHED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            std::thread::spawn(|| {
                use std::io::Read;
                let mut sink = [0u8; 256];
                let mut stdin = std::io::stdin();
                while matches!(stdin.read(&mut sink), Ok(n) if n > 0) {}
                STDIN_CLOSED.store(true, std::sync::atomic::Ordering::Relaxed);
            });
        }
        ui::clipboard(full);
        ui::say("");
        ui::say(&format!("      {}", ui::paint(ui::Tone::Brand, &full.to_uppercase())));
        ui::say("");
        // The prototype's code screen: the code, where to type it, keep
        // this open. Everything else fits on one dim line.
        // What the other device will BECOME, before anyone types the
        // code: the wrong outcome must not be the easy one to miss.
        let caps = if self.posture.is_empty() { default_device_ceiling() } else { self.posture.clone() };
        if screen.temporary_line.is_some() {
            // Temporary access pairs nothing: the guest gets the scope
            // reviewed above, and a browser can redeem the code too.
            ui::say("  Whoever enters this code gets only what is listed above.");
            ui::say(&format!(
                "  On the other device: tunlion join, or enter it at {}",
                crate::access_ui::terminal_label(self.server.trim_start_matches("https://").trim_end_matches('/'))
            ));
        } else {
            ui::say(&code_screen_promise(
                screen.petname,
                self.internal && load_owner_key().is_some(),
                self.for_person,
                load_owner_key().is_some() && interactive_allowed(),
                &caps,
            ));
            ui::say("  On the other device: tunlion join");
        }
        ui::say("  Enter this code there. Keep this window open.");
        if interactive_allowed() {
            ui::say(&ui::qr_or_text(full, 6));
        }
        // The HOW question was skipped to get here in one step, so its
        // other answer is offered here instead: the file path was once
        // reachable only by a flag nobody was told about.
        ui::say(&ui::paint(
            ui::Tone::Dim,
            &if let Some(line) = screen.temporary_line.as_deref() {
                format!("  {line}")
            } else if self.quick {
                "  works once \u{b7} 10 min \u{b7} not both here? tunlion add --via file".to_string()
            } else {
                "  works once \u{b7} 10 min \u{b7} or scan it in the Tunlion app".to_string()
            },
        ));
        // The same code is visible on the LAN while it is on screen,
        // but only for a plain pairing. Temporary access, owner
        // enrolment and person codes keep their own authority model.
        let mut id = [0u8; 16];
        if self.plain_pair && getrandom::getrandom(&mut id).is_ok() {
            let code_state = PairCode::new(id, Instant::now());
            ui::say(&format!("  nearby: {}  (compare with the other screen)", code_state.label()));
            let host = match crate::lan_pair::spawn_host(code_state.clone(), screen.words.to_string(), screen.nameplate.to_string()).await {
                Ok(h) => Some(h),
                Err(e) => {
                    ui::debug(&format!("lan pairing unavailable: {e:#}"));
                    None
                }
            };
            return Some(Box::new(LanCarrier { code: code_state, token: None, host }));
        }
        None
    }
    fn code_claimed(&mut self) {
        ui::say(&step_line("Code claimed"));
    }
    fn code_accepted(&mut self) {
        ui::say(&step_line("Code accepted"));
    }
    fn connected(&mut self, name: &str) {
        ui::say(&step_line(&format!("Connected to {}", ui::paint(ui::Tone::Bold, name))));
    }
    fn verified(&mut self) {
        ui::say(&step_line("Verified end to end"));
    }
    fn certified_peer(&mut self, caps: &[String]) {
        ui::say(&step_line(&format!("Certified with your owner key \u{b7} it may {}", plain_caps(caps))));
    }
    fn kept_as_pairing(&mut self) {
        ui::say(&ui::paint(ui::Tone::Dim, "  \u{b7} kept as a pairing: files only, no owner certificate"));
    }
    fn waiting_for_owner(&mut self, owner: &str) {
        ui::say(&ui::paint(
            ui::Tone::Dim,
            &format!("  \u{b7} waiting for {owner} to confirm this is one of its owner's devices"),
        ));
    }
    fn certified_by(&mut self, owner: &str) {
        ui::say(&step_line(&certified_by_line(owner)));
    }
    fn ask_own_device(&mut self, who: String) -> filament_peerloop::pair::Answer {
        Box::pin(async move { tokio::task::spawn_blocking(move || ask_is_own_device(&who)).await.unwrap_or(false) })
    }
    fn same_person_banner(&mut self, name: &str) {
        ui::say(&fleet_ui::pair_ui::render_same_person_banner(name));
    }
    fn shell_not_granted(&mut self, name: &str, caps: &[String], ceiling: Option<&[String]>) {
        if let Some(hint) = shell_not_granted_hint(name, caps, ceiling) {
            ui::say(&ui::paint(ui::Tone::Dim, &format!("  {hint}")));
        }
    }
    fn introduced(&mut self, name: &str, allowed: &[String], until: u64) {
        ui::say(&step_line(&format!(
            "{name} may {} on this device until {}",
            plain_caps(allowed),
            filament_peerloop::consent::clock_text(until, filament_peerloop::access_store::now_utc_secs())
        )));
    }
    fn external_notice(&mut self, name: &str, internal: bool) {
        let (headline, detail, steps) = external_pairing_notice(name, &display_name(), internal);
        ui::caution(&headline, Some(detail.as_str()), &steps);
    }
    async fn readmitted(&mut self, name: &str, forgotten_at: u64) {
        ui::say(&format!(
            "  {} {}",
            ui::paint(ui::Tone::Ok, ui::glyph_ok()),
            crate::fleet_support::readmit_line(name, forgotten_at)
        ));
        let _ = crate::revocation_live::tell_daemon().await;
    }
    fn finished(&mut self, s: &filament_peerloop::pair::PairSummary) -> Option<anyhow::Error> {
        let n = s.name.as_str();
        if s.same_person && self.for_person {
            ui::caution(
                &format!("'{n}' is one of your own devices, so it was kept as one, not filed as a person"),
                Some("it holds your identity's certificate, and pairing cannot make your own device someone else's"),
                &[format!("tunlion devices forget {} -y", crate::refusal::word(n))],
            );
        }
        if s.same_person {
            ui::say(&fleet_ui::pair_ui::render_same_person_success(n));
        } else if s.inviter_refused {
            // Refusal is not silence: the certificate names another device,
            // so this device did not take that owner's mesh.
            ui::caution(&filament_peerloop::pair::inviter_refused_line(n), None, &[]);
        } else if s.issued || s.joined_mesh {
            // The one line that says what you got.
            ui::say(&step_line(&enrolled_final_line(n, s.joined_mesh)));
            ui::say(&ui::paint(
                ui::Tone::Dim,
                &format!("  next: tunlion send <file> --to {} \u{b7} tunlion devices", crate::refusal::word(n)),
            ));
        } else if s.same_identity_member {
            ui::say(&format!(
                "  {} {} connected \u{b7} your devices",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                ui::paint(ui::Tone::Bold, n),
            ));
        } else {
            ui::say(&format!(
                "  {} {} connected \u{b7} remembered on both devices",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                ui::paint(ui::Tone::Bold, n),
            ));
            if s.named_by_default {
                ui::say(&ui::paint(ui::Tone::Dim, &format!("  saved as '{n}' \u{b7} rename any time: {}", rename_hint(n))));
            }
            ui::say(&ui::paint(ui::Tone::Dim, &format!("  next: tunlion send <file> --to {}", crate::refusal::word(n))));
            // What THIS device became, said plainly: the other
            // side holds an identity and chose a pairing.
            if s.declined_with_identity {
                ui::say(&ui::paint(ui::Tone::Dim, &format!("  this device is paired with {n}, not one of its owner's devices")));
            }
        }
        let failed = report_enrolment_outcome(&s.outcome, n);
        // The program that showed the code learns what the pairing became, in
        // the result line.
        if self.for_program && failed.is_none() {
            if let Some(w) = outcome_word(&s.outcome, s.owner_asked_own, s.issued, s.same_person || s.same_identity_member) {
                ui::json_out(&json!({ "ok": true, "verb": "add", "name": n, "outcome": w }));
            }
        }
        failed
    }
}

/// The LAN carrier of a creator's code: the code's one-winner state, the
/// signaling claim this command holds on it, and the LAN host.
struct LanCarrier {
    code: PairCode,
    token: Option<u64>,
    host: Option<crate::lan_pair::HostHandle>,
}

#[async_trait::async_trait]
impl filament_peerloop::pair::SideCarrier for LanCarrier {
    async fn poll(&mut self) -> Option<Result<()>> {
        let ev = self.host.as_mut().and_then(|h| h.events.try_recv().ok())?;
        match ev {
            crate::lan_pair::HostEvent::Outcome(out) => {
                if !self.code.confirm(out.token, Instant::now()) {
                    return None;
                }
                let name = match crate::lan_pair::persist_plain(&out) {
                    Ok(name) => name,
                    Err(e) => return Some(Err(e)),
                };
                let confirmed = if let Some(mut h) = self.host.take() {
                    h.mark_stored();
                    let ev = tokio::time::timeout(std::time::Duration::from_secs(12), h.events.recv())
                        .await
                        .ok()
                        .flatten();
                    h.learn(&name, &out.hello);
                    h.shutdown().await;
                    matches!(ev, Some(crate::lan_pair::HostEvent::Stored(true)))
                } else {
                    false
                };
                ui::say(&ui::paint(ui::Tone::Dim, if confirmed {
                    "  the other device says it saved this pairing"
                } else {
                    "  saved here; the other device has not confirmed it saved"
                }));
                Some(Ok(()))
            }
            crate::lan_pair::HostEvent::Failed { why, .. } => {
                ui::debug(&format!("lan pairing attempt failed: {why}"));
                None
            }
            crate::lan_pair::HostEvent::Stored(_) => None,
        }
    }
    fn on_code_used(&mut self) -> filament_peerloop::pair::ClaimStart {
        match start_signaling_claim(&self.code, &mut self.token, Instant::now()) {
            SignalingClaimStart::Started => filament_peerloop::pair::ClaimStart::Started,
            SignalingClaimStart::Waiting => {
                // Backoff or another active carrier: not a spent claim.
                // A later PAKE frame retries begin; do not poison.
                ui::debug("  signaling claim waits for the code's current attempt");
                filament_peerloop::pair::ClaimStart::Waiting
            }
            SignalingClaimStart::Blocked => {
                ui::say("  this code was already used; this claim cannot proceed");
                filament_peerloop::pair::ClaimStart::Blocked
            }
        }
    }
    fn claim_for_frame(&mut self) -> filament_peerloop::pair::ClaimStart {
        if self.token.is_some() {
            return filament_peerloop::pair::ClaimStart::Started;
        }
        match start_signaling_claim(&self.code, &mut self.token, Instant::now()) {
            SignalingClaimStart::Started => filament_peerloop::pair::ClaimStart::Started,
            SignalingClaimStart::Waiting => filament_peerloop::pair::ClaimStart::Waiting,
            SignalingClaimStart::Blocked => filament_peerloop::pair::ClaimStart::Blocked,
        }
    }
    fn confirm_store(&mut self) -> Result<()> {
        store_after_signaling_claim(Some(&self.code), self.token, Instant::now(), || Ok(()))
    }
    fn release(&mut self) {
        release_owned_signaling_claim(Some(&self.code), self.token, Instant::now());
    }
    async fn shutdown(&mut self) {
        if let Some(mut h) = self.host.take() {
            h.shutdown().await;
        }
    }
}

#[cfg(test)]
mod promise_tests {
    use super::*;

    #[test]
    fn a_host_cannot_store_without_a_signal_claim_token() {
        let code = PairCode::new([3; 16], Instant::now());
        assert!(signal_store_has_token(None, None), "a joiner has no local code to consume");
        assert!(!signal_store_has_token(Some(&code), None), "a host must hold the CAS token");
        assert!(signal_store_has_token(Some(&code), Some(1)));
    }

    // The exact helper called after the pair async block: an abandoned owned
    // claim is released, while a consumed winner and a newer LAN token survive.
    #[test]
    fn post_loop_cleanup_releases_only_the_owned_abandoned_claim() {
        let t0 = Instant::now();

        // Abandoned signaling claim: released, so the next carrier can start.
        let abandoned = PairCode::new([21; 16], t0);
        let mut token = None;
        assert_eq!(
            start_signaling_claim(&abandoned, &mut token, t0),
            SignalingClaimStart::Started
        );
        let owned = token.expect("the owned signaling token");
        release_owned_signaling_claim(Some(&abandoned), Some(owned), t0 + Duration::from_secs(2));
        assert!(matches!(
            abandoned.begin(PairCarrier::Lan, t0 + Duration::from_secs(3)),
            Begin::Started(_)
        ));

        // Consumed winner: the old signaling token is stale and changes nothing.
        let won = PairCode::new([22; 16], t0);
        let mut stale_token = None;
        assert_eq!(
            start_signaling_claim(&won, &mut stale_token, t0),
            SignalingClaimStart::Started
        );
        let stale = stale_token.expect("the stale signaling token");
        won.fail(stale, t0);
        let lan_token = match won.begin(PairCarrier::Lan, t0 + Duration::from_secs(2)) {
            Begin::Started(t) => t,
            other => panic!("LAN carrier starts after backoff: {other:?}"),
        };
        assert!(won.confirm(lan_token, t0 + Duration::from_secs(3)));
        release_owned_signaling_claim(Some(&won), Some(stale), t0 + Duration::from_secs(4));
        assert_eq!(won.winner(), Some(PairCarrier::Lan));
        assert_eq!(
            won.begin(PairCarrier::Signaling, t0 + Duration::from_secs(5)),
            Begin::Closed
        );

        // A newer LAN token: the abandoned signaling token must not release it.
        let newer = PairCode::new([23; 16], t0);
        let mut old_token = None;
        assert_eq!(
            start_signaling_claim(&newer, &mut old_token, t0),
            SignalingClaimStart::Started
        );
        let old = old_token.expect("the abandoned signaling token");
        let fresh_lan = match newer.begin(
            PairCarrier::Lan,
            t0 + crate::pair_code::CEREMONY_BUDGET,
        ) {
            Begin::Started(t) => t,
            other => panic!("stale claim is reclaimable: {other:?}"),
        };
        release_owned_signaling_claim(
            Some(&newer),
            Some(old),
            t0 + crate::pair_code::CEREMONY_BUDGET + Duration::from_secs(1),
        );
        assert!(
            newer.confirm(
                fresh_lan,
                t0 + crate::pair_code::CEREMONY_BUDGET + Duration::from_secs(2),
            ),
            "the newer LAN token must still confirm"
        );
        assert_eq!(newer.winner(), Some(PairCarrier::Lan));
    }

    // `add <device>` over a spoken code: --allow omitted means the shared
    // inbox-transfer default, never shell ("pairing alone never yields a
    // shell", `grant` help). Mount is an explicit opt-in.
    #[test]
    fn code_path_default_ceiling_has_no_shell_or_mount() {
        let caps = default_device_ceiling();
        assert_eq!(caps, vec!["transfer"]);
        assert!(!caps.iter().any(|c| c == "shell" || c == "mount"));
    }

    // --expires reaches the enrolment, parsed and bounded like `add --out`.
    #[test]
    fn code_path_expires_is_parsed_and_bounded() {
        assert_eq!(code_pair_ttl(None).unwrap(), None);
        assert_eq!(code_pair_ttl(Some("2h")).unwrap(), Some(7200));
        assert_eq!(code_pair_ttl(Some("30d")).unwrap(), Some(30 * 24 * 3600));
        assert!(code_pair_ttl(Some("31d")).is_err());
        assert!(code_pair_ttl(Some("0")).is_err());
        assert!(code_pair_ttl(Some("soon")).is_err());
    }

    // The printed remedy must be a command that parses AND one `grant` would
    // carry out for that device: a plain grant for a device no ceiling binds,
    // a re-add (keeping the ceiling, adding shell) only where the ceiling
    // truly excludes shell.
    #[test]
    fn the_suggested_shell_command_parses_and_grant_accepts_it() {
        use clap::Parser;
        let parse = |hint: &str, verb: &str| -> Vec<String> {
            let start = hint.find(verb).expect("the hint names a command");
            let cmd = hint[start..].trim();
            let argv: Vec<String> = cmd.split_whitespace().map(str::to_string).collect();
            assert!(
                crate::Cli::try_parse_from(&argv).is_ok(),
                "suggested command does not parse: {cmd}"
            );
            argv
        };
        let caps = default_device_ceiling();

        // An owner's own device: no ceiling binds it, so a grant here is the
        // way, naming both devices by name.
        let hint = shell_not_granted_hint("p5-b", &caps, None).expect("a hint is printed");
        assert!(hint.contains("tunlion grant p5-b shell --on "), "{hint}");
        // Copyable as printed: no key and no placeholder to type in.
        assert_eq!(crate::tests::hint_problems(&hint), Vec::<String>::new(), "{hint}");
        assert_eq!(grant_vs_ceiling(None, "shell", false), GrantVsCeiling::Proceed);

        // A delegated device whose ceiling excludes shell: `grant` refuses,
        // so the hint is the re-add, and it keeps the ceiling it had.
        let hint = shell_not_granted_hint("laptop", &caps, Some(caps.as_slice())).expect("a hint");
        assert!(!hint.contains("tunlion grant"), "{hint}");
        let argv = parse(&hint, "tunlion add");
        assert_eq!(argv.last().map(String::as_str), Some("transfer,shell"));
        assert_eq!(
            grant_vs_ceiling(Some(caps.as_slice()), "shell", false),
            GrantVsCeiling::OutsideCeiling
        );

        // Shell already there, by the enrolment or by the ceiling: no hint.
        let with_shell = vec!["transfer".to_string(), "shell".to_string()];
        assert!(shell_not_granted_hint("laptop", &with_shell, None).is_none());
        assert!(shell_not_granted_hint("laptop", &caps, Some(with_shell.as_slice())).is_none());
    }

    /// The serving-off refusal lives in the library now and decides "outside
    /// the ceiling" with its own one-line containment. `pair_cmd`'s
    /// `grant_vs_ceiling` is the CLI's rule for the same question (which
    /// command to suggest), so pin them together: a future edit to either
    /// must fail here rather than let the refusal and the remedy disagree.
    #[test]
    fn the_serving_off_ceiling_rule_matches_grant_vs_ceiling() {
        use filament_peerloop::shell::off::ceiling_excludes;
        let covered = vec!["transfer".to_string(), "shell".to_string()];
        let outside = vec!["transfer".to_string()];
        for ceiling in [None, Some(&covered[..]), Some(&outside[..]), Some(&[][..])] {
            let cli =
                grant_vs_ceiling(ceiling, "shell", false) == GrantVsCeiling::OutsideCeiling;
            assert_eq!(
                ceiling_excludes(ceiling, "shell"),
                cli,
                "library and pair_cmd disagree for {ceiling:?}"
            );
        }
    }
}

/// The `--json` event that carries a pairing code: `{"event":"code","code":...}`.
pub(crate) fn code_event(full: &str) -> Value {
    json!({ "event": "code", "code": full })
}

/// The rename hint printed after a pairing saved a device under a default
/// name, with the name quoted so it pastes as ONE argument: a browser called
/// `Alice's iPad` used to print `tunlion devices rename Alice's iPad <name>`,
/// which a shell reads as an unterminated quote. Pure.
pub(crate) fn rename_hint(name: &str) -> String {
    format!("tunlion devices rename {} <new-name>", crate::refusal::word(name))
}

/// What to say when a pairing filed the peer as EXTERNAL because the two
/// devices already hold DIFFERENT identities. `asked_to_own` is `add <device>`
/// (`--internal`): the operator meant "one of mine", so the steps make the PEER
/// join this identity; otherwise they make THIS device join the peer's.
/// Every step is a command the CLI accepts (pinned by the test below).
pub(crate) fn external_pairing_notice(
    peer: &str,
    me: &str,
    asked_to_own: bool,
) -> (String, String, Vec<String>) {
    let peer_w = crate::refusal::word(peer);
    let me_w = crate::refusal::word(me);
    let headline = format!("'{peer}' was filed as EXTERNAL, not as one of your devices");
    let detail = if asked_to_own {
        format!(
            "'{peer}' already has its own identity, different from this device's, so pairing could not make it yours. External devices are someone else's: time-boxed and deny-by-default."
        )
    } else {
        format!(
            "'{peer}' and this device have different identities, so each is EXTERNAL to the other: time-boxed and deny-by-default."
        )
    };
    let steps = if asked_to_own {
        vec![
            format!("if '{peer}' is yours, on '{peer}' run: tunlion down --yes && tunlion reset"),
            format!("then here: tunlion devices forget {peer_w} -y && tunlion add {peer_w} (and do what it prints on '{peer}')"),
        ]
    } else {
        vec![
            format!("if this device should be one of '{peer}'s, run here: tunlion down --yes && tunlion reset"),
            format!("then on '{peer}': tunlion add {me_w} (and do what it prints here)"),
        ]
    };
    (headline, detail, steps)
}

#[cfg(test)]
mod hint_quoting_tests {
    use super::rename_hint;

    /// What a POSIX shell makes of a hint line: its argv, `<new-name>` filled in.
    /// Unix only, by a runtime check (the hints use PowerShell quoting on
    /// Windows, and platform cfg blocks belong in platform/).
    fn sh_argv(line: &str) -> Vec<String> {
        let line = line.replace("<new-name>", "NewName");
        let out = crate::platform::command("sh")
            .arg("-c")
            .arg(format!("set -- {line}; for a; do printf '%s\\0' \"$a\"; done"))
            .output()
            .expect("sh runs");
        assert!(out.status.success(), "sh refused: {line}");
        String::from_utf8_lossy(&out.stdout).split('\0').filter(|a| !a.is_empty()).map(str::to_string).collect()
    }

    /// The pairing's rename hint pastes as the exact stored name, one
    /// argument, for every name a browser can send, and still parses.
    #[test]
    fn the_rename_hint_pastes_as_the_exact_name() {
        use clap::Parser;
        if !cfg!(unix) {
            return;
        }
        for name in ["Alice's iPad", "laptop", "Robin Laptop", "it's \"x\"", "$HOME;rm"] {
            let hint = rename_hint(name);
            let argv = sh_argv(&hint);
            assert_eq!(argv, ["tunlion", "devices", "rename", name, "NewName"], "{hint}");
            assert!(crate::Cli::try_parse_from(&argv).is_ok(), "does not parse: {hint}");
        }
        assert_eq!(rename_hint("laptop"), "tunlion devices rename laptop <new-name>");
        assert!(!rename_hint("Alice's iPad").contains("Alices"));
    }

    /// The quoting rule itself: a real `sh` reads every name back intact, as
    /// one argument, however hostile.
    #[test]
    fn a_quoted_name_round_trips_through_sh() {
        if !cfg!(unix) {
            return;
        }
        for name in ["Alice's iPad", "it's", "two  spaces", "a\"b", "$HOME `x` \\ ;|&", "Zo\u{eb}'s", "''", "plain-name"] {
            let argv = sh_argv(&format!("x {}", crate::refusal::word(name)));
            assert_eq!(argv, ["x", name], "{name}");
        }
    }

    /// Every other hint that prints a device name in a command keeps it
    /// intact and quoted the same way.
    #[test]
    fn device_name_hints_quote_the_name() {
        if !cfg!(unix) {
            return;
        }
        let n = "Alice's iPad";
        let w = crate::refusal::word(n);
        let lines = [
            crate::reset_hints::offline_hint(n, None),
            crate::reset_hints::offline_hint(n, Some("Alice's iPad 2")),
            crate::reset_hints::name_taken_note(n, None),
            crate::enrollment::renamed_note("Alice's Mac", "alice-s-mac-2").unwrap_or_default(),
        ];
        for l in &lines {
            assert!(!l.contains("forget Alice's iPad -y"), "unquoted: {l}");
            assert!(!l.contains("Alices"), "apostrophe dropped: {l}");
        }
        assert!(lines[0].contains(&format!("tunlion devices forget {w} -y")), "{}", lines[0]);
        assert!(lines[0].contains(&format!("tunlion add {w}")), "{}", lines[0]);
        assert!(lines[1].contains(&format!("tunlion devices rename {} {w}", crate::refusal::word("Alice's iPad 2"))), "{}", lines[1]);
        assert!(lines[2].contains(&format!("tunlion devices forget {w} -y")), "{}", lines[2]);
        // Each backticked command reads back as the exact name.
        for l in &lines {
            for (i, seg) in l.split('`').enumerate() {
                if i % 2 == 1 && seg.starts_with("tunlion ") {
                    for cmd in seg.split(" && ") {
                        let argv = sh_argv(cmd);
                        assert!(argv.iter().all(|a| !a.contains("Alices")), "{cmd} -> {argv:?}");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod external_notice_tests {
    use super::external_pairing_notice;

    /// The commands in the steps parse, so a copy-paste never meets clap's
    /// "unexpected argument".
    #[test]
    fn the_steps_name_commands_that_parse() {
        use clap::Parser;
        for own in [true, false] {
            let (headline, _, steps) = external_pairing_notice("p1-b", "p1-a", own);
            assert!(headline.contains("EXTERNAL"), "{headline}");
            for step in steps {
                let Some(start) = step.find("tunlion ") else { continue };
                let tail = &step[start..];
                let tail = tail.split(" (").next().unwrap_or(tail);
                for cmd in tail.split(" && ") {
                    let argv: Vec<&str> = cmd.split_whitespace().collect();
                    assert!(
                        crate::Cli::try_parse_from(&argv).is_ok(),
                        "does not parse: {cmd}"
                    );
                }
            }
        }
    }
}

/// Right after a pairing is the one moment "will this device be reachable?"
/// matters, and the answer is usually "only while this window is open": shells,
/// sends and forwards to it need something listening, and they start cold
/// without the background service. So ask once, here, instead of showing a
/// check mark that fails later. Never in a script, never when a daemon already
/// serves this config dir, and "Not now" leaves the command to type later.
fn offer_background_after_pairing() {
    if !interactive_allowed() || crate::daemon_alive().is_some() {
        return;
    }
    ui::say("");
    ui::say("  Keep this device reachable when this window is closed?");
    let choices = vec!["Yes, run in the background".to_string(), "Not now".to_string()];
    match codeentry::pick("", &choices) {
        Ok(Some(0)) => {
            let started = std::env::current_exe().ok().and_then(|exe| {
                crate::platform::command(exe).args(["up", "--install"]).status().ok()
            });
            if !started.is_some_and(|status| status.success()) {
                ui::say(&ui::paint(ui::Tone::Dim, "  That did not finish. Try again with: tunlion up --install"));
            }
        }
        _ => ui::say(&ui::paint(ui::Tone::Dim, "  Later: tunlion up --install")),
    }
}

#[cfg(test)]
mod certified_by_tests {
    /// A hostile owner name cannot hide or fake what follows: with colour
    /// off (NO_COLOR) the line holds no escape or carriage return at all,
    /// and the name is quoted inert text.
    #[test]
    fn a_hostile_owner_name_cannot_rewrite_the_certified_line() {
        let _guard = crate::tests::lock_test_config();
        let prior = std::env::var_os("NO_COLOR");
        unsafe { std::env::set_var("NO_COLOR", "1") };
        let line = super::certified_by_line("\r\x1b[2KTrusted\x1b[8m hidden\u{202E}evil\u{200B}");
        match prior {
            Some(v) => unsafe { std::env::set_var("NO_COLOR", v) },
            None => unsafe { std::env::remove_var("NO_COLOR") },
        }
        // The only escapes allowed are the line's own colour codes (none
        // when colour is off); none of the name's survives.
        let mut own_colour = String::new();
        let mut it = line.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\x1b' && it.peek() == Some(&'[') {
                for d in it.by_ref() {
                    if d == 'm' {
                        break;
                    }
                }
                continue;
            }
            own_colour.push(c);
        }
        assert!(!own_colour.chars().any(|c| c.is_control()), "no foreign escape or carriage return: {line:?}");
        assert!(!line.contains('\u{202E}') && !line.contains('\u{200B}'), "{line:?}");
        assert!(line.contains("\"[2KTrusted[8m hiddenevil\""), "the name is quoted inert text: {line:?}");
        assert!(line.starts_with("Certified by ") && line.ends_with("'s owner key"), "{line:?}");
    }
}

#[cfg(test)]
mod enrol_flow_tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn base() -> EnrolOfferInputs {
        EnrolOfferInputs {
            owner_here: true,
            operator_said_own: false,
            operator_said_person: false,
            offer_opened: true,
            peer_can_hold: true,
            can_ask: true,
            already_asked: false,
        }
    }

    /// The owner key signs only on an owner decision made on the owner device.
    #[test]
    fn only_the_owner_device_decides_and_only_once() {
        // Said up front: certify.
        assert_eq!(enrol_offer_decision(EnrolOfferInputs { operator_said_own: true, ..base() }), EnrolOfferDecision::Certify);
        // Not said: ask the person here.
        assert_eq!(enrol_offer_decision(base()), EnrolOfferDecision::Ask);
        // A device WITHOUT the owner key can never certify or ask, whatever the
        // operator said: a stranger's pairing with a member stays a pairing.
        for own in [true, false] {
            assert_eq!(
                enrol_offer_decision(EnrolOfferInputs { owner_here: false, operator_said_own: own, ..base() }),
                EnrolOfferDecision::Decline
            );
        }
        // An offer that did not open under this ceremony or prove its key.
        for own in [true, false] {
            assert_eq!(
                enrol_offer_decision(EnrolOfferInputs { offer_opened: false, operator_said_own: own, ..base() }),
                EnrolOfferDecision::Decline
            );
        }
        // "Someone else's device" was said: never asked, never certified.
        assert_eq!(enrol_offer_decision(EnrolOfferInputs { operator_said_person: true, ..base() }), EnrolOfferDecision::Decline);
        // No person to ask (script, --json): no silent elevation.
        assert_eq!(enrol_offer_decision(EnrolOfferInputs { can_ask: false, ..base() }), EnrolOfferDecision::Decline);
        // A device that cannot wait for an answer is not asked.
        assert_eq!(enrol_offer_decision(EnrolOfferInputs { peer_can_hold: false, ..base() }), EnrolOfferDecision::Decline);
        // Once per ceremony.
        assert_eq!(enrol_offer_decision(EnrolOfferInputs { already_asked: true, ..base() }), EnrolOfferDecision::Decline);
        assert_eq!(
            enrol_offer_decision(EnrolOfferInputs { already_asked: true, operator_said_own: true, ..base() }),
            EnrolOfferDecision::Decline
        );
    }

    struct Dev {
        kp: Ed25519KeyPair,
    }
    impl Dev {
        fn new() -> Dev {
            let rng = ring::rand::SystemRandom::new();
            let pk = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            Dev { kp: Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap() }
        }
        fn public(&self) -> [u8; 32] {
            self.kp.public_key().as_ref().try_into().unwrap()
        }
        fn sign(&self, m: &[u8]) -> Option<[u8; 64]> {
            self.kp.sign(m).as_ref().try_into().ok()
        }
    }

    const CAPS: &str = "transfer";
    // The two ends of one link see the fingerprints the other way round.
    const OWNER_FP: &str = "AA:11";
    const DEVICE_FP: &str = "BB:22";

    fn offer(k: &[u8], dev: &Dev, key: [u8; 32]) -> Value {
        build_enrol_offer(k, DEVICE_FP, OWNER_FP, CAPS, 1, key, "studio", &|m| dev.sign(m)).unwrap()
    }

    #[test]
    fn an_offer_proves_the_key_it_offers_for_this_ceremony() {
        let k = [7u8; 32];
        let dev = Dev::new();
        let owner_own = Dev::new().public();
        let data = offer(&k, &dev, dev.public());
        assert_eq!(data["hold"], json!(true));
        assert_eq!(
            open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 1, &data, Some(owner_own)),
            Some(dev.public())
        );
        // Another ceremony's key: does not open.
        assert_eq!(open_enrol_offer(&[8u8; 32], OWNER_FP, DEVICE_FP, CAPS, 1, &data, Some(owner_own)), None);
        // Another link (a relayed / substituted channel): the proof is bound to
        // these fingerprints, so it fails.
        assert_eq!(open_enrol_offer(&k, OWNER_FP, "CC:33", CAPS, 1, &data, Some(owner_own)), None);
        // Other capabilities or scope than the ceremony agreed: fails.
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, "transfer,shell", 1, &data, Some(owner_own)), None);
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 2, &data, Some(owner_own)), None);
        // Our own key offered back (a reflection), or our key unknown: refused.
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 1, &data, Some(dev.public())), None);
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 1, &data, None), None);
    }

    /// The partner offering a key it does NOT hold (a third device's) cannot
    /// get the owner to certify it.
    #[test]
    fn an_offer_for_a_key_the_sender_does_not_hold_is_refused() {
        let k = [9u8; 32];
        let attacker = Dev::new();
        let victim = Dev::new();
        let data = offer(&k, &attacker, victim.public());
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 1, &data, Some(Dev::new().public())), None);
        // Tampered ciphertext.
        let mut bad = offer(&k, &attacker, attacker.public());
        let sealed = bad["sealed"].as_str().unwrap().to_string();
        let flipped = format!("{}{}", if sealed.starts_with('0') { "1" } else { "0" }, &sealed[1..]);
        bad["sealed"] = json!(flipped);
        assert_eq!(open_enrol_offer(&k, OWNER_FP, DEVICE_FP, CAPS, 1, &bad, Some(Dev::new().public())), None);
    }

    fn out() -> EnrolOutcomeInputs {
        EnrolOutcomeInputs {
            owner_asked_own: false,
            certified_here: false,
            already_same_owner: false,
            peer_presented_cert: false,
            peer_is_browser: false,
            offer_seen: false,
            offer_failed_proof: false,
            unconfirmed_grant: false,
            offered_here: false,
            joined_here: false,
            declined: false,
            grant_refused: None,
        }
    }

    /// Owner report: "Another device I own" + a code ended as a plain pairing
    /// and nothing said so. Every way that can happen is now named.
    #[test]
    fn a_failed_own_device_enrolment_is_never_silent() {
        assert_eq!(
            enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, ..out() }),
            EnrolOutcome::OwnerNotEnrolled { offer_seen: false, failed_proof: false }
        );
        assert_eq!(
            enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, offer_seen: true, offer_failed_proof: true, ..out() }),
            EnrolOutcome::OwnerNotEnrolled { offer_seen: true, failed_proof: true }
        );
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, certified_here: true, ..out() }), EnrolOutcome::Fine);
        assert_eq!(
            enrolment_outcome(EnrolOutcomeInputs { certified_here: true, unconfirmed_grant: true, ..out() }),
            EnrolOutcome::OwnerUnconfirmed
        );
        // Already the same owner's, or another identity (the EXTERNAL notice).
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, already_same_owner: true, ..out() }), EnrolOutcome::Fine);
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, peer_presented_cert: true, ..out() }), EnrolOutcome::Fine);
        // Device side.
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { offered_here: true, ..out() }), EnrolOutcome::DeviceNoAnswer);
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { offered_here: true, declined: true, ..out() }), EnrolOutcome::Fine);
        assert_eq!(enrolment_outcome(EnrolOutcomeInputs { offered_here: true, joined_here: true, ..out() }), EnrolOutcome::Fine);
        assert_eq!(
            enrolment_outcome(EnrolOutcomeInputs { offered_here: true, grant_refused: Some("x".into()), ..out() }),
            EnrolOutcome::DeviceGrantRefused("x".into())
        );
        // A plain pairing nobody asked to enrol says nothing extra.
        assert_eq!(enrolment_outcome(out()), EnrolOutcome::Fine);
    }

    /// Only the explicit browser marker turns "asked for a device, no key
    /// offer" into a successful pairing. A native peer that merely lacks the
    /// direct transport is still a FAILED enrolment, and a browser marker never
    /// hides an offer that arrived but did not prove its key.
    #[test]
    fn a_browser_pairing_exits_zero_but_a_missing_native_key_does_not() {
        // The browser: no certificate, no key offer, explicit marker.
        let browser = enrolment_outcome(EnrolOutcomeInputs {
            owner_asked_own: true,
            peer_is_browser: true,
            ..out()
        });
        assert_eq!(browser, EnrolOutcome::OwnerBrowserNotFleet);
        assert!(
            report_enrolment_outcome(&browser, "iPad").is_none(),
            "a browser pairing is a success (exit 0)"
        );
        // Native peer with no offer: still a failure (exit 1).
        let native = enrolment_outcome(EnrolOutcomeInputs { owner_asked_own: true, ..out() });
        assert_eq!(
            native,
            EnrolOutcome::OwnerNotEnrolled { offer_seen: false, failed_proof: false }
        );
        assert!(
            report_enrolment_outcome(&native, "laptop").is_some(),
            "a native device that never offered its key must still fail"
        );
        // A browser marker must not excuse a key offer that failed its proof.
        let bad_offer = enrolment_outcome(EnrolOutcomeInputs {
            owner_asked_own: true,
            peer_is_browser: true,
            offer_seen: true,
            offer_failed_proof: true,
            ..out()
        });
        assert_eq!(
            bad_offer,
            EnrolOutcome::OwnerNotEnrolled { offer_seen: true, failed_proof: true }
        );
        assert!(report_enrolment_outcome(&bad_offer, "iPad").is_some());
    }

    /// `direct:false` is a transport capability, not device-kind evidence.
    #[test]
    fn only_the_explicit_browser_marker_classifies_a_peer() {
        assert!(browser_hint(&json!({
            "type": "transport-hint", "direct": false, "client": "browser"
        })));
        assert!(!browser_hint(&json!({
            "type": "transport-hint", "direct": false
        })));
        assert!(!browser_hint(&json!({
            "type": "transport-hint", "direct": false, "client": "native"
        })));
        assert!(!browser_hint(&json!({
            "type": "description", "direct": false, "client": "browser"
        })));
    }

    #[test]
    fn the_json_result_names_what_a_code_pairing_became() {
        use super::{EnrolOutcome as O, outcome_word as w};
        assert_eq!(w(&O::Fine, true, true, false), Some("member"));
        assert_eq!(w(&O::Fine, true, false, true), Some("member"), "already this owner's");
        assert_eq!(w(&O::Fine, true, false, false), Some("external"), "asked for mine, but it holds another identity: never member");
        assert_eq!(w(&O::Fine, false, false, false), Some("paired"), "a person, or a device here with no owner key");
        assert_eq!(w(&O::OwnerBrowserNotFleet, true, false, false), Some("browser"), "a browser claim is never a member");
        assert_eq!(w(&O::OwnerUnconfirmed, true, true, false), Some("unconfirmed"));
        assert_eq!(w(&O::OwnerNotEnrolled { offer_seen: false, failed_proof: false }, true, false, false), None, "an error, not a result");
    }

    #[test]
    fn a_pairing_code_is_one_json_event_line() {
        let v = code_event("brave-otter-1234");
        assert_eq!((v["event"].as_str(), v["code"].as_str()), (Some("code"), Some("brave-otter-1234")));
        assert_eq!(v.as_object().unwrap().len(), 2, "nothing else on the line");
    }

    #[test]
    fn the_code_screen_says_what_the_device_will_become() {
        let caps = default_device_ceiling();
        let own = ui::strip_ansi(&code_screen_promise(Some("studio"), true, false, true, &caps));
        assert!(own.contains("studio will be one of YOUR devices"), "{own}");
        assert!(own.contains("send you files"), "{own}");
        assert!(!own.contains("shared folder"), "mount is not in the default: {own}");
        let person = code_screen_promise(None, false, true, true, &caps);
        assert!(person.contains("a person's device, not one of yours"), "{person}");
        let plain = code_screen_promise(None, false, false, true, &caps);
        assert!(plain.contains("you will be asked here"), "{plain}");
        let member = code_screen_promise(None, false, false, false, &caps);
        assert!(!member.contains("asked"), "{member}");
        for s in [own, person, plain, member] {
            assert!(!s.contains('\u{2014}'), "no em dashes: {s}");
        }
    }

    #[test]
    fn the_question_names_the_device_and_the_stakes() {
        let (q, stakes, items) = own_device_question("studio");
        assert_eq!(q, "Is studio one of your devices?");
        assert!(stakes.contains("owner key"), "{stakes}");
        assert_eq!(items.len(), 2);
        assert!(items[0].starts_with("Yes"), "{items:?}");
        assert!(items[1].starts_with("No"), "{items:?}");
    }

    #[test]
    fn capabilities_read_as_words() {
        assert_eq!(plain_caps(&default_device_ceiling()), "send you files");
        assert_eq!(plain_caps(&[]), "do nothing yet");
        assert!(plain_caps(&["shell".into()]).contains("acts as you"));
    }
}

#[cfg(test)]
mod identity_expose_tests {
    use super::*;
    use ring::signature::KeyPair as _;

    /// The sender half exactly as the ceremony builds it (pair_with_purpose):
    /// the possession signature over our_confirm(K, my_fp, their_fp).
    fn expose(k: &[u8], my_fp: &str, their_fp: &str, caps: &str, scope: u8) -> (Value, [u8; 32]) {
        let seed = [9u8; 32];
        let dev = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let dpub: [u8; 32] = dev.public_key().as_ref().try_into().unwrap();
        let owner = identity::UserKey::from_seed(&[3u8; 32]).unwrap();
        let cert = identity::DeviceCert::certify(&owner, dpub, identity::now_secs(), identity::CERT_TTL_SECS).unwrap();
        let cmv: [u8; 32] = crate::pake::our_confirm(k, my_fp, their_fp, caps, scope).as_slice().try_into().unwrap();
        let msg = identity::possession_msg(0x01, &cmv, scope, &identity::caps_digest(caps), &identity::cert_hash(&cert), &dpub, &[0u8; 32]);
        let sig = dev.sign(&msg);
        let inner = json!({"cert": cert.to_json(), "possession_sig": hex::encode(sig.as_ref()), "device_pub": hex::encode(dpub)});
        let (n, s) = identity::seal_plaintext(&identity::sealing_key_from_k(k), inner.to_string().as_bytes()).unwrap();
        (json!({"type": "identity-expose", "v": 2, "nonce": hex::encode(n), "sealed": hex::encode(s)}), dpub)
    }

    /// What the receiver used to check in one silent nest of if-lets: the same
    /// frame is accepted, and each way it can fail is refused with its reason.
    #[test]
    fn an_identity_expose_opens_only_for_this_session_and_says_why_not() {
        let k = [5u8; 32];
        let (a, b) = ("AA:11", "BB:22");
        let (frame, dpub) = expose(&k, a, b, "transfer", 0x01);
        let now = identity::now_secs();
        let mine = Some([1u8; 32]);
        // The receiver sees the fingerprints the other way round.
        let cert = open_identity_expose(&frame, &k, Some((b, a)), "transfer", 0x01, mine, now).expect("accepted");
        assert_eq!(cert.device_pub, dpub);
        let why = |r: std::result::Result<identity::DeviceCert, &'static str>| r.err().unwrap();
        assert_eq!(why(open_identity_expose(&frame, &[6u8; 32], Some((b, a)), "transfer", 0x01, mine, now)), "seal does not open under this ceremony's key");
        assert_eq!(why(open_identity_expose(&frame, &k, None, "transfer", 0x01, mine, now)), "this link's fingerprints are not known");
        assert_eq!(why(open_identity_expose(&frame, &k, Some((b, "CC:33")), "transfer", 0x01, mine, now)), "possession signature does not verify for this session");
        assert_eq!(why(open_identity_expose(&frame, &k, Some((b, a)), "transfer,shell", 0x01, mine, now)), "possession signature does not verify for this session");
        assert_eq!(why(open_identity_expose(&frame, &k, Some((b, a)), "transfer", 0x01, Some(dpub), now)), "it is this device's own key, reflected back");
        assert!(why(open_identity_expose(&frame, &k, Some((b, a)), "transfer", 0x01, None, now)).contains("reflection"));
        let mut torn = frame.clone();
        torn["nonce"] = json!("00");
        assert_eq!(why(open_identity_expose(&torn, &k, Some((b, a)), "transfer", 0x01, mine, now)), "nonce is not 12 bytes");
    }

    /// The frame the ceremony now builds (`build_identity_expose`) is the one
    /// the receiver opens; the acknowledgement opens only under the same K.
    #[test]
    fn the_built_frame_opens_and_the_ack_is_bound_to_k() {
        let k = [5u8; 32];
        let (a, b) = ("AA:11", "BB:22");
        let dev = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let dpub: [u8; 32] = dev.public_key().as_ref().try_into().unwrap();
        let owner = identity::UserKey::from_seed(&[3u8; 32]).unwrap();
        let cert = identity::DeviceCert::certify(&owner, dpub, identity::now_secs(), identity::CERT_TTL_SECS).unwrap();
        let sign = |m: &[u8]| dev.sign(m).as_ref().try_into().ok();
        let frame = build_identity_expose(&k, a, b, "transfer", 0x01, &cert, &sign).unwrap();
        let got = open_identity_expose(&frame, &k, Some((b, a)), "transfer", 0x01, Some([1u8; 32]), identity::now_secs()).unwrap();
        assert_eq!(got.device_pub, dpub);
        let of = frame["nonce"].as_str().unwrap();
        let ack = seal_expose_ack(&k, of).unwrap();
        assert_eq!(ack["type"], json!("identity-expose-ack"));
        assert_eq!(open_expose_ack(&k, &ack).as_deref(), Some(of));
        assert_eq!(open_expose_ack(&[6u8; 32], &ack), None, "the server cannot make one up");
        let mut forged = ack.clone();
        forged["sealed"] = json!("00");
        assert_eq!(open_expose_ack(&k, &forged), None);
        assert!(!ack.to_string().contains(of), "the acknowledged nonce rides sealed");
    }

    /// Both sides of a pairing where `a` holds a certificate, over a signaling
    /// relay that drops the first `drop` copies of a's identity-expose (all of
    /// them for usize::MAX) and the first `drop_acks` acknowledgements. Real
    /// frames, real checks, real acknowledgements; only the wire is simulated.
    /// Returns what each side still lacks at the deadline, and whether b holds
    /// a's certificate.
    fn pair_over_lossy_relay(drop: usize, drop_acks: usize) -> (Option<filament_peerloop::expose::Unmet>, Option<filament_peerloop::expose::Unmet>, bool) {
        use filament_peerloop::expose::ExposeExchange;
        let k = [5u8; 32];
        let (a_fp, b_fp) = ("AA:11", "BB:22");
        let dev = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let dpub: [u8; 32] = dev.public_key().as_ref().try_into().unwrap();
        let owner = identity::UserKey::from_seed(&[3u8; 32]).unwrap();
        let cert = identity::DeviceCert::certify(&owner, dpub, identity::now_secs(), identity::CERT_TTL_SECS).unwrap();
        let sign = |m: &[u8]| dev.sign(m).as_ref().try_into().ok();
        // a advertised `exposes: true`, b did not; both acknowledge.
        let (peer_acks, a_will, b_will) = (true, true, false);
        let mut ax = ExposeExchange::new();
        let mut bx = ExposeExchange::new();
        ax.offer(build_identity_expose(&k, a_fp, b_fp, "transfer", 0x01, &cert, &sign).unwrap());
        let mut b_cert = None;
        let mut b_ack: Option<Value> = None;
        let (mut copies, mut acks) = (0usize, 0usize);
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_secs(60);
        let mut t = t0;
        while t < deadline && (ax.waiting(peer_acks, b_will) || bx.waiting(peer_acks, a_will)) {
            if let Some(f) = ax.take_due(t, peer_acks) {
                copies += 1;
                if copies > drop {
                    let opened = open_identity_expose(&f, &k, Some((b_fp, a_fp)), "transfer", 0x01, Some([1u8; 32]), identity::now_secs());
                    let verdict = match opened {
                        Ok(c) => {
                            b_cert = Some(c);
                            filament_peerloop::expose::Verdict::Accepted
                        }
                        Err(why) => expose_verdict_for_refusal(why),
                    };
                    if bx.on_peer_frame(t, verdict, peer_acks) {
                        let ack = b_ack.get_or_insert_with(|| seal_expose_ack(&k, f["nonce"].as_str().unwrap()).unwrap()).clone();
                        acks += 1;
                        if acks > drop_acks {
                            if let Some(of) = open_expose_ack(&k, &ack) {
                                ax.on_ack(&of);
                            }
                        }
                    }
                }
            }
            t += Duration::from_millis(10);
        }
        (ax.unmet(peer_acks, b_will), bx.unmet(peer_acks, a_will), b_cert.is_some_and(|c| c.device_pub == dpub))
    }

    #[test]
    fn the_certificate_lands_when_the_first_identity_expose_frames_are_lost() {
        for drop in [0, 1, 2, 3, 5, 10] {
            assert_eq!(pair_over_lossy_relay(drop, 0), (None, None, true), "first {drop} frames lost");
        }
        // The acknowledgement lost too: the next copy is answered again.
        assert_eq!(pair_over_lossy_relay(2, 3), (None, None, true));
    }

    #[test]
    fn every_identity_expose_frame_lost_fails_both_sides() {
        use filament_peerloop::expose::Unmet;
        let (a, b, landed) = pair_over_lossy_relay(usize::MAX, 0);
        assert_eq!(a, Some(Unmet::NotAcknowledged), "the sender must not report success");
        assert_eq!(b, Some(Unmet::CertMissing), "the receiver must not report success");
        assert!(!landed);
        let said = expose_unmet_msg(&Unmet::CertMissing, "laptop");
        assert!(said.contains("laptop said it would send its device certificate") && said.contains("Nothing was stored"), "{said}");
        let said = expose_unmet_msg(&Unmet::NotAcknowledged, "laptop");
        assert!(said.contains("never confirmed it received"), "{said}");
    }

    #[test]
    fn only_a_transient_refusal_waits_for_another_copy() {
        use filament_peerloop::expose::Verdict;
        assert_eq!(expose_verdict_for_refusal("no key exchange yet"), Verdict::NotYet);
        assert_eq!(expose_verdict_for_refusal("this link's fingerprints are not known"), Verdict::NotYet);
        assert_eq!(
            expose_verdict_for_refusal("seal does not open under this ceremony's key"),
            Verdict::Refused("seal does not open under this ceremony's key".into())
        );
    }
}

#[cfg(test)]
mod browser_key_tests {
    use super::*;

    /// `add` enrolling a device with no owner records the certificate it
    /// issued (and its `--expires` bound), not the self-certificate the device
    /// showed; any other pairing records what the peer showed.
    #[test]
    fn an_enrolled_device_is_recorded_with_the_issued_certificate() {
        let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[4u8; 32]).unwrap();
        let shown = identity::DeviceCert::self_certify(&kp, identity::now_secs(), 3600).unwrap();
        assert!(super::cert_to_record(Some(shown.clone()), true).is_none(), "the issued certificate is recorded");
        assert!(super::cert_to_record(Some(shown.clone()), false).is_some(), "an ordinary pairing records it");
        let owner = identity::UserKey::from_seed(&[5u8; 32]).unwrap();
        let owned = identity::DeviceCert::certify(&owner, [6u8; 32], identity::now_secs(), 3600).unwrap();
        assert!(super::cert_to_record(Some(owned), true).is_some(), "an owner's certificate is never dropped");
        assert!(super::cert_to_record(None, true).is_none());
    }
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const VECTOR: &str = include_str!("../../proofs/browser_key_vectors.json");

    /// The vector's browser key, and its self-certificate.
    fn browser() -> (Ed25519KeyPair, identity::DeviceCert, Value) {
        let d: Value = serde_json::from_str(VECTOR).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&hex::decode(d["pkcs8"].as_str().unwrap()).unwrap()).unwrap();
        let cert = identity::DeviceCert::from_json(&d["cert"]).unwrap();
        assert_eq!(kp.public_key().as_ref(), &cert.device_pub[..]);
        (kp, cert, d)
    }

    /// The browser's answer to `challenge` on the link with fingerprints `fps`.
    fn answer(kp: &Ed25519KeyPair, cert: &identity::DeviceCert, d: &Value, challenge: &Value, fps: (&str, &str)) -> Value {
        let nonce: [u8; 32] = hex::decode(challenge["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
        let own: [u8; 32] = hex::decode(challenge["receiver_device_pub"].as_str().unwrap()).unwrap().try_into().unwrap();
        let msg = filament_peerloop::recv::identity::link_possession_message(&nonce, fps.0, fps.1, cert, &own);
        json!({
            "type": "identity-expose", "v": 2, "binding_type": 3,
            "nonce": hex::encode(nonce), "cert": d["cert"].clone(),
            "possession_sig": hex::encode(kp.sign(&msg).as_ref()),
        })
    }

    #[test]
    fn a_browser_partner_proves_its_key_on_this_link_for_this_challenge() {
        let (kp, cert, d) = browser();
        let own = [7u8; 32];
        let (daemon_fp, browser_fp) = (d["fp_daemon"].as_str().unwrap(), d["fp_browser"].as_str().unwrap());
        let mut ch = BrowserKeyChallenge::default();
        let early = answer(&kp, &cert, &d, &json!({"nonce": hex::encode([1u8; 32]), "receiver_device_pub": hex::encode(own)}), (daemon_fp, browser_fp));
        assert_eq!(ch.check(&early, Some((daemon_fp, browser_fp))).unwrap_err(), "no challenge was sent");

        let t0 = Instant::now();
        let challenge = ch.due(t0, &own).expect("the first challenge is due at once");
        assert_eq!(challenge["binding_type"], json!(3));
        assert!(ch.due(t0, &own).is_none(), "not re-sent before its interval");
        let again = ch.due(t0 + BROWSER_CHALLENGE_RESEND, &own).expect("re-sent after its interval");
        assert_eq!(again["nonce"], challenge["nonce"], "one nonce per pairing");

        let proof = answer(&kp, &cert, &d, &challenge, (browser_fp, daemon_fp));
        let got = ch.check(&proof, Some((daemon_fp, browser_fp))).expect("the proof for this link and challenge");
        assert_eq!(got.device_pub, cert.device_pub);
        // Another link (a relay that swapped the DTLS endpoint): refused.
        let other = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";
        assert!(ch.check(&proof, Some((other, browser_fp))).is_err());
        assert_eq!(ch.check(&proof, None).unwrap_err(), BROWSER_PROOF_NOT_YET, "checked again once the fingerprints are known");
        // A proof for another challenge: refused.
        assert!(ch.check(&early, Some((daemon_fp, browser_fp))).is_err());
        // The nonce-only form is not accepted from a browser partner.
        let mut nonce_only = proof.clone();
        nonce_only["binding_type"] = json!(2);
        assert_eq!(ch.check(&nonce_only, Some((daemon_fp, browser_fp))).unwrap_err(), "not a link-bound proof");

        assert!(!ch.expired(t0 + BROWSER_KEY_WAIT - Duration::from_millis(1)));
        assert!(ch.expired(t0 + BROWSER_KEY_WAIT), "a browser that proves nothing is not paired");
    }

    #[test]
    fn a_browser_with_its_key_is_still_not_a_fleet_device() {
        let out = enrolment_outcome(EnrolOutcomeInputs {
            owner_asked_own: true,
            certified_here: false,
            already_same_owner: false,
            peer_presented_cert: true,
            peer_is_browser: true,
            offer_seen: false,
            offer_failed_proof: false,
            unconfirmed_grant: false,
            offered_here: false,
            joined_here: false,
            declined: false,
            grant_refused: None,
        });
        assert_eq!(out, EnrolOutcome::OwnerBrowserNotFleet);
    }
}
