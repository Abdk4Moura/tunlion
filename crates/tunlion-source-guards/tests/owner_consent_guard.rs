//! An owner signature needs a person's consent, and the type system carries
//! it: `cli/src/consent.rs` is the one module that makes a `Consent` and the
//! one that holds the owner keys kept in software. These guards hold what the
//! compiler cannot: who may call each constructor, that nothing else reaches
//! the key material, that every hardware signer takes a `Consent`, and that
//! "is this a remote session" is decided once. Test modules are excluded.

const CONSENT: &str = "cli/src/consent.rs";

fn sources(scopes: &[&str]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(scopes) {
        let parts: Vec<&str> = rel.split('/').collect();
        let name = parts[parts.len() - 1];
        if parts[..parts.len() - 1].iter().any(|d| *d == "tests" || *d == "bin") || name.ends_with("_tests.rs") || name == "tests.rs" {
            continue;
        }
        let mut prod = String::new();
        for line in tunlion_source_scan::production(&text).lines() {
            if !line.trim_start().starts_with("//") {
                prod.push_str(line);
                prod.push('\n');
            }
        }
        out.push((rel, prod));
    }
    out
}

fn hits(scopes: &[&str], needles: &[&str], allowed: &[(&str, &str)]) -> Vec<String> {
    let mut out = Vec::new();
    let all = sources(scopes);
    assert!(all.len() > 100, "the guard read only {} files", all.len());
    for (file, text) in all {
        if allowed.iter().any(|(f, _)| file == *f) {
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            for n in needles {
                if line.contains(n) {
                    out.push(format!("{file}:{}: {n}", i + 1));
                }
            }
        }
    }
    out
}

/// A `Consent` is written only in `consent.rs` (its field is private there,
/// so the compiler refuses it elsewhere; this keeps the module the only
/// place), and the test-only constructors are never named by production code.
#[test]
fn a_consent_is_made_only_in_the_consent_module() {
    let bad = hits(&["cli/src", "crates", "desktop"], &["Consent {", "Consent{", "consent::test_support"], &[(CONSENT, "the module")]);
    assert!(bad.is_empty(), "a Consent is made only by cli/src/consent.rs: {bad:#?}");
}

/// Each constructor is called only where its confirmation really happens.
/// A new caller is a new way to consent: add it here with its reason, after
/// review.
#[test]
fn each_consent_constructor_has_its_listed_callers() {
    const CALLERS: &[(&str, &[(&str, &str)])] = &[
        ("consent::at_terminal(", &[
            ("cli/src/owner_ceremony.rs", "the screen's one consent question"),
            ("cli/src/owner_proof.rs", "the signer's own question for the owner key here"),
            ("cli/src/pair_cmd.rs", "a code join's \"Add it?\" at the terminal"),
        ]),
        ("consent::terminal_pick(", &[("cli/src/owner_proof.rs", "the way picked at the terminal after the phone")]),
        ("consent::primary_device_flag(", &[("cli/src/owner_proof.rs", "--primary-device where the signer offers the owner key")]),
        ("consent::ask_program(", &[("cli/src/pair_cmd.rs", "a code join's \"Add it?\" answered in the desktop window")]),
        ("consent::typed_phrase(", &[
            ("cli/src/owner_proof.rs", "the phrase typed at the signer's prompt"),
            ("cli/src/lockdown_off.rs", "the phrase typed for a lockdown-off approval"),
        ]),
        ("consent::piped_phrase(", &[("cli/src/owner_proof.rs", "--phrase-file -")]),
        ("consent::phrase_in_hand(", &[("cli/src/owner_proof.rs", "setup signs with the phrase it made or read")]),
        ("consent::os_unlock(", &[
            ("cli/src/owner_proof.rs", "Touch ID, Windows Hello, a security key or an assertion at the signer"),
            ("cli/src/lockdown_off.rs", "Touch ID for a lockdown-off approval"),
            ("cli/src/auth_keys.rs", "Touch ID for a join key"),
        ]),
        ("consent::phone(", &[("cli/src/owner_proof.rs", "the owner's phone, asked by the signer")]),
    ];
    let mut bad = Vec::new();
    for (needle, allowed) in CALLERS {
        let mut allowed = allowed.to_vec();
        allowed.push((CONSENT, "the module"));
        bad.extend(hits(&["cli/src", "crates", "desktop"], &[needle], &allowed));
    }
    assert!(bad.is_empty(), "a consent constructor called from an unlisted place: {bad:#?}");
}

/// The owner keys held in software are reached only through `consent.rs`
/// (`OwnerKey`, whose signing method takes a `Consent`). The other sites are
/// listed with their reason; a new one fails here.
#[test]
fn the_owner_keys_in_software_are_reached_only_through_the_consent_module() {
    let needles = [".signing_key()", "owner_device_signer_for(", "load_owner_device_signer(", "load_owner_device_signer_in("];
    let allowed: &[(&str, &str)] = &[
        (CONSENT, "the module"),
        ("crates/filament-peerloop/src/owner_authority.rs", "defines the loaders and reads the public key"),
        // Device certificates (the identity layer, not owner objects): each
        // refuses a remote session before it is reached.
        ("cli/src/identity_flow.rs", "OPEN: `add --for` invitation and certificate, refuses a remote session first"),
        ("cli/src/runtime_support.rs", "OPEN: recovery re-certifies this device after the phrase, refuses a remote session first"),
        ("crates/filament-peerloop/src/pair_host.rs", "OPEN: the certificate in a code join's grant, after the consented Enrol"),
        // A consent given earlier: an owned join key or invitation the owner
        // made with consent, redeemed later by the daemon.
        ("crates/filament-peerloop/src/authkey_access.rs", "OPEN: enrols a device that joined with an owned join key"),
        ("crates/filament-peerloop/src/recv/enrollment.rs", "OPEN: an invitation the owner minted, redeemed"),
        ("crates/filament-peerloop/src/recv/identity.rs", "OPEN: certificates for an invitation the owner minted"),
        // The phone's core signs with its chip through its own prompt, and
        // with the phrase the person types into it.
        ("crates/tunlion-core/src/owner_key.rs", "the phone: setup and recovery with the phrase typed there"),
        ("crates/tunlion-core/src/lib.rs", "the phone: the phrase's public key only"),
        ("crates/tunlion-core/src/enrollment.rs", "OPEN: the phone core's invitation redemption"),
        ("crates/tunlion-core/src/join_codes.rs", "OPEN: the phone core's join code certificate"),
        ("crates/tunlion-core/src/owner_join.rs", "OPEN: the phone core's owned join"),
        ("crates/filament-peerloop/src/sim/world.rs", "the simulator's scripted owner"),
        // `production` keeps a `cfg(any(test, feature = "test-hooks"))`
        // module: the pty gates' scripted phone signs with its script's
        // phrase, in gate builds only (test-hooks), never in a release.
        ("cli/src/phone_ask.rs", "the scripted phone of the pty gates, feature test-hooks only"),
    ];
    let bad = hits(&["cli/src", "crates", "desktop"], &needles, allowed);
    assert!(bad.is_empty(), "an owner key held in software is reached outside cli/src/consent.rs: {bad:#?}");
}

/// Every signer that makes an owner signature outside `OwnerKey` (an OS or
/// hardware prompt, the phone) takes a `Consent` and checks its way.
#[test]
fn every_hardware_signer_takes_a_consent() {
    for (file, head) in [
        ("cli/src/owner_proof.rs", "pub(crate) fn sign_object_named("),
        ("cli/src/owner_proof.rs", "fn phone_first_at_terminal("),
        ("cli/src/owner_proof.rs", "fn phone_first_unattended("),
        ("cli/src/touchid.rs", "pub(crate) fn sign_bytes("),
        ("cli/src/touchid.rs", "pub(crate) fn sign_object_for("),
        ("cli/src/roaming.rs", "pub(crate) fn sign_offered("),
    ] {
        let src = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(file));
        let from = src.find(head).unwrap_or_else(|| panic!("{file} has no {head}"));
        let body = &src[from..from + src[from..].find("\n}\n").expect("the function's end")];
        let sig = &body[..body.find(") -> Result").expect("a signature")];
        assert!(sig.contains(": &crate::consent::Consent"), "{file} {head} takes no Consent: {sig}");
        assert!(body.contains(".require(crate::consent::Way::"), "{file} {head} does not check the consent's way");
    }
    // The one signer for keys held in software takes one too.
    let src = tunlion_source_scan::workspace_read(CONSENT);
    assert!(src.contains("pub(crate) fn sign(&self, object: Object, consent: &Consent) -> Result<Signed>"));
    assert!(src.contains("pub(crate) fn sign_bytes(&self, message: &[u8], consent: &Consent)"));
}

/// `--primary-device` is the owner's own word on the command line: no code
/// sets it for him (pairing once did, to pick the key file).
#[test]
fn the_primary_device_flag_is_never_set_by_code() {
    let bad = hits(&["cli/src"], &["owner_device = true", "owner_device: true"], &[]);
    assert!(bad.is_empty(), "set by code, --primary-device would be a consent nobody gave: {bad:#?}");
}

/// "This process runs in a session a daemon serves" is decided once,
/// `served_procs::in_served_session`; every client asks it through
/// `consent::remote_session` and no one reads the marker itself.
#[test]
fn a_remote_session_is_decided_once() {
    let bad = hits(
        &["cli/src", "crates", "desktop"],
        &["var_os(filament_peerloop::shell::user_env::REMOTE_SESSION_ENV", "env::var(filament_peerloop::shell::user_env::REMOTE_SESSION_ENV", "var_os(crate::shell::user_env::REMOTE_SESSION_ENV", "env::var(crate::shell::user_env::REMOTE_SESSION_ENV", "TUNLION_REMOTE_SESSION\")"],
        &[("crates/filament-peerloop/src/served_procs/mod.rs", "the rule")],
    );
    assert!(bad.is_empty(), "read the served-session marker through consent::remote_session: {bad:#?}");
    let bad = hits(&["cli/src"], &["this_process_served_blocking(", "in_served_session("], &[(CONSENT, "the CLI's one call")]);
    assert!(bad.is_empty(), "ask consent::remote_session: {bad:#?}");
    // A served child's marker comes from `hand_out_marker`, which records the
    // server first; reading the rule never writes a record.
    let bad = hits(&["cli/src", "crates"], &["served_procs::session_marker()", "crate::served_procs::session_marker()"], &[]);
    assert!(bad.is_empty(), "ask consent::remote_session: {bad:#?}");
    // Each consent constructor refuses a remote session before anything else.
    let src = tunlion_source_scan::workspace_read(CONSENT);
    for head in ["pub(crate) fn primary_device_flag(", "pub(crate) fn ask_program(", "pub(crate) fn typed_phrase(", "pub(crate) fn piped_phrase(", "pub(crate) fn phrase_in_hand(", "pub(crate) fn os_unlock(", "pub(crate) fn phone(", "fn terminal_gate("] {
        let from = src.find(head).unwrap_or_else(|| panic!("consent.rs has no {head}"));
        let body = &src[from..from + src[from..].find("\n}\n").unwrap()];
        let first = body.lines().nth(1).unwrap_or_default().trim();
        assert_eq!(first, "refuse_remote()?;", "{head} must refuse a remote session first");
    }
}
