//! Your own devices (docs/design-access.md, section 1: "Adding one of your
//! own devices asks for that proof once").
//!
//! Whose device it is, is the access store's answer: the owner-signed `Enrol`.
//! A device becomes one of yours only through the code ceremony, where the
//! person at the owner device answers yes and the owner key signs its `Enrol`
//! (`filament_peerloop::pair_host`), or through `tunlion enrol`. Nothing in
//! `devices.json` says whose a device is, so nothing here reads or writes such
//! a mark. What is left here is the joining side's one line.

use anyhow::Result;
use filament_peerloop::own_enrol::Inviter;

/// This device just joined as one of `owner_name`'s devices: record `inviter`
/// as the one device that may hand it a mesh, and say whose devices it joined
/// (one line, with the owner key's start; not a question: the owner said yes,
/// and typing the code or claiming the invitation was this device's consent).
/// `say` is false under `--json`, where the line would not be a result.
pub(crate) fn joined_as_own_device(owner_name: &str, inviter: Inviter, say: bool) -> Result<()> {
    let line = filament_peerloop::own_enrol::joining_line(owner_name, &inviter.fleet_user);
    filament_peerloop::own_enrol::record_inviter(&crate::settings::config_dir(), inviter)?;
    if say {
        crate::render::own_device_joining(&line);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// One mechanism for "the certificate was stored": a joiner opens the
    /// grant with `own_enrol::open_enrol_grant` and answers `enrol-ack` or
    /// `enrol-nack` with the reason. A joiner that opens the sealed grant
    /// itself drops what it cannot read without a word, and the owner then
    /// says "did not confirm it stored the certificate" for a certificate the
    /// device never could use. Pure scan, cut before each file's tests.
    #[test]
    fn a_joiner_that_cannot_use_the_certificate_says_why() {
        fn opens_grant_itself(src: &str) -> bool {
            src.contains("open_sealed(&sk, &na, &sb)")
        }
        assert!(
            opens_grant_itself("if let Ok(pt) = identity::open_sealed(&sk, &na, &sb) { if let Ok(grant) = serde_json::from_slice(&pt) {"),
            "the detector must see the old shape"
        );
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for f in ["cli/src/pair_cmd.rs", "crates/tunlion-core/src/join_codes.rs"] {
            let full = tunlion_source_scan::read_to_string(root.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"));
            // pair_cmd.rs has an early test module, so both are read whole.
            let src = &full;
            assert!(!opens_grant_itself(src), "{f}: opens the sealed grant itself (use open_enrol_grant)");
            assert!(src.contains("own_enrol::open_enrol_grant("), "{f}: does not use open_enrol_grant");
            assert!(src.contains("own_enrol::enrol_nack("), "{f}: never says why it refused a certificate");
        }
    }

    /// One consent per ceremony: the owner's "Add it?" is the only yes. Typing
    /// the code (or claiming the invitation) is the joiner's consent, so no
    /// joining side asks a second question, holds one for the app, or carries
    /// one in a join result. Source guard over every file that could ask it;
    /// each file is read up to its test module so this list cannot match
    /// itself.
    #[test]
    fn the_joiner_is_asked_nothing_the_owner_already_asked() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let files = [
            "cli/src/own_device.rs",
            "cli/src/enrollment.rs",
            "cli/src/pair_cmd.rs",
            "cli/src/render.rs",
            "crates/tunlion-core/src/enrollment.rs",
            "crates/tunlion-core/src/ffi.rs",
            "crates/tunlion-core/src/lib.rs",
            "crates/tunlion-core/src/join_codes.rs",
            "crates/tunlion-core/src/bin/join-key.rs",
            "crates/tunlion-core/src/bin/join-invitation.rs",
            "crates/filament-peerloop/src/own_enrol.rs",
        ];
        let second_questions = [
            "consent_question",
            "consent_and_record",
            "hold_pending_inviter",
            "accept_pending_inviter",
            "held_question",
            "owner_consent",
            "answer_owner(",
            "pending_owner_consent",
            "gives that owner full control",
        ];
        let mut found = Vec::new();
        for f in files {
            let code = tunlion_source_scan::production(&tunlion_source_scan::read(root.join(f)));
            let code = code.as_str();
            for q in second_questions {
                if code.contains(q) {
                    found.push(format!("{f}: {q}"));
                }
            }
        }
        assert!(found.is_empty(), "a joiner's second question is back: {found:#?}");
    }

    /// The owner is never silent while it waits: after its yes it says it is
    /// waiting for the device to accept, and when the device stored the
    /// certificate it says the device is one of its own. Source guard over the
    /// ceremony (read whole), plus the wording.
    #[test]
    fn the_owner_says_it_is_waiting_and_says_when_it_is_done() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let text = tunlion_source_scan::read_to_string(root.join("src/pair_cmd.rs")).unwrap();
        // The whole file: its test modules sit among the code, and they never
        // call these.
        for call in ["render::own_device_waiting(", "render::own_device_done("] {
            assert!(text.contains(call), "the ceremony never calls {call}");
        }
        assert_eq!(crate::render::wording_own_device_waiting("pop"), "  waiting for pop to accept...");
        assert_eq!(crate::render::wording_own_device_done("pop"), "  done: pop is one of your devices");
    }
}
