//! Per-command switches the dispatcher checks before running a verb: which
//! commands honour the global `--json`, and which skip the corrupt-state refusal.

use super::*;

/// Commands that honour the global `--json`. The global flag's help names
/// exactly these; `json_help_lists_exactly_the_supported_commands` keeps the
/// two in agreement.
pub(crate) fn json_supported(cmd: &Cmd) -> bool {
    matches!(
        cmd,
        Cmd::Add { .. }
            | Cmd::Join { .. }
            | Cmd::Id { .. }
            | Cmd::Status { .. }
            | Cmd::Expose { list: true, .. }
            | Cmd::Expose { port: None, off: false, .. }
            | Cmd::Set { .. }
            | Cmd::Reach { .. }
            | Cmd::Send { .. }
            | Cmd::Receive { .. }
            | Cmd::Sync { .. }
            | Cmd::Doctor { .. }
            | Cmd::Addr { .. }
            | Cmd::Devices { action: None, .. }
            | Cmd::Skill { .. }
            | Cmd::Requests { action: None }
            | Cmd::Setup { .. }
            | Cmd::Owner { .. }
            | Cmd::Pending { .. }
            | Cmd::Key { .. }
            | Cmd::Keys
            | Cmd::Grant { .. }
            | Cmd::Grants { .. }
            | Cmd::Rules
            | Cmd::Groups
            | Cmd::Group { .. }
            | Cmd::Revoke { .. }
            | Cmd::Never { .. }
            | Cmd::Freeze { .. }
            | Cmd::Unfreeze { .. }
            | Cmd::Remove { .. }
            | Cmd::History { .. }
            | Cmd::Update { check: true, .. }
    )
}

/// Is this command exempt from the corrupt-state refusal (state_files.rs)?
/// The verbs that stop, repair or only print are; so is the doctor
/// PREFLIGHT, which reports damaged files instead. A device probe is not.
pub(super) fn state_check_exempt(cmd: &Cmd) -> bool {
    matches!(
        cmd,
        Cmd::Reset
            | Cmd::Down
            | Cmd::Restart
            | Cmd::Logs { .. }
            | Cmd::Config { .. }
            | Cmd::Completions { .. }
            | Cmd::Man { .. }
            | Cmd::Update { .. }
            | Cmd::Skill { .. }
            | Cmd::Demo { .. }
            | Cmd::WinPtyRelay { .. }
            // Taking the service away, and copying files off the device, are
            // what a person does before `reset`: never blocked by the state.
            | Cmd::Uninstall
            | Cmd::Backup { .. }
            // The environment preflight is how a person finds a damaged state
            // file: it reports them (doctor.rs `state_problems`) instead of
            // refusing on the file it exists to diagnose. A device probe still
            // needs a sound store, so it is not exempt.
            | Cmd::Doctor { device: None, .. }
    )
}

/// How far the state check looks for `cmd` (`access_store::StateCheck`).
/// Every command takes the cheap format check; `up` and `id` take the
/// verified one too. `up` must not start a daemon on a store that decodes
/// but does not verify (it would refuse every link forever), and `id` is
/// how a person asks the same of this build.
pub(super) fn state_check_depth(cmd: &Cmd) -> filament_peerloop::access_store::StateCheck {
    use filament_peerloop::access_store::StateCheck;
    match cmd {
        Cmd::Up { .. } | Cmd::Id { .. } => StateCheck::Verified,
        _ => StateCheck::Format,
    }
}

#[cfg(test)]
mod state_check_tests {
    use super::*;

    fn doctor(device: Option<&str>) -> Cmd {
        Cmd::Doctor {
            device: device.map(str::to_string),
            watch: false,
            repeat: None,
            timeout: None,
            json: false,
        }
    }

    /// Only the preflight skips the refusal; a device probe on a damaged store
    /// is still refused (by `check_all`, which fails on the damaged file).
    #[test]
    fn the_doctor_preflight_is_exempt_and_a_device_probe_is_not() {
        assert!(state_check_exempt(&doctor(None)));
        assert!(!state_check_exempt(&doctor(Some("laptop"))), "a device probe must still be refused");
        assert!(state_check_exempt(&Cmd::Reset), "control: an exempt repair verb");
        assert!(state_check_exempt(&Cmd::Uninstall), "uninstall is what a person runs before reset");
    }

    /// `up` and `id` verify the store before they run, as far as the
    /// daemon's start looks. Everything else takes the cheap check. `update`
    /// no longer runs the new build's `id`: it compares the state's format
    /// with the formats the download says it reads (`versions`).
    #[test]
    fn up_and_id_take_the_verified_state_check() {
        use filament_peerloop::access_store::StateCheck;
        assert_eq!(state_check_depth(&Cmd::Id { action: None }), StateCheck::Verified);
        assert_eq!(state_check_depth(&Cmd::Reset), StateCheck::Format);
        let src = tunlion_source_scan::source!("gating.rs");
        let body = src.split("pub(super) fn state_check_depth").nth(1).unwrap().split("\n}\n").next().unwrap();
        assert!(body.contains("Cmd::Up { .. } | Cmd::Id { .. } => StateCheck::Verified"), "up lost its verified check");
        let update = tunlion_source_scan::source!("../update_cmd.rs");
        assert!(
            !update.contains(".arg(\"id\")") && update.contains("versions::update_refusal("),
            "update runs a build as a version oracle instead of comparing versions"
        );
        let name = "devices.json";
        let d = std::env::temp_dir().join(format!("tunlion-probe-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(name), "{garbage").unwrap();
        let e = crate::state_files::check_file(&d.join(name), crate::state_files::Shape::JsonArray)
            .unwrap_err();
        assert_eq!(crate::exit_codes::classify(&e).code(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }
}
