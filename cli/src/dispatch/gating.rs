//! Per-command switches the dispatcher checks before running a verb: which
//! commands honour the global `--json`, and which skip the corrupt-state refusal.

use super::*;

/// Commands that honour the global `--json`. The global flag's help names
/// exactly these; `json_help_lists_exactly_the_supported_commands` keeps the
/// two in agreement.
pub(crate) fn json_supported(cmd: &Cmd) -> bool {
    matches!(
        cmd,
        Cmd::Init { .. }
            | Cmd::Add { .. }
            | Cmd::Join { .. }
            | Cmd::Id { .. }
            | Cmd::Status { .. }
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
            // Only a join ask's approval answers in JSON (join_mine_cmd).
            | Cmd::Requests { action: Some(crate::cli_def::RequestsAction::Approve { .. }) }
            | Cmd::Setup { .. }
            | Cmd::Owner { .. }
            | Cmd::Pending { .. }
            | Cmd::Key { .. }
            | Cmd::Keys
            | Cmd::Grant { .. }
            | Cmd::Grants
            | Cmd::Revoke { .. }
            | Cmd::Never { .. }
            | Cmd::Freeze { .. }
            | Cmd::Enrol { .. }
            | Cmd::Rename { .. }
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
            | Cmd::Logs { .. }
            | Cmd::Config { .. }
            | Cmd::Completions { .. }
            | Cmd::Man { .. }
            | Cmd::Update { .. }
            | Cmd::Skill { .. }
            | Cmd::Demo { .. }
            | Cmd::WinPtyRelay { .. }
            // The environment preflight is how a person finds a damaged state
            // file: it reports them (doctor.rs `state_problems`) instead of
            // refusing on the file it exists to diagnose. A device probe still
            // needs a sound store, so it is not exempt.
            | Cmd::Doctor { device: None, .. }
    )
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
        let name = filament_peerloop::recv::store::DELISTED_SIBLINGS_FILE;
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
