//! `account@device`: the account a shell or exec asks to open as, spelled in
//! the device argument (no new verb, no new flag).
//!
//! The device part goes on through name resolution unchanged; the account is
//! kept for the one request this process makes and rides it as `as`. Absent,
//! the device's default account answers. Whether the account is lent and
//! granted is the target's decision (`filament_peerloop::login_account`).

use std::sync::OnceLock;

static REQUESTED: OnceLock<String> = OnceLock::new();

/// Split `account@device`. `Err` carries the sentence for a left part that is
/// not a possible account name. Pure.
pub(crate) fn split(arg: &str) -> Result<(Option<&str>, &str), String> {
    match arg.split_once('@') {
        None => Ok((None, arg)),
        Some((account, device)) => {
            if !tunlion_objects::account_name_ok(account) {
                return Err(format!("'{account}' is not a possible account name (in '{arg}': the form is account@device)"));
            }
            if device.is_empty() {
                return Err(format!("'{arg}' names no device after the @ (the form is account@device)"));
            }
            Ok((Some(account), device))
        }
    }
}

/// Keep the account this process asks for.
pub(crate) fn set_requested(account: &str) {
    let _ = REQUESTED.set(account.to_string());
}

/// The account this process asked for in its device argument, if it named one.
pub(crate) fn requested() -> Option<String> {
    REQUESTED.get().cloned()
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn the_account_is_the_part_before_the_at_and_must_be_a_name() {
        assert_eq!(split("build-1"), Ok((None, "build-1")));
        assert_eq!(split("root@build-1"), Ok((Some("root"), "build-1")));
        for bad in ["-u@box", "--help@box", "a/b@box", "@box", " x@box"] {
            assert!(split(bad).is_err(), "{bad}");
        }
        assert!(split("root@").is_err());
    }
}
