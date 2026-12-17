//! The refusal for a shell-class open while serving is OFF here.
//!
//! Moved out of `cli::recv_cmd` so the admission endpoint can own the first
//! branch of every open without the CLI. `off` is [`Code::ShellOff`] or
//! [`Code::TunnelOff`]; [`Code::ShellOff`] asks the owner once for a proven
//! device, a tunnel-off and a ceiling refusal do not.
//!
//! Nothing here reads a setting, a file, the clock or the environment: the
//! ceiling and the consent queue are host methods, the verified name is the
//! link's, and the refusal vocabulary is [`crate::refusal`].

use crate::conn::Conn;
use crate::consent::{AskState, MAX_PENDING_ASKS, askable_capability, file_ask, latest_ask};
use crate::host::HostServices;
use crate::refusal::{Code, Refusal, ask_of, askable};
use filament_cap::capability::CAP_SHELL;
use serde_json::Value;

/// Does an enrolment ceiling EXCLUDE `capability`?
///
/// A `None` ceiling means the device is not delegated (or not known), so it
/// has no ceiling to exclude anything and this answers false. This is the
/// one-line containment the CLI's `pair_cmd::grant_vs_ceiling` expresses as
/// `OutsideCeiling`; `cli/src/pair_cmd.rs` pins the two together over `None`,
/// covered and outside ceilings so they cannot drift.
pub fn ceiling_excludes(ceiling: Option<&[String]>, capability: &str) -> bool {
    ceiling.is_some_and(|c| !c.iter().any(|x| x == capability))
}

/// The refusal for a shell-class open while serving is OFF here (`off` is
/// ShellOff or TunnelOff). Its remedy is a grant, which is wrong for a
/// delegated device whose invitation ceiling excludes shell: `grant` refuses
/// exactly that, so the device was handed a command that would fail. Such a
/// device gets the ceiling refusal instead, whose remedy is the re-enrolment.
///
/// `open` is the refused frame. A shell refusal files an access request only
/// when that frame ASKS (`"ask": <seconds>`): the asker chose to ask. A plain
/// refused open used to queue one silently (launch matrix D06), so the owner
/// saw asks nobody had decided to send.
pub fn serving_off_refusal(conn: &Conn, pid: &str, off: Code, open: Option<&Value>) -> Refusal {
    let who = conn.link_peer_name(pid);
    let outside = conn
        .authenticated_device_key(pid)
        .and_then(|k| conn.host.principal_ceiling_for_key(&k))
        .is_some_and(|c| ceiling_excludes(Some(c.as_slice()), CAP_SHELL));
    let code = if outside { Code::Ceiling } else { off };
    let mut r = Refusal::new(code, who);
    if code == Code::ShellOff {
        attach_request(conn.host.as_ref(), &mut r, conn.authenticated_device_key(pid), open, CAP_SHELL);
    }
    r
}

/// The device a refusal may file or report an ask for, if any. Pure. Only a
/// proven device, and only when an approval could change the answer: a
/// ceiling, an expiry or a revoked certificate cannot be approved away.
pub fn ask_subject(refusal: &Refusal) -> Option<&str> {
    if !askable(refusal.code) {
        return None;
    }
    refusal.as_name.as_deref().filter(|w| !w.is_empty() && *w != "<unverified>")
}

/// Attach the asker's access request to `refusal`. When `open` asks
/// (`"ask": <seconds>`), file one (or refresh the pending one) for that
/// window, under `device`, the asker's AUTHENTICATED key, which is what an
/// approval grants; otherwise only REPORT the newest one, so an asker waiting
/// on its request learns it was approved or denied. Never files without an
/// ask or without an authenticated key, and never for a barred device
/// (revoked, forgotten, expired).
pub fn attach_request(
    host: &dyn HostServices,
    refusal: &mut Refusal,
    device: Option<[u8; 32]>,
    open: Option<&Value>,
    cap: &str,
) {
    let Some(peer) = ask_subject(refusal).map(str::to_string) else { return };
    if host.request_bar(&peer, device.as_ref()).is_some() {
        return;
    }
    let mut requests = host.requests_load();
    host.requests_expire(&mut requests);
    match (open.and_then(ask_of), device) {
        (Some(ask), Some(device)) if askable_capability(cap) => {
            let id = file_ask(&mut requests, &peer, &device, cap, Some(ask), host.now_secs(), MAX_PENDING_ASKS);
            host.requests_save(&requests);
            refusal.request = Some(AskState { id, status: "pending".to_string() });
        }
        _ => refusal.request = latest_ask(&requests, &peer, cap),
    }
    // Carried in the reason as well, so a path that relays only the reason
    // string (a warm PTY, a bootstrap deny) still tells the asker.
    if let Some(a) = &refusal.request {
        refusal.reason.push_str(&crate::refusal::request_suffix(a));
    }
}

#[cfg(test)]
mod tests {
    use super::{ask_subject, ceiling_excludes};
    use crate::refusal::Refusal;
    use crate::refusal::Code;

    #[test]
    fn only_a_proven_device_refused_for_an_approvable_cause_may_ask() {
        let s = |c: Code, w: Option<&str>| {
            let r = Refusal::new(c, w.map(str::to_string));
            ask_subject(&r).map(str::to_string)
        };
        assert_eq!(s(Code::ShellOff, Some("dcode")).as_deref(), Some("dcode"));
        assert_eq!(s(Code::NotGranted, Some("dcode")).as_deref(), Some("dcode"));
        assert_eq!(s(Code::Revoked, Some("dcode")).as_deref(), Some("dcode"));
        // Unproven: nobody to ask on behalf of.
        assert_eq!(s(Code::ShellOff, None), None);
        assert_eq!(s(Code::ShellOff, Some("")), None);
        assert_eq!(s(Code::ShellOff, Some("<unverified>")), None);
        // A ceiling, an expiry or a revoked certificate cannot be approved away.
        assert_eq!(s(Code::Ceiling, Some("dinv")), None);
        assert_eq!(s(Code::Expired, Some("dinv")), None);
        assert_eq!(s(Code::CertRevoked, Some("dinv")), None);
    }

    #[test]
    fn ceil_excludes_only_a_delegated_ceiling_without_the_capability() {
        // Not delegated: no ceiling, nothing to exclude.
        assert!(!ceiling_excludes(None, "shell"));
        // Covered.
        assert!(!ceiling_excludes(
            Some(&["shell".to_string(), "transfer".to_string()]),
            "shell"
        ));
        // Outside.
        assert!(ceiling_excludes(Some(&["transfer".to_string()]), "shell"));
        assert!(ceiling_excludes(Some(&[]), "shell"));
    }
}
