//! Reading and checking `grant` arguments before any device or key is
//! consulted, so every device gives the same answer to a bad command line.

use super::*;

/// `grant <device> <cap>` or `grant --tag <tag> <cap>`: with --tag the one
/// positional is the capability. Returns (device, capability).
pub(crate) fn grant_operands(
    device: Option<String>,
    capability: Option<String>,
    tag: Option<&str>,
) -> Result<(Option<String>, String)> {
    match (tag, device, capability) {
        (Some(_), Some(cap), None) => Ok((None, cap)),
        (Some(t), Some(dev), Some(_)) => crate::bail_usage!(
            "grant --tag {t} takes only the capability (`tunlion grant --tag {t} <capability>`); drop '{dev}' or drop --tag"
        ),
        (Some(t), None, _) => crate::bail_usage!("missing the capability: tunlion grant --tag {t} <capability>"),
        (None, Some(dev), Some(cap)) => Ok((Some(dev), cap)),
        (None, Some(dev), None) => {
            crate::bail_usage!("missing the capability: tunlion grant {} <capability> (e.g. shell)", crate::refusal::word(&dev))
        }
        (None, None, _) => crate::bail_usage!(
            "name a device or a tag: tunlion grant <device> <capability>, or tunlion grant --tag <tag> <capability>"
        ),
    }
}

/// Check a grant spec before anything else looks at it, so every device gives
/// the same answer. `grant hostA port:8000` used to tell a joined device to
/// "run this on the owner's machine: tunlion grant hostA port:8000", while the
/// owner answered "unknown capability 'port'": the advice suggested a command
/// that cannot work. The spec is now checked first, on every device, and
/// `port[:N]` names the narrow path that does work (`expose`).
///
/// The owner key only names a route's resource id; validity does not depend on
/// it, so a placeholder key checks the spec on a device that holds none.
pub(crate) fn validate_grant_spec(spec: &str) -> Result<()> {
    let (name, rest) = match spec.split_once(':') {
        Some((n, r)) => (n, Some(r.trim())),
        None => (spec, None),
    };
    if matches!(name.trim().to_ascii_lowercase().as_str(), "port" | "ports") {
        let cmd = match rest.filter(|p| p.parse::<u16>().is_ok()) {
            Some(p) => format!("tunlion expose {p}"),
            None => "tunlion expose <port>".to_string(),
        };
        bail!(
            "'{spec}' is not a capability (valid: {}). To let your devices reach a port on this machine, expose it:\n  {cmd}",
            crate::capability::CANONICAL_CAPABILITIES.join(", ")
        );
    }
    crate::capability::parse_grant_spec(spec, &[0u8; 32]).map(|_| ())
}

/// A grant spec that does not parse (an unknown capability, `route` without a
/// prefix, a resource on a self-scoped capability) is a usage error, exit 2:
/// the command line is wrong, nothing was refused.
pub(crate) fn grant_usage(e: anyhow::Error) -> anyhow::Error {
    crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, e.to_string())
}
