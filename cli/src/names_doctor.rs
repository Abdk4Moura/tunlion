//! `tunlion doctor`'s device-names row: whether `<device>` and
//! `<device>.<mesh>` resolve system-wide here, and if not, why and what to do.
//! tunlion never edits resolv.conf or the hosts file, so where the system
//! resolver cannot be told about the mesh, names work only through tunlion's
//! own commands (`tunlion shell`, the proxy).

use crate::ui::Tone;

/// Said by `status` (and `set mesh-name`) before the device has a mesh root.
pub(crate) const BEFORE_SETUP: &str = "device names start after `tunlion setup` (or `tunlion join <code>` on another device of yours)";

/// What system-wide names need on `os`: the same privilege
/// as the kernel overlay, said by [`kernel_overlay_how`]. Pure.
pub(crate) fn registers_how(os: &str) -> String {
    use filament_peerloop::mesh::{kernel_overlay_how, OverlayPlatform};
    let platform = match os {
        "linux" => OverlayPlatform::Linux,
        "windows" => OverlayPlatform::Windows,
        "macos" => OverlayPlatform::Macos,
        _ => return "this system has no registration yet".to_string(),
    };
    format!("system-wide names need {}", kernel_overlay_how(platform))
}

/// `status`'s names line, read from the doctor's row so the two can never
/// disagree: the local names, or when they start; and, unless the OS holds
/// them, the row's own word and reason. Pure.
pub(crate) fn status_names_line(os: &str, f: &Facts) -> String {
    let Some((_, word, detail, _)) = row(os, f) else {
        return BEFORE_SETUP.to_string();
    };
    let names = f.names.iter().map(|m| format!("<device>.{m}")).collect::<Vec<_>>().join(", ");
    if word == SYSTEM_WIDE {
        format!("local names: <device>, {names} (system-wide)")
    } else {
        format!("local names: <device>, {names}; {}: {detail} (`tunlion doctor` says more)", word.to_lowercase())
    }
}

/// `status --json`'s `names`: `system_wide` is the doctor's verdict. Pure.
pub(crate) fn status_names_json(os: &str, f: &Facts) -> serde_json::Value {
    match f.names.split_first() {
        None => serde_json::json!({ "started": false, "note": BEFORE_SETUP }),
        Some((label, rest)) => serde_json::json!({
            "started": true,
            "label": label,
            "local_name": rest.first(),
            "system_wide": row(os, f).is_some_and(|r| r.1 == SYSTEM_WIDE),
        }),
    }
}

/// The doctor's word when the OS resolves the names.
const SYSTEM_WIDE: &str = "system-wide";

/// What decides whether names reach the system resolver here. `doctor` and
/// `status` both read these, once, through [`row`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    /// Every local name (the label, then the local mesh name); empty before
    /// this device is in a mesh.
    pub names: Vec<String>,
    pub resolver: crate::platform::names_facts::Resolver,
    /// Why the overlay that registers the names is not live, when it is not.
    pub why_unregistered: Option<String>,
}

/// The doctor row: tone, word, detail, and what to do; no row before this
/// device is in a mesh. `os` is `std::env::consts::OS`. Pure.
pub(crate) fn row(os: &str, f: &Facts) -> Option<(Tone, &'static str, String, Option<String>)> {
    if f.names.is_empty() {
        return None;
    }
    let m = f.names.join(", <device>.");
    const TOOLS: &str = "device names work only in tunlion's own commands (`tunlion shell`, the proxy)";
    use filament_peerloop::names_reach::Reach;
    match filament_peerloop::names_reach::reach(os, &f.resolver) {
        Reach::ToolsOnly => Some((
            Tone::Warn,
            "TOOLS ONLY",
            format!("this host does not run systemd-resolved, and resolv.conf and the hosts file are never edited, so {TOOLS}"),
            Some("for system-wide names, run systemd-resolved: `sudo systemctl enable --now systemd-resolved`, `sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf`, then restart tunlion".into()),
        )),
        Reach::Partial => Some((
            Tone::Warn,
            "PARTIAL",
            "/etc/resolv.conf is not systemd-resolved's stub file, so bare names are never searched here (full names resolve only where a listed nameserver is resolved's)".into(),
            Some("point /etc/resolv.conf at its stub: `sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf`".into()),
        )),
        Reach::NotRegistered => {
            let detail = match &f.why_unregistered {
                Some(why) => format!("not registered: {why}; {TOOLS}: {}", registers_how(os)),
                None => format!("{TOOLS}: {}", registers_how(os)),
            };
            Some((Tone::Warn, "NOT REGISTERED", detail, None))
        }
        Reach::SystemWide => Some((Tone::Ok, SYSTEM_WIDE, format!("local names <device> and <device>.{m}"), None)),
    }
}

/// The facts on this host. The OS is asked only once this device is in a
/// mesh (before that there is nothing to register).
pub(crate) async fn facts() -> Facts {
    let names = crate::l3::mesh_names();
    let (resolver, why_unregistered) = if names.is_empty() {
        (Default::default(), None)
    } else {
        let resolver = crate::platform::names_facts::resolver().await;
        let why = if resolver.registered {
            None
        } else {
            let l3 = crate::l3_state::current().await;
            (!crate::l3_state::is_ready(&l3))
                .then(|| l3["reason"].as_str().unwrap_or("no live overlay endpoint").to_string())
        };
        (resolver, why)
    };
    Facts { names, resolver, why_unregistered }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> Facts {
        Facts {
            names: vec!["lion".into()],
            resolver: crate::platform::names_facts::Resolver { resolved: true, in_path: true, registered: true },
            why_unregistered: None,
        }
    }

    fn with(f: impl Fn(&mut crate::platform::names_facts::Resolver)) -> Facts {
        let mut x = ok();
        f(&mut x.resolver);
        x
    }

    /// `status` says when names start, before setup; the local names after;
    /// and, unless the OS holds them, the doctor's word and reason. The owner
    /// saw `status` say "only tunlion's own commands" while `doctor` said
    /// "system-wide": two checks of the same thing. Now there is one, and
    /// `status` reads the doctor's row for every resolver state.
    #[test]
    fn status_says_names_start_after_setup() {
        let none = Facts::default();
        assert_eq!(status_names_line("linux", &none), BEFORE_SETUP);
        assert!(BEFORE_SETUP.contains("device names start after `tunlion setup`") && !BEFORE_SETUP.contains("mesh-name"));
        assert_eq!(status_names_json("linux", &none)["started"], false);
        let after = Facts { names: vec!["aerukz4jvp".to_string(), "lion".to_string()], ..ok() };
        assert_eq!(status_names_line("linux", &after), "local names: <device>, <device>.aerukz4jvp, <device>.lion (system-wide)");
        assert_eq!(status_names_json("linux", &after)["label"], "aerukz4jvp");
        assert_eq!(status_names_json("linux", &after)["local_name"], "lion");
        assert!(!status_names_line("linux", &after).contains("tunlion.net"));
        // status and doctor agree on every resolver state, on every system.
        for os in ["linux", "windows", "macos"] {
            for (resolved, in_path, registered) in
                [(true, true, true), (true, true, false), (true, false, true), (false, true, true), (false, false, false)]
            {
                let f = Facts {
                    resolver: crate::platform::names_facts::Resolver { resolved, in_path, registered },
                    ..after.clone()
                };
                let (_, word, detail, _) = row(os, &f).unwrap();
                let line = status_names_line(os, &f);
                let wide = word == SYSTEM_WIDE;
                assert_eq!(status_names_json(os, &f)["system_wide"], wide, "{os} {f:?}");
                assert_eq!(line.ends_with("(system-wide)"), wide, "{os}: {line}");
                if !wide {
                    assert!(line.contains(&word.to_lowercase()) && line.contains(&detail), "{os}: {line}");
                }
            }
        }
        // The sentence names what registers names on THIS system, and why
        // they are not registered when the overlay is refused.
        let unregistered = |os| status_names_line(os, &with(|r| r.registered = false));
        for (os, how, not) in [("linux", "--install", "running as root"), ("windows", "overlay service", "running as root"), ("macos", "network helper", "root")] {
            let tools = unregistered(os);
            assert!(tools.contains(how) && !tools.contains(not), "{os}: {tools}");
        }
        let refused = Facts { why_unregistered: Some("the network helper refused: utun6 holds the address".into()), ..with(|r| r.registered = false) };
        let line = status_names_line("macos", &refused);
        assert!(line.contains("not registered: the network helper refused: utun6 holds the address"), "{line}");
    }

    #[test]
    fn without_resolved_doctor_says_why_and_how() {
        let (tone, word, detail, hint) = row("linux", &with(|r| r.resolved = false)).unwrap();
        assert_eq!((tone, word), (Tone::Warn, "TOOLS ONLY"));
        assert!(detail.contains("are never edited") && detail.contains("tunlion shell"), "{detail}");
        assert!(hint.unwrap().contains("systemctl enable --now systemd-resolved"));
        // Control: the same host with resolved and the registration in place.
        assert_eq!(row("linux", &ok()).unwrap().1, "system-wide");
    }

    /// "system-wide" only when the OS holds the registration now, on every
    /// system; before a mesh, no row.
    #[test]
    fn system_wide_only_when_registered() {
        assert_eq!(row("linux", &with(|r| r.in_path = false)).unwrap().1, "PARTIAL");
        for (os, how) in [("linux", "--install"), ("windows", "overlay service"), ("macos", "network helper")] {
            let (_, word, detail, _) = row(os, &with(|r| r.registered = false)).unwrap();
            assert_eq!(word, "NOT REGISTERED", "{os}");
            assert!(detail.contains(how) && !detail.contains("polkit"), "{os}: {detail}");
            // Windows: the overlay service, which `up --install` offers.
            assert!(os != "windows" || detail.contains("tunlion up --install"), "{os}: {detail}");
            assert_eq!(row(os, &ok()).unwrap().1, "system-wide", "{os}");
        }
        assert_eq!(row("linux", &Facts { names: vec![], ..ok() }), None);
        assert_eq!(row("windows", &Facts::default()), None);
    }
}
