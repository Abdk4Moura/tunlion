//! `tunlion doctor`'s device-names row: whether `<device>` and
//! `<device>.<mesh>` resolve system-wide here, and if not, why and what to do.
//! tunlion never edits resolv.conf or the hosts file, so where the system
//! resolver cannot be told about the mesh, names work only through tunlion's
//! own commands (`tunlion shell`, the proxy).

use crate::ui::Tone;

/// Said by `status` (and `set mesh-name`) before the device has a mesh root.
pub(crate) const BEFORE_SETUP: &str = "device names start after `tunlion setup` (or `tunlion join <code>` on another device of yours)";

/// What registers names with the system resolver on `os`. Pure.
pub(crate) fn registers_how(os: &str) -> &'static str {
    match os {
        "linux" => "a daemon running as root registers them",
        "windows" => "the system service registers them (`tunlion up --install --system`, as administrator)",
        "macos" => "the network helper registers them (`tunlion up --install`)",
        _ => "this system has no registration yet",
    }
}

/// Said when the system resolver does not hold the names (no daemon, a
/// non-root Linux daemon, no service, no helper), in this OS's terms. Pure.
pub(crate) fn tools_only(os: &str) -> String {
    format!("only tunlion's own commands resolve them here (`tunlion shell`, the proxy); {}, `tunlion doctor` says more", registers_how(os))
}

/// `status`'s names line: the local names, or when they start; and, when the
/// OS does not hold them, that only tunlion's own commands resolve them.
/// `meshes` is `l3::mesh_names()` (the label, then the local mesh name). Pure.
pub(crate) fn status_names_line(os: &str, meshes: &[String], registered: bool) -> String {
    if meshes.is_empty() {
        return BEFORE_SETUP.to_string();
    }
    let names = meshes.iter().map(|m| format!("<device>.{m}")).collect::<Vec<_>>().join(", ");
    match registered {
        true => format!("local names: <device>, {names}"),
        false => format!("local names: <device>, {names}; {}", tools_only(os)),
    }
}

/// The names and whether the OS holds them, for `status`: the OS is asked
/// only once this device is in a mesh.
pub(crate) fn status_inputs() -> (Vec<String>, bool) {
    let names = crate::l3::mesh_names();
    let registered = !names.is_empty() && crate::platform::names_facts::resolver().registered;
    (names, registered)
}

/// `status --json`'s `names`. Pure.
pub(crate) fn status_names_json(meshes: &[String], registered: bool) -> serde_json::Value {
    match meshes.split_first() {
        None => serde_json::json!({ "started": false, "note": BEFORE_SETUP }),
        Some((label, rest)) => serde_json::json!({
            "started": true,
            "label": label,
            "local_name": rest.first(),
            "system_wide": registered,
        }),
    }
}

/// What decides whether names reach the system resolver here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    /// Every local name (the label, then the local mesh name), joined for
    /// display; `None` before this device is in a mesh.
    pub mesh: Option<String>,
    pub resolver: crate::platform::names_facts::Resolver,
}

/// The doctor row: tone, word, detail, and what to do; no row before this
/// device is in a mesh. `os` is `std::env::consts::OS`. Pure.
pub(crate) fn row(os: &str, f: &Facts) -> Option<(Tone, &'static str, String, Option<String>)> {
    let m = f.mesh.as_deref()?;
    const TOOLS: &str = "device names work only in tunlion's own commands (`tunlion shell`, the proxy)";
    let r = &f.resolver;
    if os == "linux" && !r.resolved {
        return Some((
            Tone::Warn,
            "TOOLS ONLY",
            format!("this host does not run systemd-resolved, and resolv.conf and the hosts file are never edited, so {TOOLS}"),
            Some("for system-wide names, run systemd-resolved: `sudo systemctl enable --now systemd-resolved`, `sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf`, then restart tunlion".into()),
        ));
    }
    if os == "linux" && !r.in_path {
        return Some((
            Tone::Warn,
            "PARTIAL",
            "/etc/resolv.conf is not systemd-resolved's stub file, so bare names are never searched here (full names resolve only where a listed nameserver is resolved's)".into(),
            Some("point /etc/resolv.conf at its stub: `sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf`".into()),
        ));
    }
    if !r.registered {
        return Some((Tone::Warn, "NOT REGISTERED", format!("{TOOLS}: {}", registers_how(os)), None));
    }
    Some((Tone::Ok, "system-wide", format!("local names <device> and <device>.{m}"), None))
}

/// The facts on this host.
pub(crate) fn facts() -> Facts {
    let names = crate::l3::mesh_names();
    let mesh = (!names.is_empty()).then(|| names.join(", <device>."));
    Facts { mesh, resolver: crate::platform::names_facts::resolver() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> Facts {
        Facts {
            mesh: Some("lion".into()),
            resolver: crate::platform::names_facts::Resolver { resolved: true, in_path: true, registered: true },
        }
    }

    fn with(f: impl Fn(&mut crate::platform::names_facts::Resolver)) -> Facts {
        let mut x = ok();
        f(&mut x.resolver);
        x
    }

    /// `status` says when names start, before setup; the local names after;
    /// and one sentence when only tunlion's own commands resolve them.
    #[test]
    fn status_says_names_start_after_setup() {
        let line = status_names_line("linux", &[], false);
        assert_eq!(line, BEFORE_SETUP);
        assert!(line.contains("device names start after `tunlion setup`") && !line.contains("mesh-name"));
        assert_eq!(status_names_json(&[], false)["started"], false);
        let after = vec!["aerukz4jvp".to_string(), "lion".to_string()];
        assert_eq!(status_names_line("linux", &after, true), "local names: <device>, <device>.aerukz4jvp, <device>.lion");
        assert_eq!(status_names_json(&after, true)["label"], "aerukz4jvp");
        assert_eq!(status_names_json(&after, true)["local_name"], "lion");
        assert!(!status_names_line("linux", &after, true).contains("tunlion.net"));
        // The sentence names what registers names on THIS system.
        for (os, how, not) in [("linux", "running as root", "--install"), ("windows", "--install --system", "root"), ("macos", "network helper", "root")] {
            let tools = status_names_line(os, &after, false);
            assert!(tools.contains(how) && !tools.contains(not), "{os}: {tools}");
        }
        assert_eq!(status_names_json(&after, false)["system_wide"], false);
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
        for (os, how) in [("linux", "running as root"), ("windows", "--install --system"), ("macos", "network helper")] {
            let (_, word, detail, _) = row(os, &with(|r| r.registered = false)).unwrap();
            assert_eq!(word, "NOT REGISTERED", "{os}");
            assert!(detail.contains(how) && !detail.contains("polkit"), "{os}: {detail}");
            assert_eq!(row(os, &ok()).unwrap().1, "system-wide", "{os}");
        }
        assert_eq!(row("linux", &Facts { mesh: None, ..ok() }), None);
        assert_eq!(row("windows", &Facts::default()), None);
    }
}
