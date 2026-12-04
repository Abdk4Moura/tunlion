//! `tunlion doctor`'s device-names row: whether `<device>` and
//! `<device>.<mesh>` resolve system-wide here, and if not, why and what to do.
//! tunlion never edits resolv.conf or the hosts file, so where the system
//! resolver cannot be told about the mesh, names work only through tunlion's
//! own commands (`tunlion ssh`, the proxy).

use crate::ui::Tone;

/// Said by `status`, `doctor` and `set mesh-name` before the device has a mesh
/// root: plainly, with nothing to choose.
pub(crate) const BEFORE_SETUP: &str = "device names start after `tunlion setup` (or `tunlion join <code>` on another device of yours)";

/// `status`'s names line: the local names, or when they start. `meshes` is
/// `l3::mesh_names()` (the label, then the local mesh name). Pure.
pub(crate) fn status_names_line(meshes: &[String]) -> String {
    match meshes {
        [] => BEFORE_SETUP.to_string(),
        _ => format!(
            "local names: <device>, {}",
            meshes.iter().map(|m| format!("<device>.{m}")).collect::<Vec<_>>().join(", ")
        ),
    }
}

/// `status --json`'s `names`. Pure.
pub(crate) fn status_names_json(meshes: &[String]) -> serde_json::Value {
    match meshes.split_first() {
        None => serde_json::json!({ "started": false, "note": BEFORE_SETUP }),
        Some((label, rest)) => serde_json::json!({ "started": true, "label": label, "local_name": rest.first() }),
    }
}

/// What decides whether names reach the system resolver here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    /// The name devices are shown under (the local mesh name, else the mesh label).
    pub mesh: Option<String>,
    /// Linux: systemd-resolved runs.
    pub resolved: bool,
    /// Linux: the host's lookups go through it (resolv.conf points at its
    /// stub, or nsswitch asks it).
    pub resolved_in_path: bool,
    /// Linux: the running daemon is root, or the polkit rule lets its user
    /// set DNS on tunlion0.
    pub may_register: bool,
}

/// The row: tone, word, detail, and what to do. Pure.
pub(crate) fn row(linux: bool, f: &Facts) -> (Tone, &'static str, String, Option<String>) {
    const TOOLS: &str = "device names work only in tunlion's own commands (`tunlion ssh`, the proxy)";
    // Before setup there is nothing to register anywhere: say when names start.
    if f.mesh.is_none() {
        return (Tone::Warn, "NOT YET", BEFORE_SETUP.into(), None);
    }
    if linux && !f.resolved {
        return (
            Tone::Warn,
            "TOOLS ONLY",
            format!("this host does not run systemd-resolved, and tunlion never edits resolv.conf or the hosts file, so {TOOLS}"),
            Some("for system-wide names, run systemd-resolved: `sudo systemctl enable --now systemd-resolved`, `sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf`, then restart tunlion".into()),
        );
    }
    if linux && !f.resolved_in_path {
        return (
            Tone::Warn,
            "TOOLS ONLY",
            format!("systemd-resolved runs, but this host's lookups do not go through it, so {TOOLS}"),
            Some("point /etc/resolv.conf at its stub: `sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf`".into()),
        );
    }
    if linux && !f.may_register {
        return (
            Tone::Warn,
            "NOT REGISTERED",
            format!("systemd-resolved accepts link DNS settings only from root or through polkit, so {TOOLS}"),
            Some("`tunlion up --install` runs the service with a polkit rule for tunlion0 only".into()),
        );
    }
    let m = f.mesh.as_deref().unwrap_or_default();
    (Tone::Ok, "system-wide", format!("local names <device> and <device>.{m}"), None)
}

/// The facts on this host.
pub(crate) fn facts() -> Facts {
    // Every local name: the label, then the local mesh name.
    let names = crate::l3::mesh_names();
    let mesh = (!names.is_empty()).then(|| names.join(", <device>."));
    #[cfg(target_os = "linux")]
    {
        let resolved = std::path::Path::new("/run/systemd/resolve/resolv.conf").exists();
        let stub = std::fs::read_to_string("/etc/resolv.conf")
            .map(|t| t.lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["nameserver", "127.0.0.53"]))
            .unwrap_or(false);
        let nss = std::fs::read_to_string("/etc/nsswitch.conf")
            .map(|t| t.lines().any(|l| l.trim_start().starts_with("hosts:") && l.split_whitespace().any(|w| w == "resolve")))
            .unwrap_or(false);
        let root_daemon = crate::daemon_alive()
            .and_then(|pid| std::fs::read_to_string(format!("/proc/{pid}/status")).ok())
            .map(|s| s.lines().any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(2) == Some("0")))
            .unwrap_or(false);
        let rule = std::path::Path::new(crate::install_service::POLKIT_RULE_PATH).exists();
        Facts { mesh, resolved, resolved_in_path: stub || nss, may_register: root_daemon || rule }
    }
    #[cfg(not(target_os = "linux"))]
    Facts { mesh, ..Facts::default() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `status` says when names start, before setup, and the local names
    /// after; never a prompt for a mesh name.
    #[test]
    fn status_says_names_start_after_setup() {
        let line = status_names_line(&[]);
        assert_eq!(line, BEFORE_SETUP);
        assert!(line.contains("device names start after `tunlion setup`"));
        assert!(!line.contains("mesh-name"));
        assert_eq!(status_names_json(&[])["started"], false);
        assert_eq!(status_names_json(&[])["note"], BEFORE_SETUP);
        let after = vec!["aerukz4jvp".to_string(), "lion".to_string()];
        assert_eq!(status_names_line(&after), "local names: <device>, <device>.aerukz4jvp, <device>.lion");
        assert_eq!(status_names_json(&after)["label"], "aerukz4jvp");
        assert_eq!(status_names_json(&after)["local_name"], "lion");
        assert!(!status_names_line(&after).contains("tunlion.net"));
    }

    fn ok() -> Facts {
        Facts { mesh: Some("lion".into()), resolved: true, resolved_in_path: true, may_register: true }
    }

    #[test]
    fn without_resolved_doctor_says_why_and_how() {
        let (tone, word, detail, hint) = row(true, &Facts { resolved: false, ..ok() });
        assert_eq!((tone, word), (Tone::Warn, "TOOLS ONLY"));
        assert!(detail.contains("never edits resolv.conf") && detail.contains("tunlion ssh"), "{detail}");
        assert!(hint.unwrap().contains("systemctl enable --now systemd-resolved"));
        // Control: the same host with resolved is system-wide.
        assert_eq!(row(true, &ok()).1, "system-wide");
    }

    #[test]
    fn each_missing_piece_is_named() {
        assert_eq!(row(true, &Facts { resolved_in_path: false, ..ok() }).1, "TOOLS ONLY");
        let (_, word, _, hint) = row(true, &Facts { may_register: false, ..ok() });
        assert_eq!(word, "NOT REGISTERED");
        assert!(hint.unwrap().contains("up --install"));
        // Before setup: said plainly, nothing to choose, no mesh-name prompt.
        for (linux, f) in [(true, Facts { mesh: None, ..ok() }), (false, Facts::default()), (true, Facts::default())] {
            let (_, word, detail, hint) = row(linux, &f);
            assert_eq!((word, detail.as_str(), hint), ("NOT YET", BEFORE_SETUP, None));
        }
        // Elsewhere only the mesh name decides.
        assert_eq!(row(false, &Facts { mesh: Some("lion".into()), ..Facts::default() }).1, "system-wide");
    }
}
