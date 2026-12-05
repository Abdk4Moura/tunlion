//! How this copy of tunlion was installed, and therefore who may replace it.
//!
//! `tunlion update` overwrites its own binary. That is right for a copy the
//! installer scripts put in ~/.local/bin, and wrong for a file a package
//! manager owns: a .deb or .rpm /usr/bin/tunlion overwritten in place leaves
//! dpkg or rpm with a wrong checksum and the next package upgrade puts the old
//! version back. So the update path asks here first.
//!
//! Detection order, first answer wins:
//!   1. An install receipt (`install.json`, see [`InstallReceipt`]) found
//!      relative to the canonical executable: beside it, then
//!      `<exe dir>/../share/tunlion/install.json` (so /usr/bin/tunlion reads
//!      /usr/share/tunlion/install.json and ~/.local/bin/tunlion reads
//!      ~/.local/share/tunlion/install.json). Inside a macOS app bundle,
//!      then `Contents/Resources/install.json`, accepted only when its `bin`
//!      names this executable.
//!   2. A receipt in a fixed location (the per-user data dir), accepted only
//!      when its `bin` field names this executable, so a receipt written for
//!      one copy never classifies another.
//!   3. Package database ownership of the canonical path: `dpkg-query -S`,
//!      `rpm -qf`, `pacman -Qo`, each only when the tool is on PATH and each
//!      bounded by a short timeout.
//!   4. Path patterns (Homebrew Cellar, WinGet, Scoop, ~/.cargo/bin).
//!   5. Otherwise SelfInstalled: a manual copy that may update itself.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How tunlion was installed. Used to gate `tunlion update`:
/// package-manager installs must be updated via their manager, not
/// by overwriting the binary directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallSource {
    Homebrew,
    Winget,
    Scoop,
    Cargo,
    /// The signed apt repository (a .deb owns /usr/bin/tunlion).
    Apt,
    /// The signed rpm repository (dnf, zypper).
    Rpm,
    /// An Arch package (AUR tunlion-bin or any pacman-owned copy).
    Aur,
    /// Bundled with the tunlion desktop app, which updates it.
    Desktop,
    /// scripts/install.sh or scripts/install.ps1. Updates itself.
    InstallSh,
    /// Installed manually (direct download) or untraceable.
    SelfInstalled,
}

/// What `tunlion update` does for a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateAction {
    /// Download, verify and swap the binary in place.
    SelfUpdate,
    /// Never write the file: print the manager's command and exit 0.
    PackageManager(&'static str),
    /// Never write the file: the desktop app's updater owns it.
    DesktopApp,
}

impl InstallSource {
    /// Stable machine name, as written in an install receipt and in
    /// `update --check --json`.
    pub fn as_str(&self) -> &'static str {
        match self {
            InstallSource::Homebrew => "brew",
            InstallSource::Winget => "winget",
            InstallSource::Scoop => "scoop",
            InstallSource::Cargo => "cargo",
            InstallSource::Apt => "apt",
            InstallSource::Rpm => "rpm",
            InstallSource::Aur => "aur",
            InstallSource::Desktop => "desktop",
            InstallSource::InstallSh => "install-sh",
            InstallSource::SelfInstalled => "self-installed",
        }
    }

    /// Path patterns only (step 4 of the detection order).
    pub(crate) fn classify(path: &Path) -> Self {
        let s = path.to_string_lossy().to_lowercase();
        // Cross-platform package manager fingerprints.
        if s.contains("/cellar/") || s.contains("/homebrew/") || s.contains("/linuxbrew/") {
            return InstallSource::Homebrew;
        }
        if s.contains("\\microsoft\\winget\\") || s.contains("/microsoft/winget/") {
            return InstallSource::Winget;
        }
        if s.contains("\\scoop\\apps\\") || s.contains("/scoop/apps/") {
            return InstallSource::Scoop;
        }
        if s.contains("/.cargo/bin") || s.contains("\\.cargo\\bin") {
            return InstallSource::Cargo;
        }
        InstallSource::SelfInstalled
    }

    /// Upgrade command the user should run instead of `tunlion update`.
    /// Empty for the sources that update themselves or are updated by the
    /// desktop app.
    pub fn upgrade_hint(&self) -> &'static str {
        match self {
            InstallSource::Homebrew => "brew upgrade tunlion",
            InstallSource::Winget => "winget upgrade Abdk4Moura.Tunlion",
            InstallSource::Scoop => "scoop update tunlion",
            // Installs come from the release binaries, not crates.io, so a
            // cargo copy moves to the installer. The cargo copy is removed
            // first: ~/.cargo/bin often comes earlier on PATH.
            InstallSource::Cargo if cfg!(windows) => {
                "cargo uninstall tunlion; irm https://tunlion.autumated.com/install.ps1 | iex"
            }
            InstallSource::Cargo => "cargo uninstall tunlion && curl -fsSL https://tunlion.autumated.com/install | sh",
            InstallSource::Apt => "sudo apt update && sudo apt install --only-upgrade tunlion",
            InstallSource::Rpm => "sudo dnf upgrade tunlion",
            InstallSource::Aur => "yay -S tunlion-bin",
            InstallSource::Desktop | InstallSource::InstallSh | InstallSource::SelfInstalled => "",
        }
    }

    pub fn update_action(&self) -> UpdateAction {
        match self {
            InstallSource::InstallSh | InstallSource::SelfInstalled => UpdateAction::SelfUpdate,
            InstallSource::Desktop => UpdateAction::DesktopApp,
            other => UpdateAction::PackageManager(other.upgrade_hint()),
        }
    }

    /// How to move a package install to the edge channel (`update --beta`
    /// on a package install explains this and changes nothing). None where
    /// the source has no channel switch of its own.
    pub fn channel_switch_hint(&self) -> Option<&'static str> {
        match self {
            InstallSource::Apt => Some(
                "Edge builds come from the repository's edge suite. Change `Suites: stable` to \
                 `Suites: edge` in /etc/apt/sources.list.d/tunlion.sources, then run \
                 sudo apt update && sudo apt install tunlion",
            ),
            InstallSource::Rpm => Some(
                "Edge builds come from the tunlion-edge repository. Set enabled=0 under [tunlion] and \
                 enabled=1 under [tunlion-edge] in /etc/yum.repos.d/tunlion.repo, then run \
                 sudo dnf distro-sync tunlion",
            ),
            _ => None,
        }
    }
}

/// The release channel a receipt pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    /// cli-v* releases.
    Stable,
    /// Builds from main.
    Edge,
}

impl Channel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Edge => "edge",
        }
    }
}

/// The `source` values an install receipt may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiptSource {
    Apt,
    Rpm,
    Aur,
    Desktop,
    InstallSh,
    Brew,
    Winget,
    Scoop,
}

impl From<ReceiptSource> for InstallSource {
    fn from(s: ReceiptSource) -> Self {
        match s {
            ReceiptSource::Apt => InstallSource::Apt,
            ReceiptSource::Rpm => InstallSource::Rpm,
            ReceiptSource::Aur => InstallSource::Aur,
            ReceiptSource::Desktop => InstallSource::Desktop,
            ReceiptSource::InstallSh => InstallSource::InstallSh,
            ReceiptSource::Brew => InstallSource::Homebrew,
            ReceiptSource::Winget => InstallSource::Winget,
            ReceiptSource::Scoop => InstallSource::Scoop,
        }
    }
}

/// `install.json`, written by whatever installed this copy:
///
/// ```json
/// {"source":"apt","channel":"stable","pkg":"tunlion"}
/// ```
///
/// The .deb and .rpm ship it at /usr/share/tunlion/install.json; the
/// installer scripts write it with `bin` set to the absolute path of the
/// binary they installed. `bin` is optional, and when present a receipt
/// that names a different executable is ignored. Unknown fields are ignored
/// so the format can grow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReceipt {
    pub source: ReceiptSource,
    pub channel: Channel,
    pub pkg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin: Option<String>,
}

pub const RECEIPT_FILE: &str = "install.json";

impl InstallReceipt {
    pub fn parse(text: &str) -> Option<Self> {
        serde_json::from_str(text).ok()
    }

    /// Whether this receipt may describe `exe` (already canonical).
    fn describes(&self, exe: &Path) -> bool {
        match &self.bin {
            None => true,
            Some(b) => {
                let b = Path::new(b);
                b == exe || b.canonicalize().is_ok_and(|c| c == exe)
            }
        }
    }
}

/// Which step of the detection order answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedBy {
    /// A receipt at this path.
    Receipt(PathBuf),
    /// The package database of this tool (`dpkg`, `rpm`, `pacman`).
    PackageDb(&'static str),
    /// The executable's path matched a known package manager layout.
    PathPattern,
    /// Nothing matched.
    Default,
}

impl DetectedBy {
    pub fn as_str(&self) -> &'static str {
        match self {
            DetectedBy::Receipt(_) => "receipt",
            DetectedBy::PackageDb(_) => "package-db",
            DetectedBy::PathPattern => "path",
            DetectedBy::Default => "default",
        }
    }
}

/// The full answer: source, the channel when a receipt pinned one, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub exe: Option<PathBuf>,
    pub source: InstallSource,
    pub channel: Option<Channel>,
    pub by: DetectedBy,
}

/// The package databases asked in step 3, in order.
const PACKAGE_DBS: [(&str, &[&str], InstallSource); 3] = [
    ("dpkg-query", &["-S"], InstallSource::Apt),
    ("rpm", &["-qf"], InstallSource::Rpm),
    ("pacman", &["-Qo"], InstallSource::Aur),
];

impl Detection {
    pub fn detect() -> Self {
        let exe = match std::env::current_exe() {
            Ok(p) => p.canonicalize().unwrap_or(p),
            Err(_) => {
                return Detection {
                    exe: None,
                    source: InstallSource::SelfInstalled,
                    channel: None,
                    by: DetectedBy::Default,
                };
            }
        };
        let read = |p: &Path| std::fs::read_to_string(p).ok();
        Self::resolve(&exe, &fixed_receipt_paths(), &read, &package_db_owns)
    }

    /// The detection order over injected lookups, so tests decide what each
    /// receipt path holds and which package database claims the file.
    pub(crate) fn resolve(
        exe: &Path,
        fixed: &[PathBuf],
        read: &dyn Fn(&Path) -> Option<String>,
        owns: &dyn Fn(&str, &[&str], &Path) -> bool,
    ) -> Self {
        let found = |source: InstallSource, channel, by| Detection {
            exe: Some(exe.to_path_buf()),
            source,
            channel,
            by,
        };
        // 1 and 2: receipts, relative ones first.
        let relative = relative_receipt_paths(exe);
        let bundle = app_bundle_receipt_path(exe);
        let candidates = relative
            .iter()
            .map(|p| (p, false))
            .chain(bundle.iter().map(|p| (p, true)))
            .chain(fixed.iter().map(|p| (p, true)));
        for (path, needs_bin) in candidates {
            let Some(r) = read(path).as_deref().and_then(InstallReceipt::parse) else {
                continue;
            };
            if needs_bin && r.bin.is_none() {
                continue;
            }
            if !r.describes(exe) {
                continue;
            }
            return found(r.source.into(), Some(r.channel), DetectedBy::Receipt(path.clone()));
        }
        // 3: package ownership.
        for (tool, args, source) in PACKAGE_DBS {
            if owns(tool, args, exe) {
                return found(source, None, DetectedBy::PackageDb(tool));
            }
        }
        // 4: path patterns.
        match InstallSource::classify(exe) {
            InstallSource::SelfInstalled => found(InstallSource::SelfInstalled, None, DetectedBy::Default),
            s => found(s, None, DetectedBy::PathPattern),
        }
    }
}

/// `<exe dir>/install.json` and `<exe dir>/../share/tunlion/install.json`.
pub(crate) fn relative_receipt_paths(exe: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = exe.parent() {
        out.push(dir.join(RECEIPT_FILE));
        if let Some(prefix) = dir.parent() {
            out.push(prefix.join("share").join("tunlion").join(RECEIPT_FILE));
        }
    }
    out
}

/// Inside a macOS app bundle (`X.app/Contents/MacOS/tunlion`), the receipt
/// lives in `X.app/Contents/Resources/install.json`: codesign refuses unsigned
/// files in `Contents/MacOS`, so it cannot sit beside the binary. Accepted
/// only with a `bin` that names this executable. None outside a bundle.
pub(crate) fn app_bundle_receipt_path(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    if macos.file_name()? != "MacOS" || contents.file_name()? != "Contents" {
        return None;
    }
    Some(contents.join("Resources").join(RECEIPT_FILE))
}

/// The per-user receipt the installer scripts write when the binary went to
/// a custom directory: `$XDG_DATA_HOME/tunlion/install.json`, else
/// `~/.local/share/tunlion/install.json`. Accepted only with a matching `bin`.
fn fixed_receipt_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(x) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        out.push(PathBuf::from(x).join("tunlion").join(RECEIPT_FILE));
    }
    if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(h).join(".local").join("share").join("tunlion").join(RECEIPT_FILE);
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// The first executable named `tool` on PATH.
fn on_path(tool: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(tool))
        .find(|p| p.is_file())
}

/// Does `tool args exe` exit 0 within the timeout? A missing tool, a spawn
/// failure, a non-zero exit and a timeout all answer no.
fn package_db_owns(tool: &str, args: &[&str], exe: &Path) -> bool {
    if cfg!(windows) {
        return false;
    }
    let Some(prog) = on_path(tool) else {
        return false;
    };
    let child = super::command(prog)
        .args(args)
        .arg(exe)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return false;
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn run(
        exe: &str,
        fixed: &[&str],
        files: &[(&str, &str)],
        owner: Option<&'static str>,
    ) -> Detection {
        let files: HashMap<PathBuf, String> =
            files.iter().map(|(p, t)| (PathBuf::from(p), t.to_string())).collect();
        let fixed: Vec<PathBuf> = fixed.iter().map(PathBuf::from).collect();
        let read = move |p: &Path| files.get(p).cloned();
        let owns = move |tool: &str, _: &[&str], _: &Path| owner == Some(tool);
        Detection::resolve(Path::new(exe), &fixed, &read, &owns)
    }

    fn receipt(source: &str, channel: &str) -> String {
        format!(r#"{{"source":"{source}","channel":"{channel}","pkg":"tunlion"}}"#)
    }

    #[test]
    fn each_receipt_source_maps_to_its_install_source() {
        for (name, want) in [
            ("apt", InstallSource::Apt),
            ("rpm", InstallSource::Rpm),
            ("aur", InstallSource::Aur),
            ("desktop", InstallSource::Desktop),
            ("install-sh", InstallSource::InstallSh),
            ("brew", InstallSource::Homebrew),
            ("winget", InstallSource::Winget),
            ("scoop", InstallSource::Scoop),
        ] {
            for channel in ["stable", "edge"] {
                let d = run(
                    "/usr/bin/tunlion",
                    &[],
                    &[("/usr/share/tunlion/install.json", &receipt(name, channel))],
                    None,
                );
                assert_eq!(d.source, want, "{name}");
                assert_eq!(d.channel.map(|c| c.as_str()), Some(channel), "{name}");
                assert_eq!(d.by, DetectedBy::Receipt("/usr/share/tunlion/install.json".into()));
                // The receipt value round-trips through the machine name,
                // except brew, whose InstallSource name predates receipts.
                if name != "brew" {
                    assert_eq!(want.as_str(), name);
                }
            }
        }
    }

    #[test]
    fn action_per_source() {
        use InstallSource::*;
        for s in [Apt, Rpm, Aur, Homebrew, Winget, Scoop, Cargo] {
            match s.update_action() {
                UpdateAction::PackageManager(cmd) => assert!(!cmd.is_empty(), "{s:?}"),
                other => panic!("{s:?} must never write its own file, got {other:?}"),
            }
        }
        assert_eq!(Desktop.update_action(), UpdateAction::DesktopApp);
        assert_eq!(InstallSh.update_action(), UpdateAction::SelfUpdate);
        assert_eq!(SelfInstalled.update_action(), UpdateAction::SelfUpdate);
        assert_eq!(
            Apt.upgrade_hint(),
            "sudo apt update && sudo apt install --only-upgrade tunlion"
        );
        assert_eq!(Rpm.upgrade_hint(), "sudo dnf upgrade tunlion");
        assert_eq!(Aur.upgrade_hint(), "yay -S tunlion-bin");
        assert!(Apt.channel_switch_hint().is_some());
        assert!(Rpm.channel_switch_hint().is_some());
        assert!(InstallSh.channel_switch_hint().is_none());
    }

    #[test]
    fn a_receipt_beside_the_binary_wins_over_the_share_dir() {
        let d = run(
            "/opt/t/bin/tunlion",
            &[],
            &[
                ("/opt/t/bin/install.json", &receipt("install-sh", "stable")),
                ("/opt/t/share/tunlion/install.json", &receipt("apt", "stable")),
            ],
            Some("dpkg-query"),
        );
        assert_eq!(d.source, InstallSource::InstallSh);
    }

    #[test]
    fn a_receipt_beats_package_ownership_and_path_patterns() {
        let d = run(
            "/home/linuxbrew/.linuxbrew/bin/tunlion",
            &[],
            &[("/home/linuxbrew/.linuxbrew/share/tunlion/install.json", &receipt("desktop", "edge"))],
            Some("dpkg-query"),
        );
        assert_eq!(d.source, InstallSource::Desktop);
        assert_eq!(d.channel, Some(Channel::Edge));
    }

    #[test]
    fn a_receipt_naming_another_binary_is_ignored() {
        let other = r#"{"source":"apt","channel":"stable","pkg":"tunlion","bin":"/usr/bin/tunlion"}"#;
        let d = run(
            "/home/u/.local/bin/tunlion",
            &[],
            &[("/home/u/.local/share/tunlion/install.json", other)],
            None,
        );
        assert_eq!(d.source, InstallSource::SelfInstalled);
        assert_eq!(d.by, DetectedBy::Default);
    }

    #[test]
    fn a_fixed_location_receipt_needs_a_matching_bin() {
        let fixed = "/home/u/.local/share/tunlion/install.json";
        let no_bin = receipt("install-sh", "stable");
        let d = run("/opt/custom/tunlion", &[fixed], &[(fixed, &no_bin)], None);
        assert_eq!(d.source, InstallSource::SelfInstalled, "a bin-less fixed receipt describes nothing");
        let with_bin =
            r#"{"source":"install-sh","channel":"stable","pkg":"tunlion","bin":"/opt/custom/tunlion"}"#;
        let d = run("/opt/custom/tunlion", &[fixed], &[(fixed, with_bin)], None);
        assert_eq!(d.source, InstallSource::InstallSh);
        assert_eq!(d.by, DetectedBy::Receipt(fixed.into()));
    }

    #[test]
    fn garbage_and_unknown_sources_fall_through() {
        for bad in [
            "not json",
            r#"{"source":"apt"}"#,
            r#"{"source":"snap","channel":"stable","pkg":"tunlion"}"#,
            r#"{"source":"apt","channel":"nightly","pkg":"tunlion"}"#,
        ] {
            let d = run("/usr/bin/tunlion", &[], &[("/usr/share/tunlion/install.json", bad)], None);
            assert_eq!(d.source, InstallSource::SelfInstalled, "{bad}");
        }
        // Unknown extra fields are fine.
        let extra = r#"{"source":"rpm","channel":"edge","pkg":"tunlion","future":1}"#;
        let d = run("/usr/bin/tunlion", &[], &[("/usr/share/tunlion/install.json", extra)], None);
        assert_eq!(d.source, InstallSource::Rpm);
    }

    #[test]
    fn without_a_receipt_package_ownership_comes_before_path_patterns() {
        for (tool, want) in [
            ("dpkg-query", InstallSource::Apt),
            ("rpm", InstallSource::Rpm),
            ("pacman", InstallSource::Aur),
        ] {
            let d = run("/usr/bin/tunlion", &[], &[], Some(tool));
            assert_eq!(d.source, want, "{tool}");
            assert_eq!(d.channel, None);
            assert_eq!(d.by, DetectedBy::PackageDb(tool));
        }
        // A brew path that a package db also claims: the db wins.
        let d = run("/home/linuxbrew/.linuxbrew/bin/tunlion", &[], &[], Some("rpm"));
        assert_eq!(d.source, InstallSource::Rpm);
        // No db claim: the path pattern answers.
        let d = run("/home/linuxbrew/.linuxbrew/bin/tunlion", &[], &[], None);
        assert_eq!(d.source, InstallSource::Homebrew);
        assert_eq!(d.by, DetectedBy::PathPattern);
        // Nothing at all: self-installed, last.
        let d = run("/usr/local/bin/tunlion", &[], &[], None);
        assert_eq!(d.source, InstallSource::SelfInstalled);
        assert_eq!(d.by, DetectedBy::Default);
    }

    const APP: &str = "/Applications/Tunlion.app/Contents/MacOS/tunlion";
    const APP_RECEIPT: &str = "/Applications/Tunlion.app/Contents/Resources/install.json";

    fn desktop_receipt(bin: Option<&str>) -> String {
        match bin {
            Some(b) => format!(r#"{{"source":"desktop","channel":"stable","pkg":"tunlion","bin":"{b}"}}"#),
            None => r#"{"source":"desktop","channel":"stable","pkg":"tunlion"}"#.to_string(),
        }
    }

    #[test]
    fn a_macos_app_bundle_keeps_its_receipt_in_resources() {
        assert_eq!(app_bundle_receipt_path(Path::new(APP)), Some(PathBuf::from(APP_RECEIPT)));
        // Only inside a bundle's Contents/MacOS.
        assert_eq!(app_bundle_receipt_path(Path::new("/usr/local/bin/tunlion")), None);
        assert_eq!(app_bundle_receipt_path(Path::new("/x/MacOS/tunlion")), None);
        assert_eq!(app_bundle_receipt_path(Path::new("/x/Contents/bin/tunlion")), None);

        let d = run(APP, &[], &[(APP_RECEIPT, &desktop_receipt(Some(APP)))], None);
        assert_eq!(d.source, InstallSource::Desktop);
        assert_eq!(d.by, DetectedBy::Receipt(APP_RECEIPT.into()));
    }

    #[test]
    fn a_bundle_receipt_must_name_this_binary() {
        // Another binary named, or none at all: not trusted.
        let other = desktop_receipt(Some("/Applications/Other.app/Contents/MacOS/tunlion"));
        let d = run(APP, &[], &[(APP_RECEIPT, &other)], None);
        assert_eq!(d.source, InstallSource::SelfInstalled);
        let d = run(APP, &[], &[(APP_RECEIPT, &desktop_receipt(None))], None);
        assert_eq!(d.source, InstallSource::SelfInstalled);
    }

    /// Beside the binary, then the share dir, then the bundle's Resources,
    /// then the per-user receipt: the first that applies wins.
    #[test]
    fn the_lookup_order_puts_the_bundle_after_the_relative_receipts() {
        let beside = "/Applications/Tunlion.app/Contents/MacOS/install.json";
        let d = run(
            APP,
            &["/Users/u/.local/share/tunlion/install.json"],
            &[
                (beside, &receipt("install-sh", "edge")),
                (APP_RECEIPT, &desktop_receipt(Some(APP))),
                ("/Users/u/.local/share/tunlion/install.json", &desktop_receipt(Some(APP))),
            ],
            None,
        );
        assert_eq!(d.by, DetectedBy::Receipt(beside.into()));
        let d = run(
            APP,
            &["/Users/u/.local/share/tunlion/install.json"],
            &[
                (APP_RECEIPT, &desktop_receipt(Some(APP))),
                ("/Users/u/.local/share/tunlion/install.json", &receipt("install-sh", "edge").replace('}', &format!(r#","bin":"{APP}"}}"#))),
            ],
            None,
        );
        assert_eq!(d.by, DetectedBy::Receipt(APP_RECEIPT.into()));
        assert_eq!(d.source, InstallSource::Desktop);
    }

    #[test]
    fn relative_receipt_paths_follow_the_prefix() {
        assert_eq!(
            relative_receipt_paths(Path::new("/usr/bin/tunlion")),
            vec![PathBuf::from("/usr/bin/install.json"), PathBuf::from("/usr/share/tunlion/install.json")]
        );
        assert_eq!(
            relative_receipt_paths(Path::new("/home/u/.local/bin/tunlion"))[1],
            PathBuf::from("/home/u/.local/share/tunlion/install.json")
        );
    }

    #[test]
    fn the_receipt_format_is_the_documented_one() {
        let r = InstallReceipt {
            source: ReceiptSource::InstallSh,
            channel: Channel::Stable,
            pkg: "tunlion".into(),
            bin: None,
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"source":"install-sh","channel":"stable","pkg":"tunlion"}"#
        );
    }

    /// The real probe answers no, quickly, for a file no package owns and for
    /// a tool that does not exist.
    #[test]
    fn the_real_package_probe_says_no_for_a_stray_file() {
        let dir = std::env::temp_dir().join(format!("tl-pkgdb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("tunlion");
        std::fs::write(&f, b"x").unwrap();
        let t = std::time::Instant::now();
        for (tool, args, _) in PACKAGE_DBS {
            assert!(!package_db_owns(tool, args, &f), "{tool} claims a temp file");
        }
        assert!(!package_db_owns("no-such-tool-tunlion", &[], &f));
        assert!(t.elapsed() < Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
