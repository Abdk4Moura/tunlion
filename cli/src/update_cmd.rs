//! The `tunlion update` command.
//!
//! Checks the release API for a newer `cli-v*` tag (skipping prereleases unless
//! `--beta` or already on one), verifies the download, swaps the binary atomically
//! and re-grants what the platform needs. Moved as one unit, including the nested
//! `key` helper that computes its own paths.
//!
//! Four cfg attributes gate statements inside the body -- the Linux getcap probe
//! and re-grant, the Windows rename and the unix chmod. The daemon reload is
//! portable (ctl answers None where there is no control socket), and the old
//! daemon's argv and launchd job are read through platform/. No import needs a cfg gate: every crate-root item this uses (ctl,
//! daemon_alive, platform, release_target, sha256_hex, ui) is defined
//! unconditionally, and the unix permission call carries its own function-local
//! `use anyhow::{ Result, anyhow, bail };
use crate::REPO;
use crate::ctl;
use crate::daemon_alive;
use crate::platform;
use crate::platform::{Channel, DetectedBy, Detection, InstallSource, UpdateAction};
use crate::release_target;
use crate::sha256_hex;
use crate::ui;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use std::io::Read;
use std::time::Duration;

/// Whether the update must be refused because the build it would install
/// cannot read the state this one reads, with the sentence that says so.
/// Asked of the builds themselves, not of a version number: each runs `id`,
/// a look that passes through the state check every command takes
/// (`state_files::check_all`), and a new build that answers "no identity"
/// (exit 9) where this one answers is refused ([`update_refused`]). Nothing
/// is asked when this build cannot read the state either (the update may be
/// the fix) or the device is not set up. A build that cannot be run for the
/// question (no answer in time, a platform that will not start the staged
/// file) is not refused: the question is about state, not about running.
async fn new_build_refuses_state(current: &std::path::Path, new: &std::path::Path, new_ver: &str) -> Option<String> {
    let dir = crate::platform::Paths::config_dir();
    if !filament_peerloop::access_store::PersistentAccessStore::exists(&dir)
        || filament_peerloop::access_store::state_refusal(&dir, filament_peerloop::access_store::StateCheck::Verified).is_some()
    {
        return None;
    }
    let (now, next) = tokio::join!(id_exit(current), id_exit(new));
    update_refused(now, next).then(|| {
        format!(
            "not updating: tunlion {new_ver} cannot read the state on this device, which {} reads, so its daemon \
             would not start. Keep this build, or set the device up again first (`tunlion down`, `tunlion reset`, \
             then `tunlion setup` or `tunlion join <code>`) and update after.",
            env!("CARGO_PKG_VERSION")
        )
    })
}

/// How `bin id` exited, with stdin, stdout and stderr detached; None when it
/// could not be run or gave no answer in 30 s.
async fn id_exit(bin: &std::path::Path) -> Option<i32> {
    let mut c = crate::platform::tokio_command(bin);
    c.arg("id")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let status = tokio::time::timeout(Duration::from_secs(30), c.status()).await.ok()?.ok()?;
    status.code()
}

/// THE rule: refuse when this build's `id` succeeds and the new build's says
/// there is no identity it can read (exit 9). Any other pair (this build
/// failing too, the new one not run) is not the new build's fault. Pure.
pub(crate) fn update_refused(current_id: Option<i32>, new_id: Option<i32>) -> bool {
    current_id == Some(0) && new_id == Some(crate::exit_codes::ExitKind::NoIdentity.code())
}

pub(crate) async fn update_cmd(check_only: bool, beta: bool) -> Result<()> {
    // Who owns this file decides what `update` may do, and it is decided
    // before any network call: a package-manager install is never written
    // over, whatever the release API says.
    let found = platform::Detection::detect();
    let json = crate::exit_codes::json_mode();
    match found.source.update_action() {
        UpdateAction::SelfUpdate => {}
        action => {
            managed_install(&found, action, check_only, beta, json);
            return Ok(());
        }
    }
    // Channel coherence: an edge copy is offered edge builds only. Releases
    // are the stable channel, so a self-updating copy pinned to edge has
    // nothing `update` may fetch for it.
    if found.channel == Some(Channel::Edge) {
        let msg = "this copy follows the edge channel, and `tunlion update` only fetches \
                   stable releases; edge builds come from the apt and rpm repositories' edge \
                   suite";
        if json {
            ui::json_out(&check_json(&found, "none", None, None, None, Some(msg)));
        } else {
            ui::say(&format!("tunlion {} ({})", env!("CARGO_PKG_VERSION"), describe(&found)));
            ui::say(msg);
        }
        return Ok(());
    }

    if check_only && !json {
        ui::say(&format!("tunlion {} ({})", env!("CARGO_PKG_VERSION"), describe(&found)));
    }

    let client = filament_transport::http::client_builder()?
        .timeout(Duration::from_secs(60))
        .user_agent(format!("tunlion/{}", env!("CARGO_PKG_VERSION")))
        .build()?;

    // Latest cli-v* release via the API (releases/latest may point at a web
    // release tag, so filter explicitly). Prereleases are SKIPPED unless the
    // user opted in (--beta) or is already running a prerelease, a beta tag
    // must never be pushed onto stable users.
    let beta_ok = beta || env!("CARGO_PKG_VERSION").contains('-');
    let releases: Value = client
        .get(format!(
            "https://api.github.com/repos/{REPO}/releases?per_page=20"
        ))
        .send()
        .await?
        .json()
        .await?;
    // semver-aware: never "update" to an older or equal release (betas of
    // the next version outrank the previous release; -pre < its release;
    // beta.2 > beta.1, the prerelease NUMBER counts, found live when
    // `--beta` kept offering beta.1 to beta.2).
    let key = |v: &str| crate::version_order::Version::lenient(v);
    // Pick the HIGHEST eligible version, not the first listed, the API's
    // order is not newest-tag-first (observed live: cli-v0.2.0 listed above
    // cli-v0.2.1-beta.1, which made --beta serve stable).
    let latest = releases
        .as_array()
        .and_then(|a| {
            a.iter()
                .filter(|r| {
                    r["tag_name"]
                        .as_str()
                        .is_some_and(|t| t.starts_with("cli-v"))
                        && (beta_ok || !r["prerelease"].as_bool().unwrap_or(false))
                })
                .max_by_key(|r| {
                    key(r["tag_name"]
                        .as_str()
                        .unwrap_or_default()
                        .trim_start_matches("cli-v"))
                })
        })
        .ok_or_else(|| anyhow!("no CLI release found"))?;
    let tag = latest["tag_name"].as_str().unwrap_or_default().to_string();
    let latest_ver = tag.trim_start_matches("cli-v").to_string();
    let current = env!("CARGO_PKG_VERSION");
    let available = key(&latest_ver) > key(current);
    if json {
        // Only `update --check` takes --json (dispatch gating).
        ui::json_out(&check_json(&found, "self-update", None, Some(&latest_ver), Some(available), None));
        return Ok(());
    }
    if !available {
        println!("tunlion {current} is already the latest (released: {latest_ver})");
        return Ok(());
    }
    println!("update available: {current} -> {latest_ver}");
    if check_only {
        return Ok(());
    }

    let target = release_target()
        .ok_or_else(|| anyhow!("no prebuilt binary for this platform; build from source"))?;
    let (asset, inner) = if cfg!(windows) {
        (format!("tunlion-{target}.zip"), "tunlion.exe")
    } else {
        (format!("tunlion-{target}.tar.gz"), "tunlion")
    };
    let base = format!("https://github.com/{REPO}/releases/download/{tag}");

    ui::say(&format!("downloading {asset} ..."));
    let bytes = client
        .get(format!("{base}/{asset}"))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let sums = client
        .get(format!("{base}/SHA256SUMS"))
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let got = sha256_hex(&bytes);
    let expected = sums
        .lines()
        .find(|l| l.contains(&asset))
        .and_then(|l| l.split_whitespace().next())
        .ok_or_else(|| anyhow!("{asset} missing from SHA256SUMS"))?;
    if got != expected {
        bail!("checksum mismatch for {asset}: got {got}, expected {expected}");
    }
    ui::say("checksum ok");

    // Unpack the binary, and the helpers the archive also carries (the Touch
    // ID helper on macOS, the security key helper on macOS and Linux), so
    // `tunlion update` keeps them working instead of leaving the old helper
    // (or none) beside a new CLI that pins the new one.
    let mut new_helpers: Vec<(&'static str, Vec<u8>)> = Vec::new();
    let new_bin: Vec<u8> = if asset.ends_with(".tar.gz") {
        let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(&bytes[..]));
        let mut ar = tar::Archive::new(gz);
        let mut out = None;
        for entry in ar.entries()? {
            let mut e = entry?;
            let name = e.path()?.file_name().and_then(|n| n.to_str()).map(str::to_string);
            let is_bin = name.as_deref() == Some(inner);
            let helper = crate::platform::HELPER_NAMES.iter().find(|h| name.as_deref() == Some(**h)).copied();
            if is_bin {
                let mut v = Vec::new();
                e.read_to_end(&mut v)?;
                out = Some(v);
            }
            if let Some(h) = helper {
                let mut v = Vec::new();
                e.read_to_end(&mut v)?;
                new_helpers.push((h, v));
            }
        }
        out.ok_or_else(|| anyhow!("{inner} not found in archive"))?
    } else {
        // Windows: unpack the .zip archive. Use the zip crate for a pure-Rust
        // reader (no system dependency on tar/powershell).
        use std::io::Read;
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&bytes))
            .map_err(|e| anyhow!("zip reader: {e}"))?;
        let mut found = None;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| anyhow!("zip entry {i}: {e}"))?;
            let name = entry.name().map_err(|e| anyhow!("zip entry {i} name: {e}"))?;
            if name.ends_with(inner) {
                let mut v = Vec::new();
                entry.read_to_end(&mut v)?;
                found = Some(v);
                break;
            }
        }
        found.ok_or_else(|| anyhow!("{inner} not found in zip archive"))?
    };

    // Which daemon runs the CURRENT binary, asked before the swap: afterwards
    // the running daemon's image is the renamed `.old` (Windows) or an
    // unlinked inode (unix), and the question gets harder to answer.
    let old_daemon = daemon_alive().map(OldDaemon::probe);

    // Atomic replace: write staging file next to current exe, then swap.
    let me = std::env::current_exe()?;
    let staging = me.with_extension("update-staging");
    std::fs::write(&staging, &new_bin)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))?;
    }
    // The new build must read the state this one reads, or the daemon it
    // restarts refuses to start and a headless device is locked out.
    if let Some(why) = new_build_refuses_state(&me, &staging, &latest_ver).await {
        let _ = std::fs::remove_file(&staging);
        return Err(crate::exit_codes::err(crate::exit_codes::ExitKind::Other, why));
    }
    // Preserve any CAP_NET_ADMIN grant across the update (Linux only).
    #[cfg(target_os = "linux")]
    let had_cap = crate::platform::command("getcap")
        .arg(&me)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("cap_net_admin"))
        .unwrap_or(false);
    // On Unix, rename over the running binary (the kernel keeps the old inode
    // alive for the running process). On Windows, rename the running exe out of
    // the way first (MoveFile on the same volume succeeds even on an in-use .exe),
    // then put the new binary in place. The .old file is cleaned up on next update.
    #[cfg(windows)]
    {
        let old = me.with_extension("old");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(&me, &old)
            .with_context(|| format!("renaming {} -> {}", me.display(), old.display()))?;
        std::fs::rename(&staging, &me)
            .with_context(|| format!("installing new {}", me.display()))?;
    }
    #[cfg(unix)]
    std::fs::rename(&staging, &me).with_context(|| format!("replacing {}", me.display()))?;
    println!("updated to {latest_ver} -> {}", me.display());
    crate::platform::install_updated_helpers(&me, new_helpers);
    crate::platform::network_helper_after_update();
    #[cfg(target_os = "linux")]
    if had_cap {
        // Re-grant: directly if root, else via sudo (interactive on a TTY). If it
        // can't, tell the user the one command so L3 isn't silently broken.
        let is_root = unsafe { libc::geteuid() } == 0;
        let ok = if is_root {
            crate::platform::command("setcap")
                .args(["cap_net_admin+eip"])
                .arg(&me)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            crate::platform::command("sudo")
                .args(["setcap", "cap_net_admin+eip"])
                .arg(&me)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        if ok {
            println!("re-applied CAP_NET_ADMIN (L3 overlay)");
        } else {
            println!(
                "note: re-grant L3's capability:\n    sudo setcap cap_net_admin+eip {}",
                me.display()
            );
        }
    }
    // Earlier versions granted this user write on /etc/hosts for device
    // names, which no longer live there: take that grant back.
    if let Some(line) = crate::platform::remove_old_hosts_grant() {
        ui::say(&line);
    }
    // Reload a running daemon onto the new binary with no manual restart. A
    // supervised daemon (systemd) takes the graceful SIGTERM path - which cleanly
    // closes the QUIC links so peers re-establish and L3 recovers - and its
    // supervisor restarts it with fresh ambient caps: no sudo. Otherwise the
    // daemon goes on running the OLD binary, and the user is told so with the
    // exact command for how it runs: its service manager's restart, or `down`
    // and `up --detach` with the flags it was started with. Windows has no
    // control socket, so it always takes the second path.
    let answer = ctl::try_reload().await;
    let reloading = matches!(&answer, ctl::DaemonReply::Answered(v) if v["reloading"].as_bool() == Some(true));
    // A daemon is there unless nothing serves the socket: one that declined,
    // refused or went silent still runs the previous binary, and the advice
    // below says to restart it.
    let daemon_there = !matches!(answer, ctl::DaemonReply::NoAnswer(ctl::NoAnswer::NotRunning));
    if reloading {
        println!("reloading the daemon onto the new binary (graceful restart, no sudo)");
    } else if let Some(advice) = restart_advice(old_daemon.as_ref(), daemon_there, &latest_ver) {
        println!("{advice}");
    }
    Ok(())
}

/// What restarts the daemon when it exits. The advice differs: under a service
/// manager, `tunlion down` then `up --detach` would leave the unit stopped and
/// start a second, unsupervised daemon beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Supervisor {
    SystemdSystem,
    SystemdUser,
    /// A launchd job, by its service target (`gui/501/autumated.tunlion`).
    Launchd(String),
    None,
}

impl Supervisor {
    /// The word `status --json` carries: "systemd", "systemd-user", "launchd" or null.
    pub(crate) fn word(&self) -> Option<&'static str> {
        match self {
            Supervisor::SystemdSystem => Some("systemd"),
            Supervisor::SystemdUser => Some("systemd-user"),
            Supervisor::Launchd(_) => Some("launchd"),
            Supervisor::None => None,
        }
    }
}

/// The daemon that was running the binary `update` just replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OldDaemon {
    pub(crate) pid: u32,
    pub(crate) supervisor: Supervisor,
    /// The flags after `up` it was started with, where the platform lets us
    /// read another process's command line (Linux). None elsewhere.
    pub(crate) up_flags: Option<Vec<String>>,
}

impl OldDaemon {
    fn probe(pid: u32) -> Self {
        OldDaemon {
            pid,
            supervisor: supervisor_of(pid),
            up_flags: platform::process_argv(pid).and_then(|argv| up_flags_from_argv(&argv)),
        }
    }
}

pub(crate) fn supervisor_of(pid: u32) -> Supervisor {
    match crate::service_manager_for_pid(pid) {
        Some(crate::ServiceManager::SystemdSystem) => return Supervisor::SystemdSystem,
        Some(crate::ServiceManager::SystemdUser) => return Supervisor::SystemdUser,
        None => {}
    }
    if let Some(target) = platform::launchd_target_running(pid) {
        return Supervisor::Launchd(target);
    }
    Supervisor::None
}

/// The flags a daemon was started with, from its full argv (`tunlion up
/// --shell-user=robin` gives `--shell-user=robin`). None
/// when the argv is not an `up` (its first word after the program is not
/// `up`). `--detach` is dropped: the restart adds it.
pub(crate) fn up_flags_from_argv(argv: &[String]) -> Option<Vec<String>> {
    let at = argv.iter().skip(1).position(|a| !a.starts_with('-'))? + 1;
    if argv[at] != "up" {
        return None;
    }
    Some(
        argv[at + 1..]
            .iter()
            .filter(|a| a.as_str() != "--detach")
            .cloned()
            .collect(),
    )
}

/// What `update` prints about a daemon left on the old binary, or None when
/// no daemon is running. `answered` is whether a daemon answered the reload
/// request (unix), which proves one runs even when `old` could not name it.
pub(crate) fn restart_advice(old: Option<&OldDaemon>, answered: bool, new_ver: &str) -> Option<String> {
    if old.is_none() && !answered {
        return None;
    }
    let who = match old {
        Some(d) => format!("the daemon (pid {})", d.pid),
        None => "the daemon".to_string(),
    };
    let mut out = format!("{who} is still running the previous binary. Restart it to run {new_ver}:");
    out.push_str(&restart_commands(old));
    Some(out)
}

/// The argv that restarts a daemon its supervisor owns, or None when no
/// manager owns it (down, then up, is the restart).
pub(crate) fn manager_restart_args(supervisor: &Supervisor) -> Option<Vec<String>> {
    let words = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    Some(match supervisor {
        Supervisor::SystemdSystem => words(&["sudo", "systemctl", "restart", crate::platform::SYSTEMD_UNIT]),
        Supervisor::SystemdUser => words(&["systemctl", "--user", "restart", crate::platform::SYSTEMD_UNIT]),
        Supervisor::Launchd(target) => {
            let mut v = Vec::new();
            if target.starts_with("system/") {
                v.push("sudo".to_string());
            }
            v.extend(words(&["launchctl", "kickstart", "-k"]));
            v.push(target.clone());
            v
        }
        Supervisor::None => return None,
    })
}

/// The command that restarts a daemon its supervisor owns, or None when no
/// manager owns it (down, then up, is the restart).
fn manager_command(supervisor: &Supervisor) -> Option<String> {
    manager_restart_args(supervisor).map(|a| a.join(" "))
}

/// `tunlion up --detach` with the flags the daemon was started with, quoting a
/// value that needs it. Built word by word: a `{}` after "up" reads to the
/// printed-hint scanner as a positional `up` does not take.
fn up_command(flags: Option<&[String]>) -> String {
    let mut up = String::from("tunlion up --detach");
    for f in flags.into_iter().flatten() {
        up.push(' ');
        if f.chars().any(char::is_whitespace) {
            up.push_str(&format!("'{f}'"));
        } else {
            up.push_str(f);
        }
    }
    up
}

/// The indented command lines that restart the daemon `old` describes (the
/// shape [`restart_advice`] prints), each line starting with a newline.
fn restart_commands(old: Option<&OldDaemon>) -> String {
    let supervisor = old.map(|d| d.supervisor.clone()).unwrap_or(Supervisor::None);
    if let Some(cmd) = manager_command(&supervisor) {
        return format!("\n    {cmd}");
    }
    let flags = old.and_then(|d| d.up_flags.as_deref());
    let mut out = format!("\n    tunlion down --yes\n    {}", up_command(flags));
    if flags.is_none() {
        out.push_str("\n  (add the `up` flags it was started with, such as --userspace)");
    }
    out
}

/// How to restart the daemon, as one line a message can end with. THE
/// restart advice: a supervised daemon gets its manager's command (down then up
/// would start a second, unsupervised daemon beside the unit); any other gets
/// down then up with `flags`, the flags the restarted daemon should run with
/// (None keeps the ones it has: unknown here, so the advice says to add them).
pub(crate) fn restart_line_for(supervisor: &Supervisor, flags: Option<&[String]>) -> String {
    match manager_command(supervisor) {
        Some(cmd) => match flags {
            // The unit keeps the flags it was installed with.
            Some(f) if !f.is_empty() => {
                format!("{cmd} (the service keeps its own flags; to change them, install it again with them)")
            }
            _ => cmd,
        },
        None => format!("tunlion down --yes && {}", up_command(flags)),
    }
}

/// [`restart_line_for`] for the daemon running now (none running: the plain
/// down then up, which is then just up). `flags` as there.
pub(crate) fn restart_line(flags: Option<&[String]>) -> String {
    let supervisor = daemon_alive().map(supervisor_of).unwrap_or(Supervisor::None);
    restart_line_for(&supervisor, flags)
}

/// One line on how this copy was installed: `installed by apt, channel
/// stable, from /usr/share/tunlion/install.json`.
fn describe(found: &Detection) -> String {
    let channel = found.channel.map(|c| c.as_str()).unwrap_or("unknown");
    let how = match &found.by {
        DetectedBy::Receipt(p) => format!("from {}", p.display()),
        DetectedBy::PackageDb(tool) => format!("{tool} owns {}", exe_str(found)),
        DetectedBy::PathPattern => format!("by its path {}", exe_str(found)),
        DetectedBy::Default => format!("no install receipt for {}", exe_str(found)),
    };
    let source = match found.source {
        InstallSource::SelfInstalled => "installed manually".to_string(),
        s => format!("installed by {}", s.as_str()),
    };
    format!("{source}, channel {channel}, {how}")
}

fn exe_str(found: &Detection) -> String {
    found
        .exe
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "this binary".to_string())
}

/// The `update --check --json` document.
fn check_json(
    found: &Detection,
    action: &str,
    command: Option<&str>,
    latest: Option<&str>,
    update_available: Option<bool>,
    note: Option<&str>,
) -> Value {
    let receipt = match &found.by {
        DetectedBy::Receipt(p) => Value::from(p.display().to_string()),
        _ => Value::Null,
    };
    let package_db = match &found.by {
        DetectedBy::PackageDb(tool) => Value::from(*tool),
        _ => Value::Null,
    };
    serde_json::json!({
        "ok": true,
        "verb": "update",
        "current": env!("CARGO_PKG_VERSION"),
        "exe": found.exe.as_ref().map(|p| p.display().to_string()),
        "source": found.source.as_str(),
        "channel": found.channel.map(|c| c.as_str()),
        "detected_by": found.by.as_str(),
        "receipt": receipt,
        "package_db": package_db,
        "action": action,
        "command": command,
        "latest": latest,
        "update_available": update_available,
        "note": note,
    })
}

/// `update` on a copy something else owns: say who, print its command, and
/// never touch the file. A package install's version is the package
/// manager's to answer, so no release lookup happens here (and an edge
/// package is never offered a stable release).
fn managed_install(found: &Detection, action: UpdateAction, check_only: bool, beta: bool, json: bool) {
    let source = found.source;
    let (action_name, command) = match action {
        UpdateAction::PackageManager(cmd) => ("package-manager", Some(cmd)),
        UpdateAction::DesktopApp => ("desktop-app", None),
        UpdateAction::SelfUpdate => unreachable!("self-update is not a managed install"),
    };
    let beta_note = beta.then(|| match source.channel_switch_hint() {
        Some(h) => format!("--beta changes nothing here, because {} manages this copy. {h}", source.as_str()),
        None => format!("--beta changes nothing here, because {} manages this copy", source.as_str()),
    });
    if json {
        ui::json_out(&check_json(found, action_name, command, None, None, beta_note.as_deref()));
        return;
    }
    ui::say(&format!("tunlion {} ({})", env!("CARGO_PKG_VERSION"), describe(found)));
    match command {
        Some(cmd) => ui::say(&format!(
            "{} manages this file, so `tunlion update` leaves it alone. Update with:\n    {cmd}",
            source.as_str()
        )),
        None => ui::say(
            "this copy is updated by the Tunlion desktop app, so `tunlion update` leaves it \
             alone. Use the desktop app's own updater.",
        ),
    }
    if let Some(note) = beta_note {
        ui::say(&note);
    }
    if check_only {
        return;
    }
    // The package upgrade replaces the file but not a daemon already running
    // it. Say how to restart one, without starting anything.
    let old = daemon_alive().map(OldDaemon::probe);
    if let Some(d) = old.as_ref() {
        ui::say(&format!(
            "after upgrading, restart the daemon (pid {}) so it runs the new binary:{}",
            d.pid,
            restart_commands(Some(d))
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An update to a build that cannot read this device's state is refused
    /// before the swap: its daemon would refuse to start, and a headless
    /// device would be locked out. Decided by what the two builds answer,
    /// and a build that cannot be asked is not refused.
    #[test]
    fn an_update_to_a_build_that_cannot_read_the_state_is_refused() {
        assert!(update_refused(Some(0), Some(9)));
        assert!(!update_refused(Some(0), Some(0)), "a build that reads it");
        assert!(!update_refused(Some(9), Some(9)), "this build cannot read it either: the update may be the fix");
        assert!(!update_refused(Some(0), None), "the new build could not be asked");
        assert!(!update_refused(Some(0), Some(6)), "an answer about something else");
        assert!(!update_refused(None, Some(9)));
    }

    /// The same question asked of real programs: a stand-in for the new build
    /// that answers `id` with exit 9 is refused, one that answers 0 is not,
    /// and the refusal is asked before anything is replaced (in the source).
    #[cfg(unix)]
    #[tokio::test]
    async fn the_builds_are_asked_by_running_them() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("tunlion-update-ask-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = |name: &str, code: i32| {
            let p = dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n[ \"$1\" = id ] || exit 2\nexit {code}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let reads = script("reads", 0);
        let cannot = script("cannot", 9);
        assert_eq!(id_exit(&reads).await, Some(0));
        assert_eq!(id_exit(&cannot).await, Some(9));
        assert_eq!(id_exit(&dir.join("missing")).await, None);
        assert!(update_refused(id_exit(&reads).await, id_exit(&cannot).await));
        let _ = std::fs::remove_dir_all(&dir);
        let src = tunlion_source_scan::source!("update_cmd.rs");
        let body = src.split("pub(crate) async fn update_cmd(").nth(1).unwrap();
        let asked = body.find("new_build_refuses_state(").expect("update asks the new build");
        let swapped = body.find("std::fs::rename(&staging, &me)").expect("the swap");
        assert!(asked < swapped, "the new build is asked after the swap");
    }

    fn daemon(supervisor: Supervisor, flags: Option<&[&str]>) -> OldDaemon {
        OldDaemon {
            pid: 4242,
            supervisor,
            up_flags: flags.map(|f| f.iter().map(|s| s.to_string()).collect()),
        }
    }

    /// Every `tunlion ...` line the advice prints must parse as typed.
    fn assert_lines_parse(advice: &str) {
        use clap::Parser;
        for line in advice.lines().map(str::trim).filter(|l| l.starts_with("tunlion ")) {
            let argv: Vec<String> = line
                .split_whitespace()
                .map(|w| w.trim_matches('\'').to_string())
                .collect();
            if let Err(e) = crate::Cli::try_parse_from(&argv) {
                panic!("printed `{line}` does not parse: {e}");
            }
        }
    }

    #[test]
    fn an_unsupervised_daemon_gets_down_then_up_with_its_own_flags() {
        let d = daemon(Supervisor::None, Some(&["--shell-user=robin"]));
        let a = restart_advice(Some(&d), false, "0.9.2").expect("a running daemon gets advice");
        assert!(a.contains("pid 4242"), "{a}");
        assert!(a.contains("previous binary"), "{a}");
        assert!(a.contains("0.9.2"), "{a}");
        assert!(a.contains("\n    tunlion down --yes\n"), "{a}");
        assert!(a.ends_with("\n    tunlion up --detach --shell-user=robin"), "{a}");
        assert!(!a.contains("systemctl"), "an unsupervised daemon has no unit: {a}");
        assert_lines_parse(&a);
    }

    #[test]
    fn unreadable_flags_say_to_add_them() {
        let d = daemon(Supervisor::None, None);
        let a = restart_advice(Some(&d), false, "0.9.2").unwrap();
        assert!(a.contains("\n    tunlion up --detach\n"), "{a}");
        assert!(a.contains("flags it was started with"), "{a}");
        assert_lines_parse(&a);
    }

    #[test]
    fn a_supervised_daemon_is_restarted_by_its_manager_not_by_down_and_up() {
        for (sup, want) in [
            (Supervisor::SystemdSystem, "    sudo systemctl restart tunlion"),
            (Supervisor::SystemdUser, "    systemctl --user restart tunlion"),
            (
                Supervisor::Launchd("gui/501/autumated.tunlion".into()),
                "    launchctl kickstart -k gui/501/autumated.tunlion",
            ),
            (
                Supervisor::Launchd("system/autumated.tunlion".into()),
                "    sudo launchctl kickstart -k system/autumated.tunlion",
            ),
        ] {
            let d = daemon(sup.clone(), Some(&["--shell"]));
            let a = restart_advice(Some(&d), true, "0.9.2").unwrap();
            assert!(a.ends_with(want), "{sup:?}: {a}");
            assert!(!a.contains("tunlion down"), "{sup:?}: down would stop the unit: {a}");
            assert!(!a.contains("tunlion up"), "{sup:?}: up would start a second daemon: {a}");
        }
    }

    #[test]
    fn no_daemon_no_advice_and_an_unnamed_one_still_gets_it() {
        assert_eq!(restart_advice(None, false, "0.9.2"), None);
        let a = restart_advice(None, true, "0.9.2").expect("a daemon answered the reload");
        assert!(a.starts_with("the daemon is still running"), "{a}");
        assert!(a.contains("tunlion down --yes"), "{a}");
    }

    #[test]
    fn up_flags_come_from_the_daemon_argv() {
        let argv = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            up_flags_from_argv(&argv(&["/root/.local/bin/tunlion", "up", "--shell-user=robin"])),
            Some(argv(&["--shell-user=robin"]))
        );
        assert_eq!(
            up_flags_from_argv(&argv(&["tunlion", "up", "--detach", "--userspace"])),
            Some(argv(&["--userspace"]))
        );
        assert_eq!(up_flags_from_argv(&argv(&["tunlion", "up"])), Some(vec![]));
        assert_eq!(up_flags_from_argv(&argv(&["tunlion", "send", "up"])), None, "a file named up");
        assert_eq!(
            up_flags_from_argv(&argv(&["tunlion", "--json", "up", "--shell"])),
            Some(argv(&["--shell"]))
        );
        assert_eq!(up_flags_from_argv(&argv(&["tunlion", "status"])), None);
        assert_eq!(up_flags_from_argv(&argv(&["up"])), None, "argv[0] is the program, never the verb");
    }

    fn detection(source: InstallSource, channel: Option<Channel>, by: DetectedBy) -> Detection {
        Detection { exe: Some("/usr/bin/tunlion".into()), source, channel, by }
    }

    #[test]
    fn check_json_names_the_source_channel_and_command() {
        let d = detection(
            InstallSource::Apt,
            Some(Channel::Stable),
            DetectedBy::Receipt("/usr/share/tunlion/install.json".into()),
        );
        let v = check_json(&d, "package-manager", Some(InstallSource::Apt.upgrade_hint()), None, None, None);
        assert_eq!(v["ok"], true);
        assert_eq!(v["verb"], "update");
        assert_eq!(v["source"], "apt");
        assert_eq!(v["channel"], "stable");
        assert_eq!(v["detected_by"], "receipt");
        assert_eq!(v["receipt"], "/usr/share/tunlion/install.json");
        assert_eq!(v["action"], "package-manager");
        assert_eq!(v["command"], "sudo apt update && sudo apt install --only-upgrade tunlion");
        assert!(v["latest"].is_null());

        let d = detection(InstallSource::Rpm, None, DetectedBy::PackageDb("rpm"));
        let v = check_json(&d, "package-manager", Some("sudo dnf upgrade tunlion"), None, None, None);
        assert!(v["channel"].is_null(), "no receipt, no channel claim");
        assert_eq!(v["package_db"], "rpm");
        assert!(v["receipt"].is_null());

        let d = detection(InstallSource::InstallSh, Some(Channel::Stable), DetectedBy::Receipt("/r".into()));
        let v = check_json(&d, "self-update", None, Some("9.9.9"), Some(true), None);
        assert_eq!(v["source"], "install-sh");
        assert_eq!(v["update_available"], true);
        assert_eq!(v["latest"], "9.9.9");
    }

    #[test]
    fn describe_says_who_installed_it_and_how_we_know() {
        let d = detection(
            InstallSource::Rpm,
            Some(Channel::Edge),
            DetectedBy::Receipt("/usr/share/tunlion/install.json".into()),
        );
        assert_eq!(
            describe(&d),
            "installed by rpm, channel edge, from /usr/share/tunlion/install.json"
        );
        let d = detection(InstallSource::Apt, None, DetectedBy::PackageDb("dpkg-query"));
        assert_eq!(describe(&d), "installed by apt, channel unknown, dpkg-query owns /usr/bin/tunlion");
        let d = detection(InstallSource::SelfInstalled, None, DetectedBy::Default);
        assert!(describe(&d).starts_with("installed manually"), "{}", describe(&d));
    }

    #[test]
    fn restart_commands_are_the_advice_lines() {
        let d = daemon(Supervisor::SystemdUser, Some(&["--shell"]));
        assert_eq!(restart_commands(Some(&d)), "\n    systemctl --user restart tunlion");
        let a = restart_advice(Some(&d), true, "0.9.2").unwrap();
        assert!(a.ends_with(&restart_commands(Some(&d))), "{a}");
    }

    #[test]
    fn launchd_print_names_the_running_pid() {
        let print = "gui/501/autumated.tunlion = {\n\tactive count = 1\n\tpath = /Users/me/Library/LaunchAgents/autumated.tunlion.plist\n\tstate = running\n\tpid = 812\n\tlast exit code = 0\n}\n";
        assert_eq!(platform::launchd_pid(print), Some(812));
        assert_eq!(platform::launchd_pid("gui/501/autumated.tunlion = {\n\tstate = waiting\n}\n"), None);
    }

    /// Under a supervisor, no restart message may tell the person to run
    /// `down` then `up`: that starts a second daemon beside the unit.
    #[test]
    fn a_supervised_daemon_is_never_told_to_down_then_up() {
        let flags = vec!["--shell".to_string()];
        for sup in [Supervisor::SystemdSystem, Supervisor::SystemdUser, Supervisor::Launchd("gui/501/x".into())] {
            for f in [None, Some(flags.as_slice())] {
                let line = restart_line_for(&sup, f);
                assert!(!line.contains("up --detach") && !line.contains("tunlion down"), "{sup:?}: {line}");
            }
        }
        let plain = restart_line_for(&Supervisor::None, Some(&flags));
        assert_eq!(plain, "tunlion down --yes && tunlion up --detach --shell");
    }
}
