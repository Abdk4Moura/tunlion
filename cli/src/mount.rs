use anyhow::{bail, Result};
use std::path::{Path, PathBuf};
use std::io::IsTerminal;

use crate::host_impl::CliHost;
use filament_peerloop::mount::store::{self as mount_store, MountEntry};

#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct MountProfile {
    name: String,
    mounts: Vec<ProfileMount>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct ProfileMount {
    peer: String,
    remote: String,
    local: String,
    read_only: bool,
    auto_restore: bool,
}

fn profiles_dir() -> PathBuf {
    crate::settings::config_dir().join("mount-profiles")
}

fn load_profile(name: &str) -> Result<MountProfile> {
    let path = profiles_dir().join(format!("{name}.json"));
    let data = std::fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&data)?)
}

fn save_profile(profile: &MountProfile) -> Result<()> {
    crate::platform::create_private_dir_all(&profiles_dir())?;
    let path = profiles_dir().join(format!("{}.json", profile.name));
    let data = serde_json::to_string_pretty(profile)?;
    // Atomic write: temp file + rename (prevents truncation on ENOSPC/crash)
    crate::platform::SecretFile::write_str(&path, &data)?;
    Ok(())
}

fn list_profiles() -> Result<Vec<String>> {
    let dir = profiles_dir();
    if !dir.exists() {
        return Ok(Vec::new());
    }
    Ok(std::fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().map(|x| x == "json").unwrap_or(false))
        .filter_map(|e| e.path().file_stem().map(|s| s.to_string_lossy().into_owned()))
        .collect())
}

fn delete_profile(name: &str) -> Result<()> {
    let path = profiles_dir().join(format!("{name}.json"));
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    Ok(())
}

fn check_mount_health(entry: &MountEntry) -> MountStatus {
    if !Path::new(&entry.local).exists() {
        return MountStatus::Missing;
    }
    if !mount_store::is_mount_alive(&CliHost, entry) {
        return MountStatus::Dead;
    }
    // Try to stat a file to check if mount is responsive.
    match std::fs::metadata(&entry.local) {
        Ok(_) => MountStatus::Healthy,
        Err(_) => MountStatus::Stale,
    }
}

#[derive(PartialEq)]
enum MountStatus {
    Healthy,
    Stale,
    Dead,
    Missing,
}

impl std::fmt::Display for MountStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MountStatus::Healthy => write!(f, "healthy"),
            MountStatus::Stale => write!(f, "stale (unresponsive)"),
            MountStatus::Dead => write!(f, "dead (process gone)"),
            MountStatus::Missing => write!(f, "missing (mount point gone)"),
        }
    }
}

/// Removes a mount-point directory we created if the mount never succeeds, so a
/// failed `tunlion mount` doesn't litter empty dirs (e.g. the peer has no sshd).
/// A failed mount leaves the dir empty, so `remove_dir` (empty-only) is safe: a
/// live/successful mount makes it non-empty and the removal simply no-ops. Only
/// dirs WE created are tracked, so a pre-existing dir is never touched.
struct MountPointGuard {
    path: String,
    active: bool,
}

impl MountPointGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
    fn cleanup_now(&mut self) {
        if self.active {
            let _ = std::fs::remove_dir(&self.path);
            self.active = false;
        }
    }
}

impl Drop for MountPointGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

pub async fn mount_cmd(
    server: &str,
    peer: &crate::device_names::DeviceAddr,
    remote: &str,
    local: Option<String>,
    read_only: bool,
    extra_opts: Option<String>,
    relay: bool,
    foreground: bool,
    auto_restore: bool,
) -> Result<()> {
    // For tilde paths, we need to resolve them on the remote side.
    // sshfs doesn't expand ~ when using ProxyCommand, so we'll use the
    // ssh:// syntax which handles path expansion properly.
    let remote_path = remote.to_string();
    
    let local_path = match local {
        Some(p) => p,
        None => {
            // For ~ paths, use the basename after ~/
            if remote_path.starts_with("~/") {
                remote_path[2..].to_string()
            } else {
                Path::new(&remote_path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| peer.address_form().to_string())
            }
        }
    };

    // Track the mount point so a failed mount (e.g. the peer has no sshd) doesn't
    // leave an empty dir behind. Only dirs WE create are tracked; disarmed on any
    // success path.
    let created = {
        let local_path = local_path.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
            if Path::new(&local_path).exists() {
                return Ok(false);
            }
            std::fs::create_dir_all(&local_path).map(|_| true)
        })
        .await??
    };
    let mut mp_guard = if created {
        crate::ui::say(&format!("created mount point: {local_path}"));
        Some(MountPointGuard { path: local_path.clone(), active: true })
    } else {
        None
    };

    // Try daemon first (daemon handles sshfs spawn + monitoring centrally).
    #[cfg(unix)]
    if !foreground && crate::ctl::daemon_present().await {
        let port: u16 = std::env::var("TUNLION_SSH_PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(22);
        match crate::ctl::try_mount(peer.address_form(), &remote_path, &local_path, read_only, auto_restore, port).await {
            crate::ctl::DaemonReply::Answered(_) => {
                if let Some(g) = mp_guard.as_mut() { g.disarm(); }
                crate::ui::say(&format!("mounted {peer}:{remote_path} at {local_path} (daemon-managed)", peer = peer.shown()));
                crate::ui::say(&format!("  check with: tunlion mount --check {local_path}"));
                crate::ui::say(&format!("  unmount with: tunlion mount --off {local_path}"));
                return Ok(());
            }
            // The daemon's no is the answer: a second, unmanaged sshfs would
            // only try what it refused.
            crate::ctl::DaemonReply::Refused(why) => {
                if let Some(g) = mp_guard.as_mut() { g.cleanup_now(); }
                bail!("could not mount {peer}:{remote_path}: the daemon refused: {why}", peer = peer.shown());
            }
            // Gone since the probe: the direct spawn below is the way.
            crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning) => {}
            // It runs and said nothing: it may still be mounting, so a second
            // sshfs is not started beside it.
            crate::ctl::DaemonReply::NoAnswer(why) => {
                bail!(
                    "could not mount {peer}:{remote_path}: {why}; check with: tunlion mount --check {local_path}",
                    peer = peer.shown()
                );
            }
        }
    }

    if crate::platform::command("which")
        .arg("sshfs")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        if let Some(g) = mp_guard.as_mut() { g.cleanup_now(); }
        crate::ui::problem(
            "sshfs not found",
            "sshfs is required for `tunlion mount` but is not installed.",
            &[
                "apt install sshfs          # Debian/Ubuntu".to_string(),
                "brew install sshfs         # macOS (via macFUSE)".to_string(),
                "pacman -S sshfs            # Arch".to_string(),
            ],
        );
        return Err(crate::exit_codes::exit_with(1));
    }

    // `mount` currently rides sshfs, so it needs a real sshd on the peer, unlike
    // `pty`. If bootstrap fails (typically "no sshd"), say so honestly and point
    // at the paths that work today. (Guard drops here and removes the empty dir.)
    let info = match crate::l2::ensure_peer_bootstrap(server, peer, relay).await {
        Ok(i) => i,
        Err(e) => {
            crate::ui::say(&format!(
                "  note: `tunlion mount` currently rides sshfs and needs an sshd on '{peer}'. \
                 A no-sshd mesh-native mount is in progress; for now run an sshd there, set \
                 TUNLION_SSH_PORT, or use `tunlion shell {}` for a shell.",
                crate::refusal::word(&peer.shown()),
                peer = peer.shown()
            ));
            return Err(e);
        }
    };
    let peer_name = crate::l3::strip_mesh_suffix(peer.address_form(), &crate::l3::mesh_names());

    // Build the sshfs command.
    let build_sshfs = |info: &crate::l2::PeerSshInfo, use_l3: bool| -> std::process::Command {
        let mut cmd = crate::platform::command("sshfs");
        for opt in crate::l2::NO_PROMPT_SSH_OPTS {
            cmd.arg("-o").arg(opt);
        }
        cmd.arg("-o").arg(format!("UserKnownHostsFile={}", info.known_hosts_path.display()));
        cmd.arg("-o").arg("GlobalKnownHostsFile=/dev/null");
        cmd.arg("-o").arg("StrictHostKeyChecking=accept-new");
        cmd.arg("-o").arg("ConnectTimeout=10");
        cmd.arg("-o").arg("ServerAliveInterval=15");
        cmd.arg("-o").arg("ServerAliveCountMax=4");

        if use_l3 {
            if let Some(dest) = crate::l2::l3_dest(info) {
                cmd.arg(format!("{dest}:{remote_path}"));
                return cmd;
            }
        }

        // L2 fallback.
        let exe = std::env::current_exe().unwrap();
        let proxy = crate::l2::ssh_proxy_command(&exe, server, relay, peer_name, info.rport);
        cmd.arg("-o").arg(proxy);
        let dest_token = format!("{}@{}", info.login, info.host);
        cmd.arg(format!("{dest_token}:{remote_path}"));
        cmd
    };

    let mut cmd = build_sshfs(&info, true);
    cmd.arg(&local_path);
    if read_only {
        cmd.arg("-o").arg("ro");
    }
    if let Some(opts) = &extra_opts {
        for opt in opts.split(',') {
            cmd.arg("-o").arg(opt.trim());
        }
    }

    // In foreground mode, run sshfs and wait. In background mode, spawn and track.
    if foreground {
        let status = crate::l2::status_watching_auth(&mut cmd);
        match status {
            Ok(s) if s.code == 0 => {
                if let Some(g) = mp_guard.as_mut() { g.disarm(); }
                crate::ui::say(&format!("mounted {peer}:{remote_path} at {local_path}", peer = peer.shown()));
                crate::ui::say(&format!("  unmount with: tunlion mount --off {local_path}"));
                Ok(())
            }
            Ok(s) => {
                let code = s.code;
                if code == 255 && info.took_fast_path && !s.auth_refused {
                    crate::ui::say(&format!("tunlion: re-authenticating with '{peer}'...", peer = peer.shown()));
                    let retry = crate::l2::rebootstrap_peer(server, peer, relay).await?;
                    let mut cmd = build_sshfs(&retry, true);
                    cmd.arg(&local_path);
                    if read_only { cmd.arg("-o").arg("ro"); }
                    if let Some(opts) = &extra_opts {
                        for opt in opts.split(',') { cmd.arg("-o").arg(opt.trim()); }
                    }
                    let s = crate::l2::status_watching_auth(&mut cmd)?;
                    if s.auth_refused {
                        crate::ui::say(&crate::l2::own_key_refusal(peer));
                    }
                    return Err(crate::exit_codes::exit_with(s.code));
                }
                if s.auth_refused {
                    crate::ui::say(&crate::l2::own_key_refusal(peer));
                }
                bail!("sshfs exited with code {code}");
            }
            Err(e) => bail!("failed to run sshfs: {e}"),
        }
    } else {
        // Background mode: spawn sshfs, record PID, start monitor.
        let child = cmd
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;

        let pid = child.id();
        let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let mount_id = mount_store::unique_mount_id(&CliHost);

        let parent_id = mount_store::find_parent_mount(&CliHost, &local_path);

        mount_store::add_mount(&CliHost, MountEntry {
            id: mount_id.clone(),
            parent_id,
            local: local_path.clone(),
            peer: peer_name.to_string(),
            remote: remote_path.clone(),
            pid,
            read_only,
            auto_restore,
            created: now,
        })?;

        if let Some(g) = mp_guard.as_mut() { g.disarm(); }
        crate::ui::say(&format!("mounted {peer}:{remote_path} at {local_path} (id: {mount_id})", peer = peer.shown()));
        crate::ui::say(&format!("  check with: tunlion mount --check {mount_id}"));
        crate::ui::say(&format!("  unmount with: tunlion mount --off {local_path}"));

        // Spawn monitor thread (not tokio, because we use std::process::Command).
        let monitor_local = local_path.clone();
        let monitor_peer = peer_name.to_string();
        let monitor_remote = remote_path.clone();
        let monitor_server = server.to_string();
        std::thread::spawn(move || {
            monitor_mount(monitor_local, monitor_peer, monitor_remote, monitor_server, relay);
        });

        Ok(())
    }
}

fn monitor_mount(local: String, peer: String, remote: String, _server: String, _relay: bool) {
    let check_interval = std::time::Duration::from_secs(30);
    let mut consecutive_failures = 0u32;

    loop {
        std::thread::sleep(check_interval);

        let mounts = mount_store::load_mounts(&CliHost);
        let entry = match mounts.iter().find(|m| m.local == local) {
            Some(e) => e.clone(),
            None => return, // Mount was removed.
        };

        let status = check_mount_health(&entry);
        match status {
            MountStatus::Healthy => {
                consecutive_failures = 0;
            }
            MountStatus::Stale | MountStatus::Dead => {
                consecutive_failures += 1;
                if consecutive_failures >= 3 {
                    crate::ui::say(&format!(
                        "mount {local} is {status}, run `tunlion mount --check {local}` for details"
                    ));
                    crate::ui::say(&format!(
                        "  to recover: tunlion mount --off {local} && tunlion mount {peer} {remote} {local}",
                        peer = crate::device_names::shown(&peer)
                    ));
                    let _ = mount_store::remove_mount(&CliHost, &local);
                    return;
                }
            }
            MountStatus::Missing => {
                crate::ui::say(&format!("mount {local} point gone, removing tracking"));
                let _ = mount_store::remove_mount(&CliHost, &local);
                return;
            }
        }
    }
}

pub fn list_cmd() -> Result<()> {
    let mounts = mount_store::load_mounts(&CliHost);
    if mounts.is_empty() {
        crate::ui::say("no active tunlion mounts");
        return Ok(());
    }

    let is_tty = std::io::stdout().is_terminal();
    let mut healthy = 0;
    let mut unhealthy = 0;

    for entry in &mounts {
        let status = check_mount_health(entry);
        let status_str = status.to_string();
        let is_ok = status == MountStatus::Healthy;
        if is_ok { healthy += 1; } else { unhealthy += 1; }

        if is_tty {
            let tone = if is_ok { crate::ui::Tone::Ok } else { crate::ui::Tone::Err };
            let c = crate::ui::stdout_color();
            println!(
                "{}  {}  {}:{} -> {}",
                crate::ui::paint_when(c, tone, &status_str),
                crate::ui::paint_when(c, tone, &entry.id),
                entry.peer,
                entry.remote,
                entry.local
            );
        } else {
            println!(
                "{} {} {}:{} -> {}",
                status_str, entry.id, entry.peer, entry.remote, entry.local
            );
        }
    }

    if is_tty {
        println!("\n{healthy} healthy, {unhealthy} unhealthy, {} total", mounts.len());
        println!("unmount with: tunlion mount --off <path>");
    }

    Ok(())
}

pub async fn restore_mounts(server: &str, relay: bool) -> Result<()> {
    let mounts = mount_store::load_mounts(&CliHost);
    let mut restored = 0;
    for entry in mounts {
        if !entry.auto_restore {
            continue;
        }
        if mount_store::is_mount_alive(&CliHost, &entry) {
            continue;
        }
        crate::ui::say(&format!("restoring mount {}:{} at {}", entry.peer, entry.remote, entry.local));
        if let Err(e) = mount_cmd(server, &crate::device_names::DeviceAddr::new(entry.peer.as_str()), &entry.remote, Some(entry.local.clone()), entry.read_only, None, relay, false, entry.auto_restore).await {
            crate::ui::say(&format!("warning: failed to restore {}: {}", entry.local, e));
        } else {
            restored += 1;
        }
    }
    if restored > 0 {
        crate::ui::say(&format!("restored {} mount(s)", restored));
    }
    Ok(())
}

pub fn check_cmd(target: &str) -> Result<()> {
    let mounts = mount_store::load_mounts(&CliHost);
    // Try to find by ID first, then by path.
    let entry = mounts.iter().find(|m| m.id == target || m.local == target);

    match entry {
        None => {
            // Not tracked, but check if it's a live mount anyway.
            if is_mount_point(target) {
                crate::ui::say(&format!("{target} is a mount point but not tracked by tunlion"));
                Ok(())
            } else {
                bail!("{target} is not a tunlion mount (use `tunlion mount --list` to see active mounts)");
            }
        }
        Some(entry) => {
            let status = check_mount_health(entry);
            let is_tty = std::io::stdout().is_terminal();

            if is_tty {
                let (tone, label) = match status {
                    MountStatus::Healthy => (crate::ui::Tone::Ok, "HEALTHY"),
                    _ => (crate::ui::Tone::Err, "UNHEALTHY"),
                };
                let tag = crate::ui::paint_when(crate::ui::stdout_color(), tone, &format!("[{label}]"));
                println!("{tag} {} ({})", entry.id, entry.local);
                println!("  peer:   {}:{}", entry.peer, entry.remote);
                println!("  status: {status}");
                println!("  since:  {}", entry.created);
            } else {
                println!("{} {} {}:{} created={}", status, entry.id, entry.peer, entry.remote, entry.created);
            }

            if status != MountStatus::Healthy {
                return Err(crate::exit_codes::exit_with(1));
            }
            Ok(())
        }
    }
}

pub(crate) fn is_mount_point(path: &str) -> bool {
    // Check /proc/mounts for FUSE mounts.
    if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            if line.contains("fuse.sshfs") && line.contains(path) {
                return true;
            }
        }
    }
    false
}

pub fn unmount_cmd(target: &str) -> Result<()> {
    let mounts = mount_store::load_mounts(&CliHost);

    // Try to find by ID first, then by path.
    let entry = mounts.iter().find(|m| m.id == target || m.local == target);

    match entry {
        Some(entry) => {
            // Recursively unmount children first.
            let children = mount_store::find_child_mounts(&CliHost, &entry.id);
            for child in children {
                if let Err(e) = unmount_cmd(&child.local) {
                    crate::ui::say(&format!("warning: failed to unmount child {}: {}", child.local, e));
                }
            }

            let path = &entry.local;
            // Try fusermount first.
            let status = crate::platform::command("fusermount")
                .arg("-u")
                .arg(path)
                .status();

            match status {
                Ok(s) if s.success() => {
                    let _ = mount_store::remove_mount(&CliHost, path);
                    crate::ui::say(&format!("unmounted {path} (id: {})", entry.id));
                    Ok(())
                }
                _ => {
                    let status = crate::platform::command("umount").arg(path).status()?;
                    if status.success() {
                        let _ = mount_store::remove_mount(&CliHost, path);
                        crate::ui::say(&format!("unmounted {path} (id: {})", entry.id));
                        Ok(())
                    } else {
                        // Still remove tracking even if unmount fails.
                        let _ = mount_store::remove_mount(&CliHost, path);
                        bail!("failed to unmount {path}, but tracking removed");
                    }
                }
            }
        }
        None => {
            // Not tracked - try as a direct path.
            if Path::new(target).exists() {
                let status = crate::platform::command("fusermount")
                    .arg("-u")
                    .arg(target)
                    .status();
                match status {
                    Ok(s) if s.success() => {
                        crate::ui::say(&format!("unmounted {target}"));
                        Ok(())
                    }
                    _ => {
                        let status = crate::platform::command("umount").arg(target).status()?;
                        if status.success() {
                            crate::ui::say(&format!("unmounted {target}"));
                            Ok(())
                        } else {
                            bail!("failed to unmount {target}");
                        }
                    }
                }
            } else {
                bail!("no mount found for '{target}' (use `tunlion mount --list` to see active mounts)");
            }
        }
    }
}

pub async fn unmount_cmd_async(target: &str) -> Result<()> {
    let mounts = mount_store::load_mounts(&CliHost);

    let entry = mounts.iter().find(|m| m.id == target || m.local == target);

    #[cfg(unix)]
    {
        if crate::ctl::daemon_present().await {
            match crate::ctl::try_unmount(target).await {
                crate::ctl::DaemonReply::Answered(_) => {
                    crate::ui::say(&format!("unmounted {target} (daemon-managed)"));
                    return Ok(());
                }
                // Not a mount the daemon manages (its words say which): the
                // mount this device recorded itself is unmounted below.
                crate::ctl::DaemonReply::Refused(why) => crate::ui::say(&format!("the daemon did not unmount {target}: {why}")),
                crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning) => {}
                crate::ctl::DaemonReply::NoAnswer(why) => bail!("could not unmount {target}: {why}"),
            }
        }
    }

    match entry {
        Some(entry) => {
            let children = mount_store::find_child_mounts(&CliHost, &entry.id);
            for child in children {
                if let Err(e) = Box::pin(unmount_cmd_async(&child.local)).await {
                    crate::ui::say(&format!("warning: failed to unmount child {}: {}", child.local, e));
                }
            }

            let path = &entry.local;
            let status = crate::platform::tokio_command("fusermount")
                .arg("-u")
                .arg(path)
                .status()
                .await;

            match status {
                Ok(s) if s.success() => {
                    let _ = mount_store::remove_mount(&CliHost, path);
                    crate::ui::say(&format!("unmounted {path} (id: {})", entry.id));
                    Ok(())
                }
                _ => {
                    let status = crate::platform::tokio_command("umount")
                        .arg(path)
                        .status()
                        .await?;
                    if status.success() {
                        let _ = mount_store::remove_mount(&CliHost, path);
                        crate::ui::say(&format!("unmounted {path} (id: {})", entry.id));
                        Ok(())
                    } else {
                        let _ = mount_store::remove_mount(&CliHost, path);
                        bail!("failed to unmount {path}, but tracking removed");
                    }
                }
            }
        }
        None => {
            let exists = {
                let target = target.to_string();
                tokio::task::spawn_blocking(move || Path::new(&target).exists()).await.unwrap_or(false)
            };
            if exists {
                let status = crate::platform::tokio_command("fusermount")
                    .arg("-u")
                    .arg(target)
                    .status()
                    .await;
                match status {
                    Ok(s) if s.success() => {
                        crate::ui::say(&format!("unmounted {target}"));
                        Ok(())
                    }
                    _ => {
                        let status = crate::platform::tokio_command("umount")
                            .arg(target)
                            .status()
                            .await?;
                        if status.success() {
                            crate::ui::say(&format!("unmounted {target}"));
                            Ok(())
                        } else {
                            bail!("failed to unmount {target}");
                        }
                    }
                }
            } else {
                bail!("no mount found for '{target}' (use `tunlion mount --list` to see active mounts)");
            }
        }
    }
}

pub fn save_profile_cmd(name: &str) -> Result<()> {
    let mounts = mount_store::load_mounts(&CliHost);
    let profile = MountProfile {
        name: name.to_string(),
        mounts: mounts.iter().map(|m| ProfileMount {
            peer: m.peer.clone(),
            remote: m.remote.clone(),
            local: m.local.clone(),
            read_only: m.read_only,
            auto_restore: m.auto_restore,
        }).collect(),
    };
    save_profile(&profile)?;
    crate::ui::say(&format!("saved profile '{}' with {} mount(s)", name, profile.mounts.len()));
    Ok(())
}

pub async fn apply_profile_cmd(name: &str, server: &str, relay: bool) -> Result<()> {
    let profile = load_profile(name)?;
    crate::ui::say(&format!("applying profile '{}' ({} mount(s))", name, profile.mounts.len()));
    for pm in &profile.mounts {
        mount_cmd(server, &crate::device_names::DeviceAddr::new(pm.peer.as_str()), &pm.remote, Some(pm.local.clone()),
                 pm.read_only, None, relay, false, pm.auto_restore).await?;
    }
    Ok(())
}

pub fn profiles_cmd() -> Result<()> {
    let profiles = list_profiles()?;
    if profiles.is_empty() {
        crate::ui::say("no saved profiles");
        return Ok(());
    }
    for name in &profiles {
        let profile = load_profile(name)?;
        println!("{}: {} mount(s)", name, profile.mounts.len());
    }
    Ok(())
}

pub fn delete_profile_cmd(name: &str) -> Result<()> {
    delete_profile(name)?;
    crate::ui::say(&format!("deleted profile '{name}'"));
    Ok(())
}

pub fn print_mount_help() {
    println!("tunlion mount - mount remote directories over the mesh");
    println!();
    println!("USAGE:");
    println!("  tunlion mount <peer> <remote-path> [local-path]   Mount a remote directory");
    println!("  tunlion mount --list                              List active mounts");
    println!("  tunlion mount --check <id|path>                   Check mount health");
    println!("  tunlion mount --save <name>                       Save current mounts as profile");
    println!("  tunlion mount --apply <name>                      Apply a saved profile");
    println!("  tunlion mount --profiles                          List saved profiles");
    println!();
    println!("OPTIONS:");
    println!("  --read-write                 Permit writes (read-only is the default)");
    println!("  --foreground                 Run sshfs in foreground (blocks terminal)");
    println!("  --save-auto                  Auto-restore this mount on daemon start");
    println!("  --options <opts>             Extra sshfs options (comma-separated)");
    println!();
    println!("EXAMPLES:");
    println!("  tunlion mount other-do /data /mnt/data");
    println!("  tunlion mount other-do /data /mnt/data --read-write");
    println!("  tunlion mount other-do /data --save-auto");
    println!("  tunlion mount --list");
    println!("  tunlion mount --check abc123");
    println!("  tunlion mount --save work");
    println!("  tunlion mount --apply work");
}

// ---- Fancy interactive UI with arrow selection and type-to-filter ----

fn render_mount_ui(
    header: &str,
    items: &[(String, String)],  // (display_name, item_type)
    sel: usize,
    filter: &str,
    filter_active: bool,
    prev_lines: usize,
) -> usize {
    use std::io::Write;
    let mut out = std::io::stderr();
    let color = crate::ui::caps().color;

    // Move up to redraw previous content
    if prev_lines > 0 {
        let _ = write!(out, "\x1b[{}A", prev_lines);
    }

    // Header
    let _ = write!(out, "\r\x1b[2K{header}\r\n");

    // Filter line
    if filter_active {
        let _ = write!(
            out,
            "\r\x1b[2K  {} {filter}{}\r\n",
            crate::ui::paint(crate::ui::Tone::Brand, ">"),
            crate::ui::paint(crate::ui::Tone::Dim, "_")
        );
    } else {
        let _ = write!(out, "\r\x1b[2K\r\n");
    }

    // Items
    if items.is_empty() {
        let _ = write!(out, "\r\x1b[2K  {}\r\n", crate::ui::paint(crate::ui::Tone::Dim, "(no matches)"));
    } else {
        for (i, (name, _item_type)) in items.iter().enumerate() {
            let (mark, c, r) = if i == sel {
                if color {
                    ("\u{276f}", crate::ui::tone_code(crate::ui::Tone::Brand), crate::ui::tone_reset())
                } else {
                    (">", String::new(), "")
                }
            } else {
                (" ", String::new(), "")
            };
            let _ = write!(out, "\r\x1b[2K  {c}{mark} {}{r}\r\n", name);
        }
    }

    // Blank line
    let _ = write!(out, "\r\x1b[2K\r\n");

    let _ = out.flush();

    // Return current line count for next redraw
    items.len() + 3  // header + filter + items + blank
}

fn filter_items(items: &[(String, String)], filter: &str) -> Vec<(usize, String, String)> {
    if filter.is_empty() {
        return items.iter().enumerate().map(|(i, (n, t))| (i, n.clone(), t.clone())).collect();
    }
    let lower = filter.to_lowercase();
    items.iter()
        .enumerate()
        .filter(|(_, (name, _))| name.to_lowercase().contains(&lower))
        .map(|(i, (n, t))| (i, n.clone(), t.clone()))
        .collect()
}

pub async fn interactive_mount_fancy(server: &str, relay: bool) -> Result<()> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    use std::io::Write;

    let _guard = crate::codeentry::RawGuard::enable()?;

    // Collect all items: devices + profiles + current mounts
    let mut items: Vec<(String, String)> = Vec::new();  // (display_name, type)

    // Add available devices
    for name in crate::devices_store::paired_labels() {
        items.push((name, "device".to_string()));
    }

    // Add saved profiles
    if let Ok(profiles) = list_profiles() {
        for name in &profiles {
            items.push((name.clone(), "profile".to_string()));
        }
    }

    // Add active mounts (filter out dead/missing)
    let mounts = mount_store::load_mounts(&CliHost);
    for entry in &mounts {
        let status = check_mount_health(entry);
        if status == MountStatus::Dead || status == MountStatus::Missing {
            continue;  // Skip dead/missing mounts
        }
        let status_str = if status == MountStatus::Healthy { "ok" } else { "err" };
        items.push((
            format!("{}:{} -> {} [{}]", entry.peer, entry.remote, entry.local, status_str),
            "mount".to_string(),
        ));
    }

    if items.is_empty() {
        drop(_guard);
        println!("{}", crate::ui::paint_when(crate::ui::stdout_color(), crate::ui::Tone::Warn, "No devices paired and no mounts configured."));
        println!("Add a device first: tunlion add");
        return Ok(());
    }

    let header = format!("  {}", crate::ui::paint(crate::ui::Tone::Dim, "Mount from device, profile, or manage mount (up/down, enter, esc)"));
    let mut sel = 0usize;
    let mut filter = String::new();
    let mut filter_active = false;
    let mut prev_lines = 0usize;

    loop {
        let filtered = filter_items(&items, &filter);

        // Clamp selection
        if !filtered.is_empty() && sel >= filtered.len() {
            sel = filtered.len() - 1;
        }

        // Render
        let display: Vec<(String, String)> = filtered.iter().map(|(_, n, t)| (n.clone(), t.clone())).collect();
        prev_lines = render_mount_ui(&header, &display, sel, &filter, filter_active, prev_lines);

        // Read event
        let ev = crate::keys::read()?;
        let Event::Key(k) = ev else { continue };
        if k.kind == KeyEventKind::Release {
            continue;
        }

        match k.code {
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                drop(_guard);
                println!("\r\x1b[2K{}", crate::ui::paint_when(crate::ui::stdout_color(), crate::ui::Tone::Dim, "Cancelled."));
                return Ok(());
            }
            KeyCode::Esc => {
                if filter_active {
                    filter.clear();
                    filter_active = false;
                    sel = 0;
                } else {
                    drop(_guard);
                    println!("\r\x1b[2K{}", crate::ui::paint_when(crate::ui::stdout_color(), crate::ui::Tone::Dim, "Cancelled."));
                    return Ok(());
                }
            }
            KeyCode::Enter => {
                if filtered.is_empty() {
                    continue;
                }
                let (_, name, item_type) = &filtered[sel];
                let name = name.clone();
                let item_type = item_type.clone();
                drop(_guard);

                if item_type == "device" {
                    println!();
                    let remote = crate::prompt_line(&format!("  Remote path on {}: ", crate::ui::paint(crate::ui::Tone::Bold, &name)))?;
                    if remote.is_empty() {
                        bail!("remote path is required");
                    }

                    let default_local = Path::new(&remote)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| name.clone());
                    let local = crate::prompt_line(&format!("  Local mount point [{}]: ", crate::ui::paint(crate::ui::Tone::Dim, &default_local)))?;
                    let local = if local.is_empty() { 
                        default_local 
                    } else { 
                        let p = local.trim().to_string();
                        // Convert relative paths to absolute
                        if p.starts_with('/') {
                            p
                        } else {
                            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
                            cwd.join(p).to_string_lossy().into_owned()
                        }
                    };

                    println!();
                    return mount_cmd(server, &crate::device_names::DeviceAddr::new(name.as_str()), &remote, Some(local), false, None, relay, false, false).await;
                } else if item_type == "profile" {
                    println!();
                    println!("  {}", crate::ui::paint_when(crate::ui::stdout_color(), crate::ui::Tone::Bold, &format!("Applying profile: {name}")));
                    return apply_profile_cmd(&name, server, relay).await;
                } else {
                    // Active mount - show info
                    println!();
                    // Find the mount entry
                    if let Some(entry) = mounts.iter().find(|m| name.starts_with(&m.peer)) {
                        println!("  Mount: {}:{} -> {}", entry.peer, entry.remote, entry.local);
                        println!("  {}", crate::ui::paint_when(crate::ui::stdout_color(), crate::ui::Tone::Dim, "Commands:"));
                        println!("    tunlion mount --check {}", entry.local);
                        println!("    tunlion mount --off {}", entry.local);
                    }
                    return Ok(());
                }
            }
            KeyCode::Up | KeyCode::Char('k') if !filter_active => {
                if sel > 0 {
                    sel -= 1;
                } else if !filtered.is_empty() {
                    sel = filtered.len() - 1;
                }
            }
            KeyCode::Down | KeyCode::Char('j') if !filter_active => {
                sel = (sel + 1) % filtered.len().max(1);
            }
            KeyCode::Char('/') if !filter_active => {
                filter_active = true;
            }
            KeyCode::Backspace if filter_active => {
                filter.pop();
                if filter.is_empty() {
                    filter_active = false;
                }
                sel = 0;
            }
            KeyCode::Char(c) if filter_active && !k.modifiers.contains(KeyModifiers::CONTROL) => {
                filter.push(c);
                sel = 0;
            }
            _ => {}
        }
    }
}
