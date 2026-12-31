//! Mount planning, the mount implementation, and `tunlion reset`.
//!
//! `resolve_mount_plan` turns `mount <device> <dir>` into a plan, `mount_fuse_cmd`
//! carries it out through the platform mount adapter, and `reset_cmd` wipes this
//! machine's tunlion state.
//!
//! CFG, handled explicitly because anyhow::{ Result, anyhow, bail };
use crate::MountPlan;
use crate::UiCapability;
use crate::codeentry;
use crate::command_arg;
use crate::daemon_alive;
use crate::default_mount_point;
use crate::device_names::cert_named;
use crate::interactive_requested;
use crate::mount_proto;
use crate::principal_ceiling_for;
use crate::prompt_line;
use crate::reset_remove;
use crate::ui;
// The cfg here must match the DEFINITION gate in runtime_support.rs and the
// re-export gate in main.rs. It was missing the windows arm, so on
// `--features mount-windows` the function existed and was re-exported while the
// import was compiled out, and both call sites below failed with E0425. Nothing
// caught it because mount-ci.yml is path-triggered and no change had touched its
// trigger paths since the arm was added.
#[cfg(any(
    target_os = "linux",
    all(target_os = "macos", feature = "mount-macos"),
    all(target_os = "windows", feature = "mount-windows")
))]
use crate::unmount_fuse;
use anyhow::{Context, Result, anyhow, bail};
use std::time::Duration;

pub(crate) fn reset_cmd(ui_caps: &UiCapability) -> Result<()> {
    // 1. Refuse while the daemon runs: reset yanks the keys and device store out
    //    from under a live acceptor. Make the user stop it explicitly.
    if let Some(pid) = daemon_alive() {
        bail!(
            "the tunlion daemon is running (pid {pid}); run `tunlion down` first, then `tunlion reset`"
        );
    }

    // 2. Confirm (destructive). ui_caps.confirm honors the global -y/--yes and
    //    REFUSES from a non-TTY without it, exactly the required behavior.
    ui_caps.confirm(
        "wipe ALL local tunlion state (identity, devices, caps, ssh host-key pins) on this machine",
    )?;

    let cfg = crate::settings::config_dir();
    if let Some(what) = not_a_config_dir(&cfg, crate::platform::Paths::home_dir_known().as_deref()) {
        bail!("refusing to reset: the config dir is {what} ({}). Check TUNLION_CONFIG_DIR.", cfg.display());
    }
    // What a daemon killed earlier was still serving: its record is in the
    // runtime directory, not the config dir the reset empties. No daemon runs
    // (checked above), so every group it names is a leftover: ended, and the
    // record cleared.
    let leftovers = crate::exec_recv::kill_leftover_groups();
    if leftovers > 0 {
        ui::say(&format!("  ended {leftovers} remote command(s) a previous daemon left running"));
    }
    // A device holding an owner credential of its own may leave it listed
    // where its record reached: asked before the state is gone, said after,
    // under the name the mesh lists this device by (the one device list's).
    let leaves_credential = filament_peerloop::owner_authority::owner_authority(&cfg)
        == filament_peerloop::owner_authority::OwnerAuthority::OwnerDevice;
    let own_name = leaves_credential.then(crate::device_names::this_device_name);
    let mut wiped: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();

    // 3. Empty the config dir. Every failure is collected and reported: a
    //    reset that silently leaves state behind must not call itself a clean
    //    slate.
    let outcome = reset_state_in(&cfg, &reset_remove);
    wiped.extend(outcome.wiped);
    failed.extend(outcome.failed);

    if !wiped.is_empty() {
        ui::say(&format!(
            "  {} wiped local tunlion state:",
            ui::paint(ui::Tone::Ok, ui::glyph_ok())
        ));
        for line in &wiped {
            ui::say(&format!("    - {line}"));
        }
    }
    if !failed.is_empty() {
        ui::say(&format!(
            "  {} could not remove:",
            ui::paint(ui::Tone::Warn, ui::glyph_warn())
        ));
        for line in &failed {
            ui::say(&format!("    - {line}"));
        }
        bail!(
            "reset is incomplete: {} item(s) above are still in place, so this machine is NOT a clean slate. Fix the cause (often a file owned by another user, e.g. state written by a daemon started with sudo) and run `tunlion reset` again.",
            failed.len()
        );
    }
    if wiped.is_empty() {
        ui::say("  nothing to wipe / no local tunlion state found");
    } else {
        ui::say("  this machine is now a clean slate (`tunlion setup` to start over)");
    }
    if let Some(name) = own_name {
        ui::say(&format!("  {}", filament_pair::pair_words::reset_credential_stays_listed(&name)));
    }
    Ok(())
}

/// What a reset removed, and what it could not.
#[derive(Debug, Default)]
pub(crate) struct ResetOutcome {
    pub(crate) wiped: Vec<String>,
    pub(crate) failed: Vec<String>,
}

/// Why `cfg` cannot be a tunlion config dir, when it cannot: the filesystem
/// root or the user's home. The config dir belongs to tunlion entirely, so a
/// reset empties it; a mis-set `TUNLION_CONFIG_DIR` pointing at one of these
/// would empty something that is not tunlion's. Pure.
pub(crate) fn not_a_config_dir(cfg: &std::path::Path, home: Option<&std::path::Path>) -> Option<&'static str> {
    if cfg.parent().is_none() {
        return Some("the filesystem root");
    }
    if home.is_some_and(|h| h == cfg) {
        return Some("your home directory");
    }
    None
}

/// Empty `cfg`: remove everything inside it through `remove` (Ok(true)
/// removed, Ok(false) absent, Err could not). The config dir is tunlion's
/// alone, so there is no list of names to keep in step with the writers:
/// whatever a writer puts there is state, and reset removes it. The directory
/// itself stays (a service may hold it). Split from `reset_cmd` so the failure
/// reporting is testable on a temp dir.
pub(crate) fn reset_state_in(
    cfg: &std::path::Path,
    remove: &dyn Fn(&std::path::Path) -> std::io::Result<bool>,
) -> ResetOutcome {
    let mut out = ResetOutcome::default();
    let mut entries: Vec<std::path::PathBuf> = match std::fs::read_dir(cfg) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            out.failed.push(format!("config dir  ({}): {e}", cfg.display()));
            return out;
        }
    };
    entries.sort();
    for path in entries {
        match remove(&path) {
            Ok(true) => out.wiped.push(path.display().to_string()),
            Ok(false) => {}
            Err(e) => out.failed.push(format!("{}: {e}", path.display())),
        }
    }
    out
}

pub(crate) fn resolve_mount_plan(
    caps: &UiCapability,
    mut peer: Option<String>,
    mut remote: Option<String>,
    local: Option<String>,
    mut read_write: bool,
) -> Result<MountPlan> {
    let opened_flow =
        caps.interactive && (peer.is_none() || remote.is_none() || interactive_requested());
    if remote.is_none() {
        let (device, path) = match peer.as_deref().and_then(|raw| raw.split_once(':')) {
            Some((device, path)) if !device.is_empty() && !path.is_empty() => {
                (device.to_string(), path.to_string())
            }
            _ => (String::new(), String::new()),
        };
        if !device.is_empty() && !path.is_empty() {
            peer = Some(device);
            remote = Some(path);
        }
    }
    if peer.is_none() {
        if !caps.interactive {
            bail!(
                "mount needs a device in non-interactive mode: name one after `tunlion mount`, then the remote path (`tunlion devices` lists them)"
            );
        }
        let devices = crate::devices_store::paired_labels();
        if devices.is_empty() {
            bail!("no devices are connected; start with `tunlion add`");
        }
        let labels = devices
            .iter()
            .map(|name| {
                let relation = crate::device_names::device_relation(name);
                format!("{name:<20} {relation}")
            })
            .collect::<Vec<_>>();
        let selected =
            codeentry::pick("MOUNT FILES FROM", &labels)?.ok_or_else(|| anyhow!("cancelled"))?;
        peer = Some(devices[selected].clone());
    }
    let peer = peer.unwrap();
    // #206: a joined device knows its own ceiling (it printed it at join). If
    // the ceiling excludes mount, say so BEFORE opening a stream, instead of
    // letting the peer's denial come back as a ten-second transport timeout.
    // The device's ceiling lives on its record; a peer with no delegated
    // ceiling (an owner device or a plain pair) is not restricted here.
    if let Some(caps) = principal_ceiling_for(&crate::device_names::DeviceAddr::new(peer.as_str())) {
        if !filament_peerloop::recv::store::ceiling_covers(Some(&caps), "mount") {
            bail!("{}", crate::identity_state::ceiling_refusal_here("mount", &crate::device_names::DeviceAddr::new(peer.as_str()), "mount", &caps));
        }
    }
    let remote = match remote {
        Some(remote) => remote,
        None if caps.interactive => {
            let entered = prompt_line(&format!("  Shared path on {peer} [.]: ", peer = crate::device_names::shown(&peer)))?;
            if entered.is_empty() {
                ".".to_string()
            } else {
                entered
            }
        }
        None => crate::bail_usage!("mount needs a remote path in non-interactive mode"),
    };
    let suggested = default_mount_point(&peer, &remote);
    let local = match local {
        Some(local) => local,
        None if caps.interactive && opened_flow => {
            let entered = prompt_line(&format!("  Mount here [{suggested}]: "))?;
            if entered.is_empty() {
                suggested
            } else {
                entered
            }
        }
        None => suggested,
    };
    if caps.interactive && opened_flow && !read_write {
        let access = prompt_line("  Access [read only] (type WRITE for read and write): ")?;
        read_write = access == "WRITE";
    }
    let plan = MountPlan {
        peer,
        remote,
        local,
        read_only: !read_write,
    };
    if caps.interactive && opened_flow {
        eprintln!();
        eprintln!("  {}", ui::paint(ui::Tone::Brand, "MOUNT"));
        eprintln!("  source   {}:{}", plan.peer, plan.remote);
        eprintln!("  local    {}", plan.local);
        eprintln!(
            "  access   {}",
            if plan.read_only {
                "read only"
            } else {
                "read and write"
            }
        );
        eprintln!();
        eprintln!("  The remote device still enforces its configured share root and grant.");
        eprintln!(
            "  command  tunlion mount {} {} {}{}",
            command_arg(&plan.peer),
            command_arg(&plan.remote),
            command_arg(&plan.local),
            if plan.read_only { "" } else { " --read-write" }
        );
        let confirmation = prompt_line("\n  Press Enter to mount, or type cancel: ")?;
        if confirmation.eq_ignore_ascii_case("cancel") {
            bail!("cancelled");
        }
    }
    Ok(plan)
}

/// Present the connected `client` as a local FUSE mount at `local`.
///
/// Before touching the filesystem we run a connection-honesty probe: one
/// GetAttr on the mount root under a timeout. An untrusted or refused peer
/// (the acceptor replies l2-close, which EOFs the stream) surfaces here as one
/// clean pre-mount error, instead of a cryptic failure on the first `ls` after
/// the kernel has already accepted the mount. On any failure we leave no stale
/// mountpoint behind (the #22 contract).
#[cfg(any(
    target_os = "linux",
    all(target_os = "macos", feature = "mount-macos"),
    all(target_os = "windows", feature = "mount-windows")
))]
pub(crate) async fn mount_fuse_cmd(
    mut client: crate::mount_proto::MountClient,
    plan: &MountPlan,
) -> Result<()> {
    use crate::mount_proto::{MountOp, MountResult};

    let peer = &crate::device_names::DeviceAddr::new(plan.peer.as_str());
    let remote = &plan.remote;
    let local = &plan.local;
    client.set_read_only(plan.read_only);
    // 1. Probe the link before we mount anything.
    let root_enc = mount_proto::path_encode(std::path::Path::new("."));
    let probe = tokio::time::timeout(
        Duration::from_secs(10),
        client.call(MountOp::GetAttr { path: root_enc }),
    )
    .await;
    match probe {
        Ok(Ok(resp)) => match resp.result {
            MountResult::Ok(_) => {}
            MountResult::Err(e) => {
                // An expiry or a revoke reads, and is remedied, exactly as
                // exec, forward and send say it.
                if let Some(code) = e.refusal.as_deref().and_then(crate::refusal::Code::from_wire) {
                    return Err(crate::exit_codes::err(
                        crate::exit_codes::ExitKind::Denied,
                        crate::refusal::explain("mount", &peer, &e.msg, Some(code), None),
                    ));
                }
                bail!("mount refused by {peer}: {} (remote path {remote})", e.msg, peer = peer.shown())
            }
        },
        Ok(Err(e)) => bail!(
            "mount to {peer} failed before it started: {e} \
             (peer may be untrusted or the link dropped; nothing was mounted)",
             peer = peer.shown()
        ),
        Err(_) => bail!(
            "mount to {peer} timed out waiting for the remote filesystem \
             (no response in 10s; nothing was mounted)",
             peer = peer.shown()
        ),
    }

    // 2. Create the mountpoint. Track whether WE created it so a failed mount
    //    cleans up after itself and never leaves a stale empty dir.
    let mnt = std::path::PathBuf::from(local);
    let created_dir = !mnt.exists();
    if created_dir {
        std::fs::create_dir_all(&mnt)
            .with_context(|| format!("failed to create mount point {local}"))?;
    }

    ui::say(&format!(
        "  {} mesh-native mount: {peer}:{remote} -> {local} ({}, FUSE)",
        ui::paint(ui::Tone::Ok, ui::glyph_ok()),
        if plan.read_only {
            "read only"
        } else {
            "read and write"
        },
        peer = peer.shown()
    ));
    ui::say(&format!(
        "  {} mounted. unmount with `tunlion mount --off {local}` or ctrl-c",
        ui::paint(ui::Tone::Ok, ui::glyph_ok())
    ));

    // 3. Run the blocking FUSE session on a dedicated thread so the tokio mux
    //    pump keeps draining the transport. ctrl-c triggers an unmount, which
    //    makes the blocking session loop return.
    let mnt_run = mnt.clone();
    #[cfg(any(target_os = "linux", all(target_os = "macos", feature = "mount-macos")))]
    let session =
        tokio::task::spawn_blocking(move || crate::mount_fuse::run_mount(client, &mnt_run));
    #[cfg(all(target_os = "windows", feature = "mount-windows"))]
    let session =
        tokio::task::spawn_blocking(move || crate::mount_winfsp::run_mount(client, &mnt_run));

    let result: Result<()> = tokio::select! {
        joined = session => {
            match joined {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(e),
                Err(e) => Err(anyhow::anyhow!("mount session panicked: {e}")),
            }
        }
        _ = tokio::signal::ctrl_c() => {
            ui::say("\n  unmounting...");
            let _ = unmount_fuse(local);
            Ok(())
        }
    };

    // 4. On any error, remove the mountpoint we created (leave a pre-existing
    //    dir alone). A clean unmount leaves the empty dir in place, matching the
    //    legacy behaviour.
    if result.is_err() && created_dir {
        let _ = unmount_fuse(local);
        let _ = std::fs::remove_dir(&mnt);
    }
    result
}

#[cfg(test)]
mod reset_tests {
    use super::*;

    fn temp_cfg(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tunlion-reset-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_all(dir: &std::path::Path, files: &[&str]) {
        for f in files {
            let p = dir.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"x").unwrap();
        }
    }

    fn everything_in(dir: &std::path::Path) -> Vec<String> {
        let mut out = Vec::new();
        fn walk(d: &std::path::Path, base: &std::path::Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                let p = e.path();
                out.push(p.strip_prefix(base).unwrap().display().to_string());
                if p.is_dir() {
                    walk(&p, base, out);
                }
            }
        }
        walk(dir, dir, &mut out);
        out.sort();
        out
    }

    // The config dir is tunlion's alone: after a reset it is EMPTY, whatever
    // the writers put in it. File names here are those real runs left (an
    // owner, a joined device and a device made by the previous release, with
    // lock, temp and backup siblings) plus names no list could know. Nothing
    // keeps a list of names to fall out of step with the writers.
    #[test]
    fn after_reset_the_config_dir_is_empty() {
        let dir = temp_cfg("empty");
        write_all(&dir, &[
            "access/access.lock", "access/active", "access/local.json",
            "access/local.json.bak", "access/objects.log", "access/owner-device.pkcs8",
            "identity/device-cert.json", "overlay.ed25519", "config", "config.lock",
            "devices.json", "devices.json.lock", "caps.json", "armed.json", "fleet.rv", "ssh/known_hosts",
            "lan.key", "l3-state.json", "up.pid", "provisional_peer-x.json",
            "a-file-no-writer-has-been-written-for-yet", "nested/deeper/still",
        ]);
        let out = reset_state_in(&dir, &crate::reset_remove);
        assert!(out.failed.is_empty(), "{:?}", out.failed);
        assert_eq!(everything_in(&dir), Vec::<String>::new(), "reset left something behind");
        assert!(dir.is_dir(), "the config dir itself stays");
        // Idempotent: a second run finds nothing and fails nothing.
        let again = reset_state_in(&dir, &crate::reset_remove);
        assert!(again.wiped.is_empty() && again.failed.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A dir that does not exist is a clean slate, not an error.
    #[test]
    fn reset_of_a_missing_config_dir_is_empty_and_fine() {
        let dir = temp_cfg("missing");
        let _ = std::fs::remove_dir_all(&dir);
        let out = reset_state_in(&dir, &crate::reset_remove);
        assert!(out.wiped.is_empty() && out.failed.is_empty());
    }

    // A deletion that fails is reported, never swallowed: this is what lets
    // `reset_cmd` refuse to call the machine a clean slate.
    #[test]
    fn reset_reports_every_failed_deletion() {
        let dir = temp_cfg("fail");
        write_all(&dir, &["fleet.rv", "ssh/known_hosts", "config", "access/active"]);
        let failing = |p: &std::path::Path| -> std::io::Result<bool> {
            if p.ends_with("fleet.rv") || p.ends_with("ssh") {
                Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"))
            } else {
                crate::reset_remove(p)
            }
        };
        let out = reset_state_in(&dir, &failing);
        assert_eq!(out.failed.len(), 2, "{:?}", out.failed);
        assert!(out.failed.iter().any(|f| f.contains("fleet.rv") && f.contains("denied")));
        assert!(out.failed.iter().any(|f| f.contains("ssh")));
        assert_eq!(out.wiped.len(), 2, "{:?}", out.wiped);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The one thing reset will not empty: a dir that cannot be tunlion's.
    #[test]
    fn reset_refuses_the_root_and_the_home_directory() {
        let home = std::path::PathBuf::from("/home/someone");
        assert!(not_a_config_dir(std::path::Path::new("/"), Some(&home)).is_some());
        assert!(not_a_config_dir(&home, Some(&home)).is_some());
        assert!(not_a_config_dir(&home.join(".config/tunlion"), Some(&home)).is_none());
        assert!(not_a_config_dir(std::path::Path::new("/tmp/fm/mac"), None).is_none());
    }

    // reset_remove's outcomes: absent is Ok(false), removed is Ok(true) (the
    // Err arm is exercised through the injected remover above).
    #[test]
    fn reset_remove_distinguishes_absent_from_removed() {
        let dir = temp_cfg("err");
        let file = dir.join("plain");
        std::fs::write(&file, b"x").unwrap();
        assert!(!crate::reset_remove(&dir.join("absent")).unwrap());
        assert!(crate::reset_remove(&file).unwrap());
        assert!(!file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
