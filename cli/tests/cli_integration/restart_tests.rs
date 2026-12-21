//! `tunlion restart`: ask like `down`, refuse off a terminal without `--yes`,
//! and come back serving the binary now on disk.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tunlion"))
}

fn run(dir: &Path, program: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .env("TUNLION_CONFIG_DIR", dir.join("cfg"))
        .env("HOME", dir.join("home"))
        .env("TUNLION_NONINTERACTIVE", "1")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run tunlion")
}

fn text(out: &Output) -> (Option<i32>, String, String) {
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn fresh(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tunlion-restart-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("cfg")).unwrap();
    std::fs::create_dir_all(dir.join("home")).unwrap();
    dir
}

fn setup(dir: &Path, program: &Path) {
    let rec = dir.join("recovery.txt");
    let (code, _, err) = text(&run(
        dir,
        program,
        &[
            "setup",
            "--name",
            "restarter",
            "--posture",
            "files",
            "--phrase-out",
            rec.to_str().unwrap(),
            "--yes",
        ],
    ));
    assert_eq!(code, Some(0), "setup failed: {err}");
}

/// The same missing-terminal refusal as `tunlion down`, not a different gate.
#[test]
fn restart_refuses_without_a_terminal_unless_yes() {
    let dir = fresh("confirm");
    let out = run(&dir, &bin(), &["restart"]);
    let (code, _, err) = text(&out);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(2), "a missing --yes is usage, stderr: {err}");
    assert!(
        err.contains("refusing to restart the daemon without --yes (non-interactive)"),
        "stderr: {err}"
    );
    assert!(!err.contains("not running"), "asked before it looked: {err}");
}

/// A detached daemon with the old inode still open is replaced on disk; restart
/// must stop it, start the new file, wait for its ready edge, and print the new
/// pid and version.
#[cfg(unix)]
#[test]
fn restart_replaces_a_detached_daemon_with_the_new_binary_and_reports_it() {
    let dir = fresh("detach");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let installed = bin_dir.join("tunlion");
    std::fs::copy(bin(), &installed).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755)).unwrap();
    setup(&dir, &installed);
    let server = "http://127.0.0.1:9";
    let (code, out, err) = text(&run(
        &dir,
        &installed,
        &["--server", server, "up", "--detach", "--userspace"],
    ));
    assert_eq!(code, Some(0), "up --detach failed: {out}\n{err}");
    let old_pid: u32 = std::fs::read_to_string(dir.join("cfg/up.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // Atomic replacement, as `tunlion update` does: the running process keeps
    // the unlinked old inode; the path now names a new binary.
    let staging = bin_dir.join("tunlion.new");
    std::fs::copy(bin(), &staging).unwrap();
    std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(&staging, &installed).unwrap();

    let (code, out, err) = text(&run(&dir, &installed, &["restart", "--yes"]));
    assert_eq!(code, Some(0), "restart failed: {out}\n{err}");
    let new_pid: u32 = std::fs::read_to_string(dir.join("cfg/up.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_ne!(new_pid, old_pid, "restart did not replace the process: {out}\n{err}");
    let said = format!("{out}\n{err}");
    assert!(said.contains(&format!("pid {new_pid}")), "new pid not printed: {said}");
    assert!(
        said.contains(&format!("version {}", env!("CARGO_PKG_VERSION"))),
        "new version not printed: {said}"
    );

    let status = run(&dir, &installed, &["status", "--json"]);
    let (code, stdout, err) = text(&status);
    assert_eq!(code, Some(0), "status after restart failed: {stdout}\n{err}");
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("status json");
    assert_eq!(v["health"], "serving", "{v}");
    assert_eq!(v["responding"], true, "{v}");
    assert_eq!(v["pid"], new_pid, "{v}");
    assert_eq!(v["daemon"]["pid"], new_pid, "{v}");
    assert_eq!(v["daemon"]["version"], env!("CARGO_PKG_VERSION"), "{v}");
    assert_eq!(v["daemon"]["stale_binary"], false, "{v}");

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let live = std::fs::canonicalize(format!("/proc/{new_pid}/exe")).unwrap();
        let disk = std::fs::canonicalize(&installed).unwrap();
        assert_eq!(live, disk, "the restarted daemon is not the new binary");
        let live_ino = std::fs::metadata(format!("/proc/{new_pid}/exe")).unwrap().ino();
        let disk_ino = std::fs::metadata(&installed).unwrap().ino();
        assert_eq!(live_ino, disk_ino, "the restarted daemon still runs the replaced inode");
    }

    let _ = run(&dir, &installed, &["down", "--yes"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An attached `tunlion up` owns its terminal: restart says what it can and
/// cannot do instead of silently changing or stopping it.
#[cfg(unix)]
#[test]
fn restart_does_not_silently_stop_or_convert_an_attached_daemon() {
    let dir = fresh("attached");
    setup(&dir, &bin());
    let notify_path = dir.join("notify.sock");
    let notify = std::os::unix::net::UnixDatagram::bind(&notify_path).expect("bind NOTIFY_SOCKET");
    notify.set_read_timeout(Some(std::time::Duration::from_secs(30))).unwrap();
    let mut child = Command::new(bin())
        .env("TUNLION_CONFIG_DIR", dir.join("cfg"))
        .env("HOME", dir.join("home"))
        .env("TUNLION_NONINTERACTIVE", "1")
        .env("NOTIFY_SOCKET", &notify_path)
        .env_remove("TUNLION_READY_FD")
        .args(["up", "--userspace", "--server", "http://127.0.0.1:1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn attached up");
    let mut ready = false;
    let mut buf = [0u8; 256];
    while let Ok(n) = notify.recv(&mut buf) {
        if String::from_utf8_lossy(&buf[..n]).lines().any(|l| l == "READY=1") {
            ready = true;
            break;
        }
    }
    assert!(ready, "attached up never became ready");
    let pid: u32 = std::fs::read_to_string(dir.join("cfg/up.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let (code, out, err) = text(&run(&dir, &bin(), &["restart", "--yes"]));
    let still = child.try_wait().unwrap().is_none();
    assert_ne!(code, Some(0), "restart should refuse an attached daemon: {out}\n{err}");
    assert!(still, "the attached daemon was stopped");
    let all = format!("{out}\n{err}");
    assert!(all.contains("attached"), "does not say it is attached: {all}");
    assert!(all.contains("cannot start an attached daemon"), "does not say what it cannot do: {all}");
    assert_eq!(std::fs::read_to_string(dir.join("cfg/up.pid")).unwrap().trim().parse::<u32>().unwrap(), pid);
    let _ = run(&dir, &bin(), &["down", "--yes"]);
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
