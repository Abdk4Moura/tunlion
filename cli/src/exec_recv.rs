//! CLI process adapter for the library's `exec-open` state machine.
//!
//! The protocol, admission and serve loop moved to
//! `filament_peerloop::shell::exec_server` (feature `exec-server`). What stays
//! here is exactly the machine-bound half: the daemon's PATH/env/home facts,
//! the platform account drop, the real spawn with its process group /
//! parent-death / job-object containment, and the served-group record that
//! lets the next daemon end a tree a SIGKILLed one left behind.
//!
//! Nothing in this file decides a frame, an ack, a sid, a pump or a
//! cancellation rule; those are the library's, single-sourced.

#[cfg(feature = "exec-server")]
use filament_peerloop::l2::mux::TreeSignal;
#[cfg(feature = "exec-server")]
use filament_peerloop::shell::exec::{
    ExecChild, ExecExit, ExecProcess, ExecSpawnSpec, ExecUserContext,
};
#[cfg(feature = "exec-server")]
use std::path::Path;
#[cfg(feature = "exec-server")]
use std::path::PathBuf;
#[cfg(feature = "exec-server")]
use tokio::io::{AsyncRead, AsyncWrite};

/// Where the daemon records the process groups it is serving for `exec`, in
/// its runtime directory (`platform::daemon_runtime_dir`): runtime state, not
/// config. A daemon killed with SIGKILL (or one that crashed) runs
/// none of its own cleanup, so whatever a served command forked would live on
/// under init; the next daemon reads this at startup and ends what is left.
/// One line per group: `<pgid> <boot token> <leader start token or ->`.
pub(crate) const SERVED_GROUPS_FILE: &str = "exec.groups";

#[cfg(feature = "exec-server")]
pub(crate) fn served_groups_path() -> PathBuf {
    crate::platform::daemon_runtime_dir().join(SERVED_GROUPS_FILE)
}

/// The live record, keyed by group id. Rewritten whole (atomically) on every
/// change, so the file never holds a half line.
#[cfg(feature = "exec-server")]
static SERVED_GROUPS: std::sync::Mutex<std::collections::BTreeMap<u32, String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(feature = "exec-server")]
fn persist_served_groups(groups: &std::collections::BTreeMap<u32, String>) {
    #[cfg(test)]
    PERSISTED_ON.with(|t| t.set(true));
    let path = served_groups_path();
    if groups.is_empty() {
        let _ = std::fs::remove_file(&path);
        return;
    }
    let body: String = groups.values().map(|l| format!("{l}\n")).collect();
    // Replaced atomically, not forced to disk: the record is for a daemon
    // that was killed (the page cache keeps the rename), and after a crash
    // of the machine every group it names is gone and its boot token no
    // longer matches (`leftover_group`). The command it names waits for
    // this write before it runs, so an fsync here was paid by every exec.
    if let Err(e) = crate::platform::SecretFile::write_for_this_boot(&path, body.as_bytes()) {
        crate::ui::trace(&format!(
            "exec: could not record served process groups in {}: {e}",
            path.display()
        ));
    }
}

/// One served group's entry in the record, removed when the session ends by
/// any path (the guard drops with the served child).
#[cfg(feature = "exec-server")]
struct ServedGroup(u32, #[allow(dead_code)] filament_peerloop::served_procs::RootGuard);

#[cfg(feature = "exec-server")]
impl ServedGroup {
    fn record(pgid: u32) -> ServedGroup {
        // Lockdown ends this session's whole tree from its recorded ids, for
        // as long as the session lives (the guard is the second field).
        let root = filament_peerloop::served_procs::record_root(pgid);
        // Without a boot token a recorded number could not be trusted at the
        // next start, so the sweep ignores it; recording it anyway is harmless.
        let boot = crate::platform::boot_token().unwrap_or_else(|| "-".into());
        let start = crate::platform::process_start_token(pgid).unwrap_or_else(|| "-".into());
        if let Ok(mut g) = SERVED_GROUPS.lock() {
            g.insert(pgid, format!("{pgid} {boot} {start}"));
            persist_served_groups(&g);
        }
        ServedGroup(pgid, root)
    }
}

#[cfg(feature = "exec-server")]
impl Drop for ServedGroup {
    fn drop(&mut self) {
        if let Ok(mut g) = SERVED_GROUPS.lock() {
            g.remove(&self.0);
        }
        // A session ends here on a runtime worker (its serve task), right
        // after it wrote its last frames. The rewrite is file IO that waits
        // on the filesystem's journal while the store's fsyncs commit: it
        // held the worker 300 ms and more, and the link's connection driver,
        // woken onto that worker by those frames, sent nothing meanwhile (a
        // warm exec's close reached the caller 350 to 460 ms late on a CI
        // runner). So it runs on a blocking thread, with the record as it is
        // then: a later change rewrites it again, in lock order.
        let rewrite = || {
            if let Ok(g) = SERVED_GROUPS.lock() {
                persist_served_groups(&g);
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn_blocking(rewrite);
            }
            Err(_) => rewrite(),
        }
    }
}

/// Tests: whether this thread rewrote the served-group record.
#[cfg(all(test, feature = "exec-server"))]
thread_local! {
    static PERSISTED_ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Should a recorded line be killed now? Only a group from THIS boot, and
/// only when its number cannot have been handed to someone else: a live
/// process holding the leader's pid with a different start time proves the
/// pid was reused, and a pid is reused only once its old group is empty.
#[cfg_attr(not(feature = "exec-server"), allow(dead_code))]
fn leftover_group(
    line: &str,
    boot: &str,
    start_now: impl Fn(u32) -> Option<String>,
) -> Option<u32> {
    let mut f = line.split_whitespace();
    let pgid: u32 = f.next()?.parse().ok()?;
    let rec_boot = f.next()?;
    let rec_start = f.next()?;
    if pgid <= 1 || rec_boot == "-" || rec_boot != boot {
        return None;
    }
    match start_now(pgid) {
        Some(now) if rec_start != "-" && now != rec_start => None,
        _ => Some(pgid),
    }
}

/// End every served group a previous daemon left behind, then clear the
/// record. Called once at startup, after the single-instance lock is held and
/// before anything is served, so nothing in the file can be a live session of
/// this daemon. Returns how many groups were still alive and were killed.
#[cfg(feature = "exec-server")]
pub(crate) fn kill_leftover_groups() -> usize {
    let path = served_groups_path();
    let Ok(body) = std::fs::read_to_string(&path) else {
        return 0;
    };
    let mut killed = 0;
    if let Some(boot) = crate::platform::boot_token() {
        for line in body.lines() {
            let Some(pgid) = leftover_group(line, &boot, crate::platform::process_start_token)
            else {
                continue;
            };
            if crate::platform::process_group_alive(pgid)
                && crate::platform::signal_process_group(pgid, TreeSignal::Kill).unwrap_or(false)
            {
                killed += 1;
            }
        }
    }
    let _ = std::fs::remove_file(&path);
    killed
}

/// Reduced builds compile no exec backend, so there is never a record of a
/// group this process served.
#[cfg(not(feature = "exec-server"))]
pub(crate) fn kill_leftover_groups() -> usize {
    0
}

/// Resolve `program` the way the CHILD would: an absolute or relative path
/// (anything containing a separator) is used as-is; a bare name is looked up
/// on the account's default PATH (`platform::account_environment`). Returns None when unresolvable, so the
/// caller refuses instead of spawning something surprising. Runs BEFORE the
/// child env is cleared, which removes PATH from the child's environment.
#[cfg(feature = "exec-server")]
pub(crate) fn resolve_in_path(program: &str) -> Option<PathBuf> {
    if program.is_empty() {
        return None;
    }
    if program.contains('/') || program.contains('\\') {
        return Some(PathBuf::from(program));
    }
    // The PATH the child will run with: the account's default as it is NOW
    // (a tool installed or a PATH edit made after the daemon started is
    // found), never the daemon's own start-time PATH. Windows with no account
    // block keeps the daemon PATH it used before (the filtered fallback);
    // Unix falls back to the standard path, as sshd has none to copy.
    let account = crate::platform::account_environment().unwrap_or_default();
    let path = filament_peerloop::shell::user_env::path_of(&account)
        .map(str::to_string)
        .or_else(crate::platform::daemon_path)
        .unwrap_or_else(|| filament_peerloop::shell::user_env::UNIX_DEFAULT_PATH.to_string());
    resolve_on(program, &path)
}

/// Resolve a bare `program` on `path` (an explicit `--env PATH`, or the
/// account default above).
#[cfg(feature = "exec-server")]
pub(crate) fn resolve_on(program: &str, path: &str) -> Option<PathBuf> {
    if program.is_empty() {
        return None;
    }
    if program.contains('/') || program.contains('\\') {
        return Some(PathBuf::from(program));
    }
    for dir in std::env::split_paths(path) {
        if let Some(p) = resolve_bare_in(&dir, program) {
            return Some(p);
        }
    }
    None
}

/// Candidate spellings of a bare program name in one directory: the name
/// itself, plus (Windows only) each PATHEXT suffix in order. Pure so the
/// ordering is unit-testable on every platform; only used on Windows
/// (allowed dead elsewhere so the unix build stays warning-neutral).
#[cfg(feature = "exec-server")]
#[cfg_attr(not(windows), allow(dead_code))]
fn pathext_candidates(program: &str, exts: &str) -> Vec<String> {
    let mut out = vec![program.to_string()];
    for ext in exts.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        out.push(format!("{program}{ext}"));
    }
    out
}

/// Resolve a bare name inside one PATH directory. Unix: the name itself.
/// Windows: the name itself, then PATHEXT suffixes (.EXE etc.) so `rsync`
/// finds `rsync.exe` -- still a direct spawn of the resolved path, never a
/// shell lookup, so argv exactness is unaffected.
#[cfg(all(feature = "exec-server", windows))]
fn resolve_bare_in(dir: &std::path::Path, program: &str) -> Option<PathBuf> {
    let exts = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    for name in pathext_candidates(program, &exts) {
        let candidate = dir.join(&name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Resolve a bare name inside one PATH directory (non-Windows): the name
/// itself, unchanged from the original loop.
#[cfg(all(feature = "exec-server", not(windows)))]
fn resolve_bare_in(dir: &std::path::Path, program: &str) -> Option<PathBuf> {
    let candidate = dir.join(program);
    if is_executable(&candidate) {
        return Some(candidate);
    }
    None
}

#[cfg(all(feature = "exec-server", unix))]
fn is_executable(p: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.is_file()
        && p.metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

#[cfg(all(feature = "exec-server", not(unix)))]
fn is_executable(p: &std::path::Path) -> bool {
    p.is_file()
}

/// The CLI's process primitive. Stateless: every process fact is read at the
/// moment the library asks, exactly where the old handler read it.
#[cfg(feature = "exec-server")]
pub(crate) struct CliExecProcess;

#[cfg(feature = "exec-server")]
impl ExecProcess for CliExecProcess {
    fn resolve_program(&self, program: &str) -> Option<PathBuf> {
        resolve_in_path(program)
    }

    fn daemon_environment(&self) -> Vec<(String, String)> {
        std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect()
    }

    fn resolve_program_on(&self, program: &str, path: &str) -> Option<PathBuf> {
        resolve_on(program, path)
    }

    fn account_environment(&self) -> Result<Vec<(String, String)>, String> {
        crate::platform::account_environment()
    }

    fn user_context(&self, user: Option<&str>) -> Result<ExecUserContext, String> {
        crate::platform::Paths::exec_user_context(user)
    }

    fn user_drop_argv(
        &self,
        program: &Path,
        args: &[String],
        user: &str,
    ) -> Result<Vec<String>, String> {
        crate::platform::Paths::exec_as_user_argv(&program.to_string_lossy(), args, Some(user))
    }

    fn spawn(&self, spec: ExecSpawnSpec) -> Result<Box<dyn ExecChild>, String> {
        let mut cmd = crate::platform::tokio_command(&spec.program);
        cmd.args(&spec.args)
            .current_dir(&spec.cwd)
            .env_clear()
            .envs(spec.env)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        // A group of its own, so ending the session ends everything the
        // command started (`sh -c 'a | b'`, a script's children), not only
        // its leader.
        crate::platform::own_process_group(&mut cmd);
        // And not one that outlives the daemon: a daemon killed with SIGKILL
        // runs none of the session cleanup, which left a remote `sleep`
        // running under init across a fresh `up`.
        crate::platform::die_with_daemon(&mut cmd);
        // Backstop for a task that ends abnormally (panic, abort): the leader
        // dies with it rather than outliving the daemon's record of it.
        cmd.kill_on_drop(true);
        // The leader's pid is its group id (own_process_group). Recorded
        // before the child can run any of the program and kept until the
        // child is dropped, so a daemon that dies at any point after the fork
        // has its leftovers ended by the next one (kill_leftover_groups).
        let (child, served) = crate::platform::spawn_recorded(&mut cmd, ServedGroup::record)
            .map_err(|e| e.to_string())?;
        crate::platform::contain_with_daemon(&child);
        Ok(Box::new(CliExecChild {
            pgid: child.id(),
            child,
            _served: served,
        }))
    }

    fn test_expiry_close_first(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        {
            std::env::var("TUNLION_TEST_EXPIRY_CLOSE_FIRST").is_ok()
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            false
        }
    }
}

#[cfg(feature = "exec-server")]
struct CliExecChild {
    child: tokio::process::Child,
    pgid: Option<u32>,
    _served: Option<ServedGroup>,
}

#[cfg(feature = "exec-server")]
#[async_trait::async_trait]
impl ExecChild for CliExecChild {
    fn take_stdin(&mut self) -> Option<Box<dyn AsyncWrite + Unpin + Send>> {
        self.child
            .stdin
            .take()
            .map(|s| Box::new(s) as Box<dyn AsyncWrite + Unpin + Send>)
    }

    fn take_stdout(&mut self) -> Option<Box<dyn AsyncRead + Unpin + Send>> {
        self.child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn AsyncRead + Unpin + Send>)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn AsyncRead + Unpin + Send>> {
        self.child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn AsyncRead + Unpin + Send>)
    }

    async fn wait(&mut self) -> std::io::Result<ExecExit> {
        self.child.wait().await.map(ExecExit::from_std)
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExecExit>> {
        self.child.try_wait().map(|s| s.map(ExecExit::from_std))
    }

    fn start_kill(&mut self) {
        let _ = self.child.start_kill();
    }

    fn signal_group(&self, sig: TreeSignal) -> bool {
        self.pgid
            .map(|g| crate::platform::signal_process_group(g, sig).unwrap_or(false))
            .unwrap_or(false)
    }

    fn group_alive(&self) -> bool {
        self.pgid.is_some_and(crate::platform::process_group_alive)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The served-group record is runtime state: in the daemon's runtime
    /// directory, never in the config directory, so a served command that
    /// waits for its record before it runs never waits on the config
    /// filesystem's journal (a 162 ms spawn on a CI runner, during a full IO
    /// stall).
    #[cfg(feature = "exec-server")]
    #[test]
    fn a_served_command_starts_without_waiting_on_the_config_filesystem() {
        let cfg = crate::tests::scratch_config_dir("served-groups-runtime");
        let record = served_groups_path();
        let config = crate::settings::config_dir();
        assert!(!record.starts_with(&config), "the record {} is in the config dir {}", record.display(), config.display());
        assert!(record.starts_with(crate::platform::daemon_runtime_dir()));
        drop(cfg);
    }

    /// Where the runtime directory goes, from its inputs.
    #[test]
    fn the_runtime_directory_is_the_accounts_runtime_filesystem() {
        use crate::platform::{runtime_base, RuntimeBase};
        let tmp = std::path::Path::new("/tmp");
        let os = |s: &str| std::ffi::OsString::from(s);
        // systemd's RUNTIME_DIRECTORY, when it names an absolute path (one
        // made absolute on this platform: `/run/tunlion` names no drive, so
        // Windows does not take it for absolute and ignores it).
        let given = std::env::temp_dir().join("given-runtime");
        assert_eq!(runtime_base(Some(given.as_os_str()), None, Some(1000), tmp), RuntimeBase::Own(given.clone()));
        if cfg!(windows) {
            assert_eq!(runtime_base(Some(&os("/run/tunlion")), None, Some(1000), tmp), RuntimeBase::Own(tmp.join("tunlion")), "a path with no drive is not absolute on Windows");
        } else {
            assert_eq!(runtime_base(Some(&os("/run/tunlion")), None, Some(1000), tmp), RuntimeBase::Own("/run/tunlion".into()));
        }
        if cfg!(target_os = "linux") {
            assert_eq!(runtime_base(None, Some(&os("/run/user/1000")), Some(1000), tmp), RuntimeBase::Own("/run/user/1000/tunlion".into()));
            assert_eq!(runtime_base(None, None, Some(0), tmp), RuntimeBase::Own("/run/tunlion".into()));
            assert_eq!(runtime_base(None, None, Some(1000), tmp), RuntimeBase::Shared("/tmp/tunlion-1000".into()));
            assert_eq!(runtime_base(None, Some(&os("relative")), Some(1000), tmp), RuntimeBase::Shared("/tmp/tunlion-1000".into()), "a relative XDG_RUNTIME_DIR is ignored");
        }
        assert_ne!(crate::platform::config_digest("/a".as_ref()), crate::platform::config_digest("/b".as_ref()));
        // The gates derive it the same way (exec-gates `served_record`:
        // `printf %s DIR | sha256sum | cut -c1-16`).
        assert_eq!(crate::platform::config_digest("/tmp/x".as_ref()), "2e56aa36f538b33b");
    }

    /// A session that ends on the runtime leaves the record's rewrite to a
    /// blocking thread: the thread that dropped it did no file IO.
    #[cfg(feature = "exec-server")]
    #[test]
    fn a_served_group_ends_without_file_io_on_the_runtime() {
        let _cfg = crate::tests::scratch_config_dir("served-groups-drop");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let g = ServedGroup(4_000_001, filament_peerloop::served_procs::record_root(u32::MAX));
            PERSISTED_ON.with(|t| t.set(false));
            drop(g);
            assert!(!PERSISTED_ON.with(|t| t.get()), "the session's end rewrote the record on the runtime");
        });
    }

    /// The startup sweep kills only a group it can still vouch for: this boot,
    /// and a leader pid that was not handed to someone else since.
    #[test]
    fn leftover_sweep_kills_only_what_is_still_ours() {
        let gone = |_: u32| None;
        let same = |_: u32| Some("777".to_string());
        let reused = |_: u32| Some("999".to_string());
        // Leader dead (PDEATHSIG), group survivors remain: kill.
        assert_eq!(
            leftover_group("4242 boot-a 777", "boot-a", gone),
            Some(4242)
        );
        // Leader still running (no PDEATHSIG, e.g. macOS): kill.
        assert_eq!(
            leftover_group("4242 boot-a 777", "boot-a", same),
            Some(4242)
        );
        // Pid reused by an unrelated process: its old group is empty, skip.
        assert_eq!(leftover_group("4242 boot-a 777", "boot-a", reused), None);
        // Another boot, or no boot token at all: never trusted.
        assert_eq!(leftover_group("4242 boot-a 777", "boot-b", gone), None);
        assert_eq!(leftover_group("4242 - 777", "-", gone), None);
        // init and malformed lines are never targets.
        assert_eq!(leftover_group("1 boot-a 777", "boot-a", gone), None);
        assert_eq!(leftover_group("0 boot-a -", "boot-a", gone), None);
        assert_eq!(leftover_group("x boot-a 777", "boot-a", gone), None);
        assert_eq!(leftover_group("4242 boot-a", "boot-a", gone), None);
        // No recorded start time: the boot match is all there is.
        assert_eq!(
            leftover_group("4242 boot-a -", "boot-a", reused),
            Some(4242)
        );
    }

    #[cfg(feature = "exec-server")]
    #[test]
    fn pathext_candidates_bare_first_then_suffixes_in_order() {
        assert_eq!(
            pathext_candidates("rsync", ".COM;.EXE;.BAT;.CMD"),
            vec!["rsync", "rsync.COM", "rsync.EXE", "rsync.BAT", "rsync.CMD"]
        );
        assert_eq!(pathext_candidates("rsync", ""), vec!["rsync"]);
        assert_eq!(
            pathext_candidates("run", " .EXE ; ; .BAT "),
            vec!["run", "run.EXE", "run.BAT"]
        );
    }

    #[cfg(feature = "exec-server")]
    #[test]
    fn resolve_absolute_passthrough_and_missing() {
        assert_eq!(
            resolve_in_path("/bin/true"),
            Some(PathBuf::from("/bin/true"))
        );
        assert_eq!(
            resolve_in_path("definitely-not-a-filament-binary-xyz"),
            None
        );
        assert_eq!(resolve_in_path(""), None);
    }

    #[cfg(all(unix, feature = "exec-server"))]
    #[test]
    fn live_spawn_reports_real_exit_code() {
        let Some(sh) = resolve_in_path("sh") else {
            return;
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let status = rt.block_on(async {
            crate::platform::tokio_command(&sh)
                .arg("-c")
                .arg("exit 41")
                .status()
                .await
                .unwrap()
        });
        assert_eq!(ExecExit::from_std(status).wire_code(), Some(41));
    }

    fn open_fds() -> usize {
        std::fs::read_dir("/dev/fd").expect("/dev/fd").count()
    }

    /// Finished exec sessions and shells give back every descriptor: the
    /// three stdio pipes, spawn_recorded's two gate pipes, the served-group
    /// record, and a shell's pseudoterminal pair. Counted in a process of its
    /// own (this test binary run again for this one test), because the other
    /// tests open files concurrently.
    #[cfg(all(unix, feature = "exec-server"))]
    #[test]
    fn finished_exec_and_shell_sessions_leave_no_descriptors() {
        const CHILD: &str = "TUNLION_TEST_FD_COUNT_CHILD";
        const NAME: &str = "exec_recv::tests::finished_exec_and_shell_sessions_leave_no_descriptors";
        if std::env::var_os(CHILD).is_none() {
            let dir = std::env::temp_dir().join(format!("tunlion-fd-count-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let out = crate::platform::command(std::env::current_exe().unwrap())
                .args([NAME, "--exact", "--test-threads=1", "--nocapture"])
                .env(CHILD, "1")
                .env("TUNLION_TEST_SUBPROCESS", "1")
                .env("TUNLION_CONFIG_DIR", &dir)
                .output()
                .unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success(), "{text}");
            assert!(text.contains("1 passed"), "the counting run did not run: {text}");
            return;
        }
        const ROUNDS: usize = 20;
        const SLACK: usize = 2;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let exec_once = || {
            rt.block_on(async {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let spec = ExecSpawnSpec {
                    program: "/bin/sh".into(),
                    args: vec!["-c".into(), "cat; echo e >&2".into()],
                    cwd: std::env::temp_dir(),
                    env: vec![("PATH".into(), "/usr/bin:/bin".into())],
                };
                let mut child = CliExecProcess.spawn(spec).expect("spawn");
                let mut stdin = child.take_stdin().unwrap();
                stdin.write_all(b"hi").await.unwrap();
                drop(stdin);
                let (mut out, mut err) = (Vec::new(), Vec::new());
                child.take_stdout().unwrap().read_to_end(&mut out).await.unwrap();
                child.take_stderr().unwrap().read_to_end(&mut err).await.unwrap();
                assert_eq!(child.wait().await.unwrap().wire_code(), Some(0));
                assert_eq!((out.as_slice(), err.as_slice()), (&b"hi"[..], &b"e\n"[..]));
            })
        };
        let shell_once = || {
            use std::io::Read as _;
            let argv = vec!["/bin/sh".to_string(), "-c".to_string(), "echo hi".to_string()];
            let (mut reader, writer, mut control) =
                crate::platform::pty::spawn_shell(&argv, 80, 24, "xterm").expect("pty spawn");
            let mut buf = [0u8; 256];
            // EOF, or EIO once the shell's side closes (Linux).
            while matches!(reader.read(&mut buf), Ok(n) if n > 0) {}
            control.end();
            drop((reader, writer, control));
        };
        // Warm up: the runtime's signal and reaper state open lazily.
        exec_once();
        shell_once();
        let baseline = open_fds();
        for _ in 0..ROUNDS {
            exec_once();
        }
        let after_exec = open_fds();
        for _ in 0..ROUNDS {
            shell_once();
        }
        let after_shell = open_fds();
        assert!(after_exec <= baseline + SLACK, "{ROUNDS} finished execs left {after_exec} open (baseline {baseline})");
        assert!(after_shell <= baseline + SLACK, "{ROUNDS} finished shells left {after_shell} open (baseline {baseline})");
    }
}
