//! `tunlion up` / `tunlion logs`, lifted out of `main.rs`.
//!
//! `up_cmd` installs and starts the receiver (including the service-manager and
//! shell-policy paths, and the already-running case that follows the daemon's
//! log), and `logs_cmd` tails that log. Both spawn; `up_cmd` also carries one
//! in-body `#[cfg(target_os = "windows")]` and `logs_cmd` a function-local
//! `use tokio::io::{AsyncBufReadExt, AsyncSeekExt}` plus its own
//! `macro_rules! detached`, all of which travel with the bodies.
//!
//! Everything else here is imported from the crate root and stays where it was:
//! `daemon_alive` (fourteen call sites in thirteen functions), `recv_cmd`,
//! `detach_up`, the pidfile helpers and the shell-policy helpers. No item is
//! promoted for this move -- a private crate-root item is already visible to a
//! descendant module like this one.
use crate::{
    ServiceManager, ShellPolicy, daemon_alive, detach_up, direct, dlog, drop_dir,
    install_system_service, platform, recv_cmd, require_shell_owner_ack,
    service_manager_for_pid, settings, shell_grant_names, shell_root_note, sshkeys, subnet_forward,
    ui, write_pidfile,
};
use anyhow::{Result, bail};
use std::path::PathBuf;
use std::time::Duration;

/// Every `up` option that changes what the DAEMON does, as the user typed it.
///
/// `up --install`, `up --install --system`, `up --detach` and the elevated
/// re-run all start a SECOND process, and that process only knows what is in
/// its argv. Each path used to build that argv by hand from whichever flags its
/// author thought of: `--install` carried the shell posture and nothing else,
/// `--detach` carried `--server`/`--dir` and nothing else. `up --install
/// --userspace --no-relay` installed a service that used the kernel overlay
/// and the relay, with no message. Now there is one list, built here, and
/// `up_flags_round_trip_through_the_daemon_argv` fails the build when an `up`
/// flag is neither forwarded nor named as launch-only.
///
/// Values are the RAW flags, not flags merged with settings: the daemon reads
/// the settings itself on every start, so baking `set shell on` into a unit
/// would make a later `set shell off` silently not apply to the service.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DaemonOpts {
    /// `--server` (or TUNLION_SERVER) when it is not the default. A service
    /// does not inherit this shell's environment, so an env value is forwarded
    /// as a flag.
    pub(crate) server: Option<String>,
    pub(crate) relay: bool,
    pub(crate) no_relay: bool,
    pub(crate) name_as: Option<String>,
    pub(crate) dir: Option<PathBuf>,
    pub(crate) userspace: bool,
    pub(crate) shell: bool,
    pub(crate) shell_only: Option<String>,
    pub(crate) shell_program: Option<String>,
    pub(crate) shell_user: Option<String>,
    pub(crate) i_know: bool,
    pub(crate) no_proxy_fallback: bool,
}

impl DaemonOpts {
    /// The daemon options of a parsed `up` invocation; `None` for any other
    /// command.
    pub(crate) fn from_cli(cli: &crate::Cli) -> Option<DaemonOpts> {
        let Some(crate::Cmd::Up {
            install: _,
            detach: _,
            system: _,
            install_system: _,
            userspace,
            dir,
            // Deliberately not forwarded to the daemon: the join happens in
            // this process, before the daemon is spawned.
            auth_key: _,
            auth_key_file: _,
            shell,
            shell_only,
            shell_program,
            shell_user,
            i_know,
            no_proxy_fallback,
        }) = &cli.cmd
        else {
            return None;
        };
        Some(DaemonOpts {
            server: (cli.server != crate::DEFAULT_SERVER).then(|| cli.server.clone()),
            relay: cli.relay,
            no_relay: cli.no_relay,
            name_as: cli.name_as.clone(),
            dir: dir.clone(),
            userspace: *userspace,
            shell: *shell,
            shell_only: shell_only.clone(),
            shell_program: shell_program.clone(),
            shell_user: shell_user.clone(),
            i_know: *i_know,
            no_proxy_fallback: *no_proxy_fallback,
        })
    }

    /// The argv (without the program) that starts a daemon with these
    /// options: `["up", "--flag", "--key=value", ...]`. Values use the
    /// `--key=value` form so one that starts with `-` cannot be read as a flag.
    pub(crate) fn daemon_argv(&self) -> Vec<String> {
        let mut a: Vec<String> = vec!["up".into()];
        let val = |a: &mut Vec<String>, k: &str, v: &Option<String>| {
            if let Some(v) = v {
                a.push(format!("--{k}={v}"));
            }
        };
        val(&mut a, "server", &self.server);
        if self.relay {
            a.push("--relay".into());
        }
        if self.no_relay {
            a.push("--no-relay".into());
        }
        val(&mut a, "name-as", &self.name_as);
        let dir = self.dir.as_ref().map(|d| d.to_string_lossy().into_owned());
        val(&mut a, "dir", &dir);
        if self.userspace {
            a.push("--userspace".into());
        }
        if self.shell {
            a.push("--shell".into());
        }
        val(&mut a, "shell-only", &self.shell_only);
        val(&mut a, "shell-program", &self.shell_program);
        val(&mut a, "shell-user", &self.shell_user);
        if self.i_know {
            a.push("--i-know".into());
        }
        if self.no_proxy_fallback {
            a.push("--no-proxy-fallback".into());
        }
        a
    }
}

/// How `up` was asked to run, as opposed to what the daemon does.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct UpMode {
    pub(crate) install: bool,
    pub(crate) system: bool,
    pub(crate) detach: bool,
    /// Internal: this process IS the elevated re-run; install and exit.
    pub(crate) install_system: bool,
}

/// The Windows shell plane's two startup variables. `win_pty::ShellPrivilege`
/// reads `TUNLION_SHELL_PRIVILEGE` (`owner-equivalent`, anything else =
/// standard) and `win_pty::spawn` reads `TUNLION_SHELL_OWNER_ACK` (`1`).
pub(crate) const SHELL_PRIVILEGE_ENV: &str = "TUNLION_SHELL_PRIVILEGE";
pub(crate) const SHELL_OWNER_ACK_ENV: &str = "TUNLION_SHELL_OWNER_ACK";

/// What `up` must put in the daemon's environment, from the flags the daemon
/// will run with. `None` means REMOVE the variable.
///
/// Derived from the flags and not from the current environment: an
/// owner-equivalent ACK is a choice made by THIS invocation, and a daemon must
/// not inherit one from whatever terminal (or parent `up`) started it. `--i-know`
/// alone is not enough either: without `--shell`/`--shell-only` the policy stays
/// `Granted` (only devices explicitly granted shell are served), so it never
/// claims owner-equivalence.
pub(crate) fn shell_privilege_env(
    shell_enabled: bool,
    i_know: bool,
) -> [(&'static str, Option<&'static str>); 2] {
    if shell_enabled && i_know {
        [
            (SHELL_PRIVILEGE_ENV, Some("owner-equivalent")),
            (SHELL_OWNER_ACK_ENV, Some("1")),
        ]
    } else {
        [
            (SHELL_PRIVILEGE_ENV, Some("standard")),
            (SHELL_OWNER_ACK_ENV, None),
        ]
    }
}

/// Apply [`shell_privilege_env`] to this process before the daemon can spawn a
/// shell. The daemon usually IS this process (`up` runs `recv_cmd` in-body).
/// The two paths that start another one -- `--detach` (a child via
/// `spawn_detached`, which inherits this environment) and the Windows logon
/// autostart (an HKCU Run entry that re-runs the same argv) -- either inherit
/// it or re-derive it from the forwarded `--i-know`.
fn apply_shell_privilege_env(shell_enabled: bool, i_know: bool) {
    for (key, value) in shell_privilege_env(shell_enabled, i_know) {
        // SAFETY: this runs at the top of `up`, before the daemon is spawned or
        // starts serving, and `up` writes no other environment variable. (The
        // tokio runtime's worker threads already exist, so a library calling
        // `getenv` from another thread at this instant would still race; nothing
        // on the `up` path does. `set_var` is unsafe for exactly that reason in
        // edition 2024.)
        unsafe {
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

/// The Windows half of the startup shell gate.
///
/// `--shell-user` is NOT implemented on Windows (no S4U, no
/// `CreateProcessWithLogonW`), and it used to only warn and then serve the
/// shell as this process's account, which is the opposite of what was asked.
/// It is a refusal now, with OR without `--shell`: a daemon without `--shell`
/// still serves devices that were explicitly granted shell (`Granted` policy +
/// a grant turns L2 on), and those sessions would silently run as this account
/// while the flag named another one.
///
/// `--shell` without `--i-know` is the STANDARD plane, not an error: the PTY
/// uses the linked medium token when the daemon is elevated, and
/// `win_pty::spawn` refuses when there is no such token. `--i-know` is what
/// selects owner-equivalence (see [`shell_privilege_env`]).
pub(crate) fn windows_shell_startup_gate(shell_user: Option<&str>) -> Result<()> {
    if let Some(user) = shell_user {
        bail!(
            "--shell-user {user} is not implemented on Windows. Running a shell as another \
             account needs CreateProcessAsUser (SE_INCREASE_QUOTA_NAME / \
             SE_ASSIGNPRIMARYTOKEN_NAME) or CreateProcessWithLogonW (the target's password); \
             neither is wired up. Refusing rather than serving the shell as this process's \
             account and calling it {user}. Start tunlion from {user}'s own session, or use \
             `runas /user:{user} tunlion ...`."
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn up_cmd(
    server: &str,
    mode: UpMode,
    daemon: &DaemonOpts,
    dir: Option<PathBuf>,
    caps: &crate::UiCapability,
    auth_key: Option<zeroize::Zeroizing<String>>,
    relay: bool,
    shell: bool,
    shell_only: Option<String>,
    shell_program: Option<String>,
    shell_user: Option<String>,
    i_know: bool,
    no_proxy_fallback: bool,
) -> Result<()> {
    let UpMode {
        install,
        system,
        detach,
        install_system: install_system_flag,
    } = mode;

    // TAILSCALE-SHAPED ONBOARDING. `up` with a key is one command: join, then
    // serve. The key comes from `--auth-key`, `--auth-key-file` (or stdin) or
    // TUNLION_AUTH_KEY. A tlk_ auth key joins the access mesh; an invitation
    // joins when this machine has no identity yet. Without a key this is a
    // no-op and the existing "no identity" refusal below still fires (exit 9).
    if let Some(material) = auth_key {
        if crate::auth_keys::is_tlk(&material) {
            crate::auth_keys::up_join(server, relay, &material, caps.json).await?;
        } else if crate::identity_flow::up_needs_identity().is_some() {
            crate::identity_flow::join_cmd(caps, server, relay, None, None, None, None, Some(material))
                .await?;
        } else {
            return Err(crate::exit_codes::err(
                crate::exit_codes::ExitKind::Usage,
                crate::auth_keys::KEY_NOT_USED_HAS_IDENTITY,
            ));
        }
    }
    let daemon_argv = daemon.daemon_argv();
    // The daemon flags given explicitly (#391's raw `DaemonOpts`, before
    // settings fold in): what `up` compares against a running daemon's report.
    let launch = LaunchAsk::from_daemon_opts(daemon, server);
    let shell_enabled = shell || shell_only.is_some();
    let shell_config = settings::get_str("shell-program", None);
    let can_use_user =
        platform::Paths::shell_argv(None, shell_config.as_deref(), shell_user.as_deref()).1;
    // WINDOWS SHELL-PRIVILEGE PLANE. Set before the gate and before anything is
    // installed or spawned, so the daemon (this process, the `--detach` child
    // that inherits it, or the logon autostart re-running this argv) sees it at
    // PTY-spawn time. Unix reads neither variable, so its behavior is unchanged.
    if cfg!(windows) {
        apply_shell_privilege_env(shell_enabled, i_know);
        // The Windows plane replaces the owner-equivalent requirement with the
        // linked-medium-token default: plain `--shell` is standard, `--i-know`
        // is the explicit owner-equivalent choice, `--shell-user` is a refusal
        // (even without `--shell`, because a granted device still gets a shell).
        windows_shell_startup_gate(shell_user.as_deref())?;
        // Deliberately NO linked-token probe here. `win_pty` owns token
        // introspection (OpenProcessToken/TokenLinkedToken/DuplicateTokenEx) and
        // exposes only the pure `check_spawn_policy`; copying it into `up` would
        // give two answers that can drift apart. The standard plane therefore
        // stays per-session fail-closed in `win_pty::spawn`, and the banner below
        // says so: a LocalSystem service (no linked token) starts but serves no
        // shell, and `--i-know` is the explicit owner-equivalent escape.
    } else {
        // Unix keeps the owner-equivalent gate exactly as it was.
        require_shell_owner_ack(shell_enabled, shell_user.as_deref(), can_use_user, i_know)?;
    }
    // Internal: re-invoked after elevation (macOS's administrator prompt). Do
    // the system-level install directly and return. This process was started
    // with the same daemon flags, so its own argv is the one to install.
    if install_system_flag {
        let host = platform::ServiceHost::detect();
        let exe = std::env::current_exe()?;
        host.install_system(&exe, &daemon_argv)?;
        return Ok(());
    }
    // Before anything is installed or spawned: a daemon with no identity and
    // nothing paired serves no one (exit 9). `up --detach` used to exit 0.
    if let Some(e) = crate::identity_flow::up_needs_identity() {
        return Err(e);
    }
    // --shell-program -- persist it so the daemon picks it up (shell_argv reads
    // this from config). The env var TUNLION_SHELL is also checked independently.
    if let Some(ref prog) = shell_program {
        settings::set("shell-program", prog, None).ok();
    }
    let shell_policy = match &shell_only {
        Some(csv) => ShellPolicy::Only(
            csv.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        ),
        None if shell => ShellPolicy::All,
        None => ShellPolicy::Granted,
    };
    // `--shell-user` on Windows was warned about here and then silently not
    // applied ("the PTY will run as the current user"). The startup gate above
    // refuses it instead, so there is no fallback to describe.
    if install && system {
        return install_system_service(&daemon_argv);
    }
    if install {
        // `--install` is the USER service, everywhere, and only that. It used
        // to try a root system service first whenever elevation worked (and on
        // Linux that unit had no `User=`), so the help's "user service" was
        // true only on machines where asking for root failed. A system service
        // is `--install --system`, an explicit request.
        let host = platform::ServiceHost::detect();
        if !host.supports_install() {
            // An error, not a printed note and exit 0: a script that asked for
            // autostart did not get it, and must be able to tell.
            if cfg!(target_os = "android") {
                return Err(crate::exit_codes::err(crate::exit_codes::ExitKind::Other, platform::ANDROID_NO_INSTALL));
            }
            return Err(crate::exit_codes::err(
                crate::exit_codes::ExitKind::Other,
                "--install is not supported here: no service manager was found to start tunlion at boot. \
                 To keep receiving in the background now: tunlion up --detach",
            ));
        }
        let exe = std::env::current_exe()?;
        // macOS: the user service runs unprivileged, so its kernel overlay
        // needs the network helper. Offered first, so the service's first
        // start already finds it.
        platform::network_helper_offer(caps);
        // Linux: device names need a polkit grant for this user on tunlion0
        // (systemd-resolved refuses CAP_NET_ADMIN alone). Offered first, so
        // the service's first start can register.
        #[cfg(target_os = "linux")]
        crate::install_service::install_names_grant(
            &crate::platform::current_username().unwrap_or_else(|| "root".into()),
            unsafe { libc::geteuid() } == 0,
        );
        // An Err here names the step that failed and the command to finish by
        // hand; nothing below claims success unless this returned Ok.
        host.install_user(&exe, &daemon_argv)?;
        // #173: on Windows the background receiver is per-user (HKCU Run, no
        // elevation), matching systemd --user and the LaunchAgent.
        if cfg!(windows) {
            // #182: HKCU Run only fires at logon. The user asked for the
            // inbox NOW (the other platforms' service managers do `enable
            // --now` / bootstrap). Start the receiver now, detached, and
            // confirm it is live before printing. The detach is the SAME
            // portable operation as `up --detach` (platform::spawn_detached),
            // so the receiver's console lands in daemon.log.
            let log_path = crate::platform::Paths::config_path("daemon.log");
            let args: Vec<&str> = daemon_argv.iter().map(String::as_str).collect();
            let started = match crate::platform::spawn_detached(&exe, &args, &log_path) {
                Ok(_) => {
                    // Give the receiver a moment to write its pidfile.
                    let mut live = false;
                    for _ in 0..40 {
                        if daemon_alive().is_some() {
                            live = true;
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(250));
                    }
                    live
                }
                Err(_) => false,
            };
            if started {
                ui::say(&format!(
                    "  {} receiving now, and at every logon",
                    ui::paint(ui::Tone::Ok, ui::glyph_ok())
                ));
            } else {
                ui::say(&format!(
                    "  {} autostart installed; starting the receiver now failed, run `tunlion up`",
                    ui::paint(ui::Tone::Warn, "!")
                ));
            }
        } else {
            ui::say(&format!(
                "  {} installed as a user service (starts at login)",
                ui::paint(ui::Tone::Ok, ui::glyph_ok())
            ));
            if host == platform::ServiceHost::Systemd {
                ui::say(&format!(
                    "  {} for a machine-wide service (starts at boot, CAP_NET_ADMIN from systemd): \
                     tunlion up --install --system",
                    ui::paint(ui::Tone::Dim, "note:")
                ));
            }
        }
        #[cfg(target_os = "windows")]
        platform::add_firewall_rule(&exe);
        return Ok(());
    }
    // A process whose console IS daemon.log (the child `up --detach` spawned)
    // must never follow that log: every line it read it would append again. That
    // loop took daemon.log from 0 to 22 MB in under two seconds and filled the
    // disk when three `up --detach` raced. `detached_child` covers Windows,
    // which has no inode to compare.
    let console_log = platform::Paths::config_path("daemon.log");
    let headless = std::env::var_os(platform::DETACHED_CHILD_ENV).is_some()
        || platform::stdio_is_file(&console_log);
    if let Some(pid) = daemon_alive() {
        // A suspended daemon keeps its pid and its lock but serves nothing;
        // "already running; nothing to do" about it was false.
        if platform::process_stopped(pid) == Some(true) {
            return crate::daemon_stop::report_holder(
                crate::daemon_stop::Holder::Stopped(pid),
                &platform::Paths::config_path("up.lock"),
            );
        }
        dlog!(
            "[up] already-up: pidfile={:?} pid={pid} cmdline={:?}",
            crate::pidfile(),
            std::fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default()
        );
        // Asked of the RUNNING daemon (like `revoke`'s #244 check): its shell
        // posture comes from launch flags that never touch the settings file,
        // so only the daemon can say what it is serving.
        let running = running_daemon_status(pid).await;
        // Every other flag the daemon reports (its `launch` object) is compared
        // too: `--userspace`, `--no-relay`, `--name-as`, `--shell-program` and
        // the rest used to pass as "same settings" whenever the shell posture
        // matched, and were silently not applied.
        let verdict = already_up_verdict(&shell_policy, &launch, running.as_ref());
        // No settings back is not "different settings": a daemon whose loop is
        // wedged cannot answer at all, and calling that a conflict sent a
        // tester after flags instead of the stall. Ask once more whether it
        // answers ANYTHING; a silent one is reported as not responding.
        let responding = if running.is_some() {
            Some(true)
        } else {
            crate::ctl::daemon_responds(UP_RESPONSE_WAIT).await
        };
        if !headless && responding == Some(false) {
            let mut restart_flags = vec!["--detach".to_string()];
            restart_flags.extend(daemon_argv.iter().skip(1).cloned());
            let restart = restart_command(&restart_flags);
            ui::problem(
                &format!("a daemon is running (pid {pid}) but is not responding"),
                &not_responding_detail(&verdict),
                &[format!("stop it and start a fresh one:  {restart}")],
            );
            std::process::exit(crate::exit_codes::DAEMON_NOT_RESPONDING);
        }
        // The detached child of a racing `up --detach` lost the election to a
        // daemon that may not be answering yet, so its settings are unknown and
        // the verdict would read as a conflict (exit 10, reported by the parent
        // as a crash). The parent compared settings before spawning; the child
        // only says "already running".
        if verdict != AlreadyUp::Same && !headless {
            // Never follow the log here: that blocked forever and silently
            // dropped the flags, so `up --detach --shell` looked like it worked
            // while the daemon went on serving no shell.
            // The restart carries EVERY daemon flag this `up` was given (the
            // same argv `--detach` hands its child), not a hand-picked subset.
            let mut restart_flags = vec!["--detach".to_string()];
            restart_flags.extend(daemon_argv.iter().skip(1).cloned());
            let restart = restart_command(&restart_flags);
            let detail = match (&verdict, running.as_ref()) {
                (AlreadyUp::Differs, Some(st)) => format!(
                    "it is serving shells to {}, and this `up` asked for {}. Your flags were NOT applied.",
                    describe_running(st),
                    describe_policy(&shell_policy)
                ),
                (AlreadyUp::LaunchDiffers(diffs), _) => format!(
                    "this `up` asked for {}. Your flags were NOT applied.",
                    diffs.join(", ")
                ),
                _ => "it did not report its settings, so the flags you gave may not be in effect. Your flags were NOT applied.".to_string(),
            };
            ui::problem(
                &format!("a daemon is already running (pid {pid}) with different settings"),
                &detail,
                &[format!("to apply them, restart it:  {restart}")],
            );
            std::process::exit(ALREADY_UP_DIFFERENT_EXIT);
        }
        if detach || headless {
            // --detach never blocks: the daemon already serves exactly this.
            // Nor does the detached child (its console IS daemon.log, so
            // following the log would feed it back into itself).
            ui::say(&format!(
                "  {} daemon already running (pid {pid}) with these settings; nothing to do",
                ui::paint(ui::Tone::Ok, ui::glyph_ok())
            ));
            if headless && !detach {
                std::process::exit(UP_LOST_ELECTION_EXIT);
            }
            return Ok(());
        }
        // #192: `up` twice must not dead-end. It used to follow the running
        // daemon's log forever, which a script read as a hang; now it says
        // what runs, how to look at it, and exits with its own code.
        already_running_exit(pid);
    }
    if detach {
        // --detach: spawn the daemon in the background, redirect its console to
        // {config}/daemon.log, return to the shell. The child writes the pidfile
        // and serves detached (survives closing this terminal).
        return detach_up(&daemon_argv).await;
    }
    // SINGLE-INSTANCE ELECTION, atomic, before anything is written. The pidfile
    // check above is read-then-write: N concurrent starts all read "nobody" and
    // all proceed. The lock is held for this daemon's whole life (the guard
    // lives until `up_cmd` returns) and the kernel drops it if we die.
    let lock_path = platform::Paths::config_path("up.lock");
    let _instance = match platform::InstanceLock::try_acquire(&lock_path) {
        Ok(Some(lock)) => {
            // Name ourselves in the lock, so a loser can say which process
            // holds it instead of "already running (starting)" about nobody.
            lock.record_owner();
            lock
        }
        Ok(None) => {
            let holder = crate::daemon_stop::lock_holder(&lock_path);
            if headless {
                // The losing child of a concurrent `up --detach`: its parent
                // reports the holder itself; this line is for daemon.log.
                if let Err(e) = crate::daemon_stop::report_holder(holder, &lock_path) {
                    ui::say(&format!("  {e}"));
                }
                std::process::exit(UP_LOST_ELECTION_EXIT);
            }
            match holder {
                crate::daemon_stop::Holder::Serving(p) | crate::daemon_stop::Holder::Starting(p) => {
                    already_running_exit(p);
                }
                // A suspended holder, or one nobody can name, is not a daemon
                // to follow: say so rather than tail a log nothing writes.
                other => return crate::daemon_stop::report_holder(other, &lock_path),
            }
        }
        Err(e) => return Err(lock_error(e, &lock_path)),
    };
    // A write that died part way (a full disk, a kill) leaves `<file>.tmp.<pid>`
    // behind; nothing else ever removes them.
    let swept = platform::sweep_stale_temp_files(&crate::settings::config_dir());
    if swept > 0 {
        ui::debug(&format!("removed {swept} stale temporary file(s) from the config directory"));
    }
    // A previous daemon that died without ending its served `exec` commands
    // (kill -9, a crash) left their process groups recorded: end them now,
    // before anything is served. Only the lock holder gets here.
    let leftovers = crate::exec_recv::kill_leftover_groups();
    if leftovers > 0 {
        ui::say(&format!(
            "  ended {leftovers} remote command(s) a previous daemon left running"
        ));
    }
    let dir = drop_dir(dir);
    // The daemon's first start creates the inbox when nothing else has, and
    // this used to be a plain create_dir_all: 0755 under the usual umask, so a
    // device that joined (rather than ran init, which creates it owner-only)
    // got a world-readable inbox. Peers write here; owner-only, the same call
    // init and receive use.
    crate::platform::create_inbox_dir(&dir)?;
    write_pidfile()?;
    // Which inbox this daemon serves, so `status` and `doctor` can say when it
    // has gone missing (`up --dir` may differ from the configured one).
    // Best-effort: a status that cannot read it checks the configured inbox.
    let inbox_abs = std::path::absolute(&dir).unwrap_or_else(|_| dir.clone());
    // Owner-only and atomic like the pidfile beside it, whatever the umask.
    let _ = crate::platform::SecretFile::write_str(
        crate::recv_files::daemon_inbox_marker(),
        &format!("{}\n", inbox_abs.display()),
    );
    let granted_names = shell_grant_names();
    match &shell_policy {
        // M-2: --shell intentionally grants ALL proof-verified paired devices
        // (current AND any introduced later via pair-intro). This is a broad,
        // deliberate over-grant; --shell-only is the scoped, safer alternative.
        ShellPolicy::All => ui::say(&format!(
            "  {} seamless shell ON, ANY paired device (now or paired later) can `tunlion shell --ssh` into this machine",
            ui::paint(ui::Tone::Warn, "!"),
        )),
        ShellPolicy::Only(set) => {
            let mut names: Vec<&String> = set.iter().collect();
            names.sort();
            let list = names
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            ui::say(&format!(
                "  {} seamless shell ON for: {list}, they can `tunlion shell --ssh` into this machine",
                ui::paint(ui::Tone::Warn, "!"),
            ));
        }
        ShellPolicy::Granted if !granted_names.is_empty() => ui::say(&format!(
            "  {} seamless shell ON for: {}, they can `tunlion shell --ssh` into this machine",
            ui::paint(ui::Tone::Warn, "!"),
            granted_names.join(", "),
        )),
        ShellPolicy::Granted => {}
    }
    // Shell without a dropped account is owner-equivalent at any uid. A dropped
    // account is only safer if it cannot read TUNLION_CONFIG_DIR. Windows is
    // the exception: plain `--shell` serves the linked medium token, so it is
    // NOT owner-equivalent and must not be described as such.
    if shell_policy.enables_l2() {
        let warning = if cfg!(windows) {
            if i_know {
                format!(
                    "  {} OWNER-EQUIVALENT shell ON (--i-know): the linked-token requirement is waived, so a peer with shell can get this account's own authority (Administrator, or SYSTEM in a service), including this process's tokens and tunlion keys",
                    ui::paint(ui::Tone::Warn, "!"),
                )
            } else {
                "  note: Windows shell PTYs use the linked medium token when this daemon is elevated (the current token when it is not); they never inherit the Administrator token. A LocalSystem service has no linked token, so its shell sessions are refused -- there is no S4U fallback. --i-know would serve an owner-equivalent shell instead.".to_string()
            }
        } else {
            match shell_user.as_deref() {
                Some(user) if can_use_user => {
                    format!(
                        "  note: shell PTYs run as {user}; verify this account cannot read TUNLION_CONFIG_DIR or the drop is cosmetic"
                    )
                }
                Some(user) => {
                    format!(
                        "  {} --shell-user {user} is unsupported on this platform; the PTY runs as this process's user and has the owner's authority.",
                        ui::paint(ui::Tone::Warn, "!")
                    )
                }
                None => {
                    format!(
                        "  {} serving shell without --shell-user grants the peer the owner's authority because the PTY runs as this process's user and can read the config directory.{}",
                        ui::paint(ui::Tone::Warn, "!"),
                        shell_root_note()
                    )
                }
            }
        };
        ui::say(&warning);
    }
    // The daemon's configuration/discovery state is bound to this root. The
    // pre-warm below and the receive loop share this same instance, so the
    // public address discovered here is the one its first gather uses.
    let transport_context = crate::transport_context::for_root(&crate::settings::config_dir())?;
    // Pre-resolve our public IP off the critical path so the FIRST incoming
    // connect answers the transport-offer without an inline `/api/whoami` round
    // trip (the acceptor's gather is what the initiator waits on during
    // establishing). Best-effort, backgrounded so it never delays daemon start.
    {
        let server = server.to_string();
        let context = transport_context.clone();
        tokio::spawn(async move {
            direct::warm_public_ip(&context, &server).await;
        });
    }
    // Startup shell-key reconciliation. GATED on authoritative: in shadow the cap
    // layer gates NOTHING, so only REPORT what would be removed (it becomes part of
    // the pre-flip sample). Never delete a working key while the cap store is not
    // yet the authority, else the first `grant` on any node wipes every device that
    // has no cap grant yet.
    {
        let config_dir = crate::settings::config_dir();
        let authoritative = crate::capability::cap_authoritative();
        let revoked = crate::capability::devices_with_shell_revoked(&config_dir);
        let ak_path = sshkeys::authorized_keys_path();
        let ak_content = std::fs::read_to_string(&ak_path).unwrap_or_default();
        // Emit per-device shadow logs for the WOULD-remove devices that
        // actually have a block (avoid noise for devices without one).
        for device in &revoked {
            if sshkeys::has_block(&ak_content, device) && !authoritative {
                ui::critical(&format!(
                    "CAP-SHADOW RECONCILE (startup): WOULD remove shell key for '{device}' (cap store denies shell); NOT removing in shadow"
                ));
            }
        }
        let new_ak = crate::capability::reconcile_shell_keys(&revoked, &ak_content, authoritative);
        if new_ak != ak_content {
            if let Err(e) = crate::platform::SecretFile::write_str(&ak_path, &new_ak) {
                eprintln!("shell-key reconcile (startup): failed to write authorized_keys: {e}");
            }
        }
    }
    // From here this process IS the daemon. When its stderr is not a terminal
    // (daemon.log, the journal, a gate's redirect) every line carries an ISO
    // timestamp: a log with no times cannot be read against anything else.
    ui::set_daemon_log(!std::io::IsTerminal::is_terminal(&std::io::stderr()));
    // The daemon serves many senders and ends with none of them, so its
    // report is never emitted; it still owns its own instance rather than
    // sharing a process-global list with any embedded receive.
    let report = crate::recv_report::RecvReport::new();
    let res = recv_cmd(
        server,
        None,
        dir,
        false,
        None,
        None,
        true,
        None, // the daemon has no deadline
        None, // the daemon does not apply a one-shot expected digest
        relay,
        None,
        true,
        None,
        shell_policy,
        shell_user,
        no_proxy_fallback,
        transport_context,
        crate::host_impl::cli_log(),
        crate::host_impl::cli_host(),
        &report,
    )
    .await;
    crate::file_io::remove_pidfile();
    res
}

/// Exit status when `up` finds a daemon already running with settings other
/// than the ones asked for: distinct from a plain failure (1) so a script can
/// tell "nothing changed, restart to apply" apart from "up broke".
///
/// 10 is `DAEMON_CONFLICT` in the exit-code taxonomy (cli/src/exit_codes.rs,
/// #393), where 3 already means "unknown device". It is a literal here only
/// because this branch predates exit_codes.rs; once both have merged, switch
/// it to `exit_codes::DAEMON_CONFLICT`.
pub(crate) const ALREADY_UP_DIFFERENT_EXIT: i32 = 10;

/// One log line on STDOUT. The log is the data `logs` was asked for, so it
/// goes where a pipe reads it (`logs | grep`; `logs 2>/dev/null | wc -l` was
/// 0); the human asides (no log yet, detached) stay on stderr through `ui::`.
/// False when stdout is closed (`| head`): the caller stops, it never panics.
fn log_line_out(line: &str) -> bool {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").and_then(|()| out.flush()).is_ok()
}

/// How long `up` waits for a running daemon that did not report its settings
/// to answer anything at all before calling it not responding. On top of the
/// settings query's own wait, so a slow but live daemon is not misjudged.
const UP_RESPONSE_WAIT: Duration = Duration::from_secs(3);

/// The explanation for a daemon that holds the lock but does not answer its
/// control socket. `tunlion down` stops it even then: it escalates to a forced
/// kill after a bounded wait (`daemon_stop::await_exit`).
pub(crate) fn not_responding_detail(verdict: &AlreadyUp) -> String {
    let flags = if *verdict == AlreadyUp::Same {
        String::new()
    } else {
        " Your flags were NOT applied.".to_string()
    };
    format!(
        "it did not answer its control socket, so it may be stalled (an event loop that \
         stopped turning) and is probably serving nothing; peers will see this device \
         offline. `tunlion down` stops it, forcing it after a bounded wait.{flags}"
    )
}

/// What `up` should do about a daemon that is already running.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AlreadyUp {
    /// It already serves what was asked: nothing to apply.
    Same,
    /// It reported a different shell posture.
    Differs,
    /// It reported launch settings other than the flags given; each entry
    /// names one flag and what the daemon is actually running with.
    LaunchDiffers(Vec<String>),
    /// It did not report, and flags it cannot confirm were given.
    Unknown,
}

/// The daemon flags (other than the shell posture) this `up` was EXPLICITLY
/// given, in the effective form the daemon reports them in `cap-status`'s
/// `launch` object. Only what was asked is compared: a plain second `up` must
/// still find a daemon started with extras to be "the same" (#192), the way
/// it did before.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LaunchAsk {
    /// `--server` / TUNLION_SERVER when it is not the default.
    pub(crate) server: Option<String>,
    /// `--dir`, made absolute (the daemon reports its absolute drop dir).
    pub(crate) dir: Option<String>,
    pub(crate) relay: bool,
    pub(crate) no_relay: bool,
    pub(crate) name_as: Option<String>,
    pub(crate) userspace: bool,
    pub(crate) shell_program: Option<String>,
    pub(crate) shell_user: Option<String>,
    pub(crate) no_proxy_fallback: bool,
}

impl LaunchAsk {
    fn any(&self) -> bool {
        *self != LaunchAsk::default()
    }

    /// Asked-for flags the running daemon's `launch` report does not match,
    /// as `--flag value (running: what it uses)`.
    fn differences(&self, rep: &serde_json::Value) -> Vec<String> {
        let mut out = Vec::new();
        let s = |k: &str| rep[k].as_str().map(str::to_string);
        let mut cmp = |flag: &str, asked: &Option<String>, running: Option<String>| {
            if let Some(a) = asked {
                if running.as_deref() != Some(a.as_str()) {
                    let r = running.unwrap_or_else(|| "none".into());
                    out.push(format!("{flag} {a} (running: {r})"));
                }
            }
        };
        cmp("--server", &self.server, s("server"));
        cmp("--dir", &self.dir, s("dir"));
        cmp("--name-as", &self.name_as, s("name"));
        cmp("--shell-program", &self.shell_program, s("shell_program"));
        cmp("--shell-user", &self.shell_user, s("shell_user"));
        for (flag, asked, key) in [
            ("--relay", self.relay, "relay"),
            ("--no-relay", self.no_relay, "no_relay"),
            ("--userspace", self.userspace, "userspace"),
            ("--no-proxy-fallback", self.no_proxy_fallback, "no_proxy_fallback"),
        ] {
            if asked && rep[key].as_bool() != Some(true) {
                out.push(format!("{flag} (running without it)"));
            }
        }
        out
    }

    /// The ask for a parsed `up`: its raw daemon flags, with `--server` in the
    /// effective form (config, trailing `/` trimmed) the daemon reports.
    pub(crate) fn from_daemon_opts(o: &DaemonOpts, server: &str) -> LaunchAsk {
        LaunchAsk {
            server: o.server.as_ref().map(|_| server.to_string()),
            dir: o.dir.as_ref().map(|d| {
                let abs = std::path::absolute(d).unwrap_or_else(|_| d.clone());
                abs.to_string_lossy().into_owned()
            }),
            relay: o.relay,
            no_relay: o.no_relay,
            name_as: o.name_as.clone(),
            userspace: o.userspace,
            shell_program: o.shell_program.clone(),
            shell_user: o.shell_user.clone(),
            no_proxy_fallback: o.no_proxy_fallback,
        }
    }
}

/// What a running daemon reports about how it was launched, for `cap-status`
/// (`launch`). Every value is the EFFECTIVE one (flag, env or settings), the
/// same form `LaunchAsk` is compared in. `dir` and `shell_user` are the live
/// values (`tunlion set` can change both without a restart).
// Only the unix control socket serves `cap-status`; on other platforms the
// sole caller is compiled out, which is not a reason to fork this function.
#[allow(dead_code)]
pub(crate) fn launch_report(
    server: &str,
    dir: &std::path::Path,
    relay: bool,
    shell_user: Option<&str>,
    no_proxy_fallback: bool,
) -> serde_json::Value {
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    // Same resolution order as `platform::Paths::shell_argv` minus the
    // per-call flag the daemon never has: TUNLION_SHELL, then the setting.
    let shell_program = std::env::var("TUNLION_SHELL")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| settings::get_str("shell-program", None));
    serde_json::json!({
        "server": server,
        "dir": dir.to_string_lossy(),
        "relay": relay,
        "no_relay": crate::NO_RELAY.load(std::sync::atomic::Ordering::Relaxed),
        "name": crate::display_name(),
        "userspace": std::env::var("TUNLION_L3_USERSPACE").as_deref() == Ok("1"),
        "shell_program": shell_program,
        "shell_user": shell_user,
        "no_proxy_fallback": no_proxy_fallback,
    })
}

/// How long after writing its pidfile a daemon may still be opening its
/// control socket. Measured in CI: five racing `up --detach` on one config dir.
const DAEMON_START_GRACE: Duration = Duration::from_secs(10);

/// What the running daemon `pid` reports via `cap-status`, waiting for one that
/// is still starting.
///
/// A daemon writes its pidfile before it opens its control socket. A second
/// `up` that asked once in that window got no answer and read it as "did not
/// report its settings": exit 10, a settings conflict, for a start that merely
/// raced the winner (hostile gateR, five concurrent `up --detach --dir ...`).
/// So a daemon whose pidfile is younger than DAEMON_START_GRACE is asked again
/// until it answers or the grace runs out; an old daemon that does not answer
/// is still reported as not answering, at once.
async fn running_daemon_status(pid: u32) -> Option<serde_json::Value> {
    loop {
        if let Some(st) = crate::ctl::try_cap_status().await {
            return Some(st);
        }
        let starting = std::fs::metadata(crate::pidfile())
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < DAEMON_START_GRACE);
        if !starting || daemon_alive() != Some(pid) {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Compare the asked-for posture with what the running daemon reports via
/// `cap-status`: the shell posture (`shell_policy` label + `shell_auto`
/// names), then every other flag that was given against its `launch` object.
/// A daemon that reports no `launch` (an older build) cannot confirm those
/// flags, so giving any of them counts as a change.
pub(crate) fn already_up_verdict(
    asked: &ShellPolicy,
    launch: &LaunchAsk,
    running: Option<&serde_json::Value>,
) -> AlreadyUp {
    let Some(st) = running else {
        return if asked.enables_l2() || launch.any() {
            AlreadyUp::Unknown
        } else {
            AlreadyUp::Same
        };
    };
    let label = st["shell_policy"].as_str().unwrap_or("");
    let mut auto: Vec<String> = st["shell_auto"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    auto.sort();
    if label != asked.label() || (label == "only" && auto != asked.auto_names()) {
        return AlreadyUp::Differs;
    }
    if !launch.any() {
        return AlreadyUp::Same;
    }
    if !st["launch"].is_object() {
        return AlreadyUp::Unknown;
    }
    let diffs = launch.differences(&st["launch"]);
    if diffs.is_empty() {
        AlreadyUp::Same
    } else {
        AlreadyUp::LaunchDiffers(diffs)
    }
}

fn describe_policy(p: &ShellPolicy) -> String {
    match p {
        ShellPolicy::All => "every paired device (--shell)".to_string(),
        ShellPolicy::Only(_) => format!("only {} (--shell-only)", p.auto_names().join(", ")),
        ShellPolicy::Granted => "only devices you granted shell (no --shell)".to_string(),
    }
}

fn describe_running(st: &serde_json::Value) -> String {
    match st["shell_policy"].as_str().unwrap_or("") {
        "all" => "every paired device (--shell)".to_string(),
        "only" => format!(
            "only {} (--shell-only)",
            st["shell_auto"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", "))
                .unwrap_or_default()
        ),
        _ => "only devices you granted shell (no --shell)".to_string(),
    }
}

/// `tunlion down --yes && tunlion up <flags>`, quoting any flag value that
/// needs it. The `up` half is pinned by a parse test.
pub(crate) fn restart_command(up_flags: &[String]) -> String {
    let words: Vec<String> = up_flags
        .iter()
        .map(|f| {
            if f.chars().any(|c| c.is_whitespace()) {
                format!("'{f}'")
            } else {
                f.clone()
            }
        })
        .collect();
    // Built word by word rather than as `up {}`: the whole command is pinned
    // by `the_restart_command_parses`, and a `{}` placeholder here reads to the
    // printed-hint scanner as a positional `up` does not take.
    let mut cmd = String::from("tunlion down --yes && tunlion up");
    for w in &words {
        cmd.push(' ');
        cmd.push_str(w);
    }
    cmd
}

#[cfg(test)]
mod already_up_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_different_posture_is_reported_not_followed() {
        let none = LaunchAsk::default();
        let running = json!({"shell_policy": "granted", "shell_auto": []});
        assert_eq!(
            already_up_verdict(&ShellPolicy::All, &none, Some(&running)),
            AlreadyUp::Differs
        );
        assert_eq!(
            already_up_verdict(&ShellPolicy::Granted, &none, Some(&running)),
            AlreadyUp::Same
        );
        let only = json!({"shell_policy": "only", "shell_auto": ["b", "a"]});
        let asked = ShellPolicy::Only(["a".to_string(), "b".to_string()].into_iter().collect());
        assert_eq!(already_up_verdict(&asked, &none, Some(&only)), AlreadyUp::Same);
        let other = ShellPolicy::Only(["a".to_string()].into_iter().collect());
        assert_eq!(already_up_verdict(&other, &none, Some(&only)), AlreadyUp::Differs);
    }

    /// A daemon that does not answer is reported as not responding, never as
    /// a settings conflict; the flags line appears only when flags were given.
    #[test]
    fn a_silent_daemon_is_not_called_a_settings_conflict() {
        let same = not_responding_detail(&AlreadyUp::Same);
        assert!(same.contains("may be stalled") && same.contains("`tunlion down`"), "{same}");
        assert!(!same.contains("different settings") && !same.contains("NOT applied"), "{same}");
        let unknown = not_responding_detail(&AlreadyUp::Unknown);
        assert!(unknown.contains("NOT applied"), "{unknown}");
        assert_ne!(crate::exit_codes::DAEMON_NOT_RESPONDING, ALREADY_UP_DIFFERENT_EXIT);
    }

    #[test]
    fn unconfirmable_flags_are_never_silently_dropped() {
        // A daemon that reports its shell posture but no `launch` object (an
        // older build) cannot confirm a flag that was given.
        let running = json!({"shell_policy": "granted", "shell_auto": []});
        let npf = LaunchAsk { no_proxy_fallback: true, ..LaunchAsk::default() };
        assert_eq!(
            already_up_verdict(&ShellPolicy::Granted, &npf, Some(&running)),
            AlreadyUp::Unknown
        );
        let none = LaunchAsk::default();
        assert_eq!(already_up_verdict(&ShellPolicy::All, &none, None), AlreadyUp::Unknown);
        assert_eq!(already_up_verdict(&ShellPolicy::Granted, &none, None), AlreadyUp::Same);
        // No answer at all, with a non-shell flag given: still unconfirmable.
        let us = LaunchAsk { userspace: true, ..LaunchAsk::default() };
        assert_eq!(already_up_verdict(&ShellPolicy::Granted, &us, None), AlreadyUp::Unknown);
    }

    /// The posture gap: `--userspace`, `--no-relay`, `--name-as`,
    /// `--shell-program` (and every other flag the daemon reports) given to
    /// `up` over a daemon whose shell posture matches used to read as "same
    /// settings" and were dropped. Each one, given and not in effect, is now
    /// a difference that names the flag; each one in effect is not.
    #[test]
    fn every_reported_launch_flag_is_compared() {
        let report = json!({
            "server": "https://sig.example",
            "dir": "/srv/drop",
            "relay": false,
            "no_relay": false,
            "name": "boxB",
            "userspace": false,
            "shell_program": null,
            "shell_user": null,
            "no_proxy_fallback": false,
        });
        let running = json!({"shell_policy": "granted", "shell_auto": [], "launch": report});
        let d = LaunchAsk::default;
        let cases: Vec<(LaunchAsk, &str)> = vec![
            (LaunchAsk { userspace: true, ..d() }, "--userspace"),
            (LaunchAsk { no_relay: true, ..d() }, "--no-relay"),
            (LaunchAsk { relay: true, ..d() }, "--relay"),
            (LaunchAsk { name_as: Some("laptop".into()), ..d() }, "--name-as"),
            (LaunchAsk { shell_program: Some("zsh".into()), ..d() }, "--shell-program"),
            (LaunchAsk { shell_user: Some("guest".into()), ..d() }, "--shell-user"),
            (LaunchAsk { no_proxy_fallback: true, ..d() }, "--no-proxy-fallback"),
            (LaunchAsk { server: Some("https://other.example".into()), ..d() }, "--server"),
            (LaunchAsk { dir: Some("/elsewhere".into()), ..d() }, "--dir"),
        ];
        for (ask, flag) in cases {
            match already_up_verdict(&ShellPolicy::Granted, &ask, Some(&running)) {
                AlreadyUp::LaunchDiffers(diffs) => {
                    assert!(diffs.iter().any(|x| x.starts_with(flag)), "{flag}: {diffs:?}")
                }
                v => panic!("{flag} given and not in effect, but the verdict was {v:?}"),
            }
        }
        // The same flags, already in effect on the daemon: nothing to apply.
        let on = json!({"shell_policy": "granted", "shell_auto": [], "launch": {
            "server": "https://sig.example", "dir": "/srv/drop", "relay": true,
            "no_relay": true, "name": "laptop", "userspace": true,
            "shell_program": "zsh", "shell_user": "guest", "no_proxy_fallback": true,
        }});
        let all = LaunchAsk {
            server: Some("https://sig.example".into()),
            dir: Some("/srv/drop".into()),
            relay: true,
            no_relay: true,
            name_as: Some("laptop".into()),
            userspace: true,
            shell_program: Some("zsh".into()),
            shell_user: Some("guest".into()),
            no_proxy_fallback: true,
        };
        assert_eq!(already_up_verdict(&ShellPolicy::Granted, &all, Some(&on)), AlreadyUp::Same);
        // Nothing asked: a plain second `up` is still "the same" (#192).
        assert_eq!(
            already_up_verdict(&ShellPolicy::Granted, &d(), Some(&running)),
            AlreadyUp::Same
        );
    }

    /// The daemon's report and the comparison use the same keys: a report
    /// built by `launch_report` confirms an ask for exactly what it reports.
    #[test]
    fn the_launch_report_answers_the_ask_it_describes() {
        let dir = std::path::absolute("drop-for-the-report-test").unwrap();
        let rep = launch_report("https://sig.example", &dir, false, Some("guest"), true);
        let ask = LaunchAsk {
            server: Some("https://sig.example".into()),
            dir: Some(dir.to_string_lossy().into_owned()),
            shell_user: Some("guest".into()),
            no_proxy_fallback: true,
            ..LaunchAsk::default()
        };
        let running = json!({"shell_policy": "granted", "shell_auto": [], "launch": rep});
        assert_eq!(
            already_up_verdict(&ShellPolicy::Granted, &ask, Some(&running)),
            AlreadyUp::Same
        );
    }

    /// Both halves of the suggested restart are commands the CLI accepts.
    #[test]
    fn the_restart_command_parses() {
        use clap::Parser;
        let flags: Vec<String> = ["--detach", "--shell-only", "laptop,phone", "--i-know"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let cmd = restart_command(&flags);
        let (down, up) = cmd.split_once(" && ").expect("two commands");
        for half in [down, up] {
            let argv: Vec<&str> = half.split_whitespace().collect();
            assert!(crate::Cli::try_parse_from(&argv).is_ok(), "does not parse: {half}");
        }
        assert!(up.contains("--detach"), "{up}");
        let shell: Vec<String> = ["--detach", "--shell", "--i-know"].iter().map(|s| s.to_string()).collect();
        let cmd = restart_command(&shell);
        let up = cmd.split_once(" && ").unwrap().1;
        let argv: Vec<&str> = up.split_whitespace().collect();
        assert!(crate::Cli::try_parse_from(&argv).is_ok(), "does not parse: {up}");
    }

    /// The Windows privilege plane is chosen by the flags, never by the
    /// environment the daemon happens to inherit: `--i-know` WITH `--shell` is
    /// owner-equivalence; everything else is standard and clears a stale ACK.
    /// `--i-know` alone leaves the policy at `Granted` -- only explicitly
    /// granted devices get a shell, and it gets the standard plane.
    #[test]
    fn the_shell_privilege_plane_follows_i_know_and_only_with_shell() {
        assert_eq!(
            shell_privilege_env(true, true),
            [
                (SHELL_PRIVILEGE_ENV, Some("owner-equivalent")),
                (SHELL_OWNER_ACK_ENV, Some("1"))
            ]
        );
        for (shell_enabled, i_know) in [(true, false), (false, true), (false, false)] {
            assert_eq!(
                shell_privilege_env(shell_enabled, i_know),
                [
                    (SHELL_PRIVILEGE_ENV, Some("standard")),
                    (SHELL_OWNER_ACK_ENV, None)
                ],
                "shell={shell_enabled} i_know={i_know} must not claim owner-equivalence"
            );
        }
        // The names and values are the ones `win_pty` reads.
        assert_eq!(SHELL_PRIVILEGE_ENV, "TUNLION_SHELL_PRIVILEGE");
        assert_eq!(SHELL_OWNER_ACK_ENV, "TUNLION_SHELL_OWNER_ACK");

        // `--i-know` is not a shell switch. On its own it must leave the shell
        // disabled, so `up` derives shell_enabled = false above and can never
        // hand out the owner-equivalent plane (or a shell) from it alone.
        use clap::Parser;
        let cli = crate::Cli::try_parse_from(["tunlion", "up", "--i-know"])
            .expect("up --i-know parses");
        let Some(crate::Cmd::Up { shell, shell_only, i_know, .. }) = cli.cmd else {
            panic!("`up --i-know` did not parse as `up`");
        };
        assert!(!shell && shell_only.is_none(), "--i-know must not enable shell");
        assert!(i_know);
        assert_eq!(
            shell_privilege_env(shell || shell_only.is_some(), i_know),
            [
                (SHELL_PRIVILEGE_ENV, Some("standard")),
                (SHELL_OWNER_ACK_ENV, None)
            ]
        );
    }

    /// `--shell-user` on Windows is not implemented, so it must refuse rather
    /// than warn and silently serve the shell as the current account. That holds
    /// WITHOUT `--shell` too: a `Granted` daemon still serves devices that were
    /// explicitly granted shell, and those sessions would run as the wrong
    /// account. Plain `--shell` stays allowed (standard token plane).
    #[test]
    fn windows_shell_user_is_refused_instead_of_silently_ignored() {
        let err = windows_shell_startup_gate(Some("alice"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--shell-user alice"), "{err}");
        assert!(err.contains("not implemented"), "{err}");
        assert!(!err.contains("CreateProcessAsUser needs"), "no S4U claim: {err}");
        assert!(windows_shell_startup_gate(None).is_ok());
    }
}

/// Where `tunlion logs` reads from. Pure, so the order is pinned by a test.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LogSource {
    /// The running daemon is under systemd: its output is in the journal.
    Journal,
    /// `{config}/daemon.log`, which `up --detach` (and the Windows autostart)
    /// redirect the daemon's console into.
    ConsoleLog,
    /// `{config}/diag.jsonl`, the structured connect timeline, as raw JSONL.
    DiagTimeline,
}

/// The source the RUNNING daemon actually writes wins. daemon.log used to win
/// whenever it existed, so a box that once ran `up --detach` and now runs as a
/// service showed that old, dead log forever while the journal had the live
/// one.
pub(crate) fn log_source(running_under_service_manager: bool, console_log_exists: bool) -> LogSource {
    if running_under_service_manager {
        LogSource::Journal
    } else if console_log_exists {
        LogSource::ConsoleLog
    } else {
        LogSource::DiagTimeline
    }
}

/// Show the daemon's output: the journal for a daemon running under systemd,
/// else `{config}/daemon.log` (written by `up --detach`), else the diagnostic
/// timeline `diag.jsonl`, printed as the raw JSON lines the daemon wrote. A
/// bounded backlog (default 20 lines, --tail 0 = live only), then follows live
/// with -f.
pub(crate) async fn logs_cmd(follow: bool, tail: usize) -> Result<()> {
    let console = crate::platform::Paths::config_path("daemon.log");
    // Never follow the file our own output goes to: each line read would be
    // written straight back, and the log grows until the disk is full.
    if follow && crate::platform::stdio_is_file(&console) {
        ui::say(&format!(
            "  not following {}: this process's own output goes there",
            console.display()
        ));
        return Ok(());
    }
    let managed = daemon_alive().and_then(|pid| service_manager_for_pid(pid).map(|m| (pid, m)));
    let source = log_source(managed.is_some(), console.exists());

    // A daemon under a service manager writes to the journal, not to a file we
    // own. That is the DEFAULT path: first-run offers "Stay available in the
    // background?" and installs a service, after which `tunlion logs` said "no
    // log yet (the daemon writes it while it runs)" forever, on a daemon that
    // was running and was writing plenty. Hand the user the journal instead.
    if let (LogSource::Journal, Some((pid, mgr))) = (&source, managed) {
        let scope = match mgr {
            ServiceManager::SystemdSystem => "",
            ServiceManager::SystemdUser => "--user ",
        };
        let n = tail.max(1);
        let follow_flag = if follow { "-f " } else { "" };
        let unit = crate::platform::SYSTEMD_UNIT;
        let cmd = format!("journalctl {scope}-u {unit} {follow_flag}-n {n} --no-pager");
        ui::say(&format!(
            "  this daemon runs as a service (pid {pid}); its output goes to the journal"
        ));
        ui::say(&ui::paint(ui::Tone::Dim, &format!("    {cmd}")));
        let child = crate::platform::command("journalctl")
            .args(scope.split_whitespace())
            .args(["-u", unit])
            .args(if follow { vec!["-f"] } else { vec![] })
            .args(["-n", &n.to_string(), "--no-pager"])
            .spawn();
        // Polled rather than waited on, so a reader that leaves (`logs -f |
        // head`) ends the follow even while the journal is quiet.
        let status = match child {
            Ok(mut c) => loop {
                match c.try_wait() {
                    Ok(Some(st)) => break Ok(st),
                    Ok(None) => {
                        if crate::platform::stdout_reader_gone() {
                            let _ = c.kill();
                            let _ = c.wait();
                            return Ok(());
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    Err(e) => break Err(e),
                }
            },
            Err(e) => Err(e),
        };
        return match status {
            Ok(st) if st.success() => Ok(()),
            // Say which step failed. "no log yet" would be a third
            // wrong explanation for the same situation.
            _ => {
                ui::say("  could not read the journal here; run the command above directly");
                Ok(())
            }
        };
    }

    let path = if source == LogSource::ConsoleLog {
        console
    } else {
        crate::platform::Paths::config_path("diag.jsonl")
    };
    let read_tail = |count: usize| -> Result<bool> {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            // Say what is true now, not what will happen later: nothing has
            // been written yet. Whether it WILL appear depends on the daemon
            // actually running (and, on some platforms, having a place to
            // write), which this process cannot establish.
            ui::say("  no log yet (nothing written so far)");
            return Ok(true);
        };
        let lines: Vec<&str> = raw.lines().collect();
        let start = lines.len().saturating_sub(count);
        for line in &lines[start..] {
            if !log_line_out(line) {
                return Ok(false);
            }
        }
        Ok(true)
    };
    if tail > 0 && !read_tail(tail)? {
        // The reader stopped reading (`logs | head`): read-only data, nothing
        // left undone, so this is the success `head` asked for.
        return Ok(());
    }
    if !follow {
        return Ok(());
    }
    // Follow live: read new appended lines until ctrl-c. Ctrl-c must detach
    // cleanly, never stop the daemon. The file may not exist yet (the daemon
    // is still starting); poll for it instead of erroring.
    use tokio::io::{AsyncBufReadExt, AsyncSeekExt};
    // #216: ONE interrupt registration, created before the loops and held for
    // the whole follow.
    //
    // The old shape built `tokio::signal::ctrl_c()` fresh inside each select and
    // awaited the idle sleep in the branch BODY, outside any select. A followed
    // log is idle almost all of the time, so almost every press landed in a
    // window where no ctrl_c future existed, and a signal delivered when nothing
    // is listening is not replayed to whatever listens next. The user saw
    // ^C^C^C^C do nothing while two banners promised ctrl-c detaches.
    //
    // `notify_one` (not `notify_waiters`) is the load-bearing choice: it stores a
    // permit when there is no waiter, so a press during a sleep is remembered and
    // consumed by the next `notified()`. `notify_waiters` would drop it and
    // reintroduce the bug in a subtler form.
    let interrupted = std::sync::Arc::new(tokio::sync::Notify::new());
    {
        let n = interrupted.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            // Read-only verb: `logs -f` installs no forwarding rules and
            // creates no WireGuard interface, so there is nothing to tear
            // down here (those cleanups belong to the daemon paths that
            // own the state). Just wake the loop to detach.
            n.notify_one();
        });
    }
    macro_rules! detached {
        () => {{
            ui::say("\n  detached (the daemon keeps running)");
            return Ok(());
        }};
    }
    loop {
        match tokio::fs::OpenOptions::new().read(true).open(&path).await {
            Ok(f) => {
                let mut file = f;
                file.seek(std::io::SeekFrom::End(0)).await?;
                let mut reader = tokio::io::BufReader::new(file);
                let mut line = String::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = interrupted.notified() => detached!(),
                        res = reader.read_line(&mut line) => {
                            if res? == 0 {
                                // Nothing new, so nothing is written and no EPIPE
                                // can say the reader left (`logs -f | head -2`
                                // hung here after head exited). Ask directly.
                                if crate::platform::stdout_reader_gone() {
                                    return Ok(());
                                }
                                // The idle wait is a select ARM, not an awaited
                                // body, so the interrupt stays live through it.
                                tokio::select! {
                                    biased;
                                    _ = interrupted.notified() => detached!(),
                                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                                }
                                continue;
                            }
                            if !log_line_out(line.trim_end()) {
                                // `logs -f | head`: the reader is gone, and a
                                // follow has no other end. Exit as `head`
                                // asked, leaving the daemon running.
                                return Ok(());
                            }
                            line.clear();
                        }
                    }
                }
            }
            Err(_) => {
                if crate::platform::stdout_reader_gone() {
                    return Ok(());
                }
                // The same window while waiting for the file to appear: a daemon
                // that is slow to start must not make ctrl-c inert either.
                tokio::select! {
                    biased;
                    _ = interrupted.notified() => detached!(),
                    _ = tokio::time::sleep(Duration::from_millis(300)) => {}
                }
                continue;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, Parser};

    /// `up` flags that choose HOW this invocation starts the daemon. They are
    /// the one thing the daemon argv must never carry.
    const LAUNCH_ONLY: &[&str] = &["install", "detach", "system", "install_system"];
    /// Global flags that shape this invocation's own terminal output and
    /// prompts. The daemon has no terminal to apply them to.
    const PER_INVOCATION: &[&str] = &[
        "verbose",
        "quiet",
        "no_interactive",
        "interactive",
        "color",
        "json",
        "yes",
        "help",
        "version",
        // Read once, before the daemon is spawned: `up` joins with it, or does
        // not need it at all. Forwarding it would put the key (or its path) in
        // the daemon's argv for no reason.
        "auth_key",
        "auth_key_file",
    ];

    fn parse(argv: &[String]) -> crate::Cli {
        let mut full = vec!["tunlion".to_string()];
        full.extend(argv.iter().cloned());
        crate::Cli::try_parse_from(&full)
            .unwrap_or_else(|e| panic!("argv does not parse: {argv:?}\n{e}"))
    }

    fn opts_of(argv: &[&str]) -> DaemonOpts {
        let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        DaemonOpts::from_cli(&parse(&argv)).expect("an `up` command")
    }

    /// The ask `up` compares against a running daemon comes from the same raw
    /// flags as the daemon argv: each daemon flag lands in its `LaunchAsk`
    /// field, and an `up` with none of them asks for nothing (#192).
    #[test]
    fn the_launch_ask_carries_every_compared_daemon_flag() {
        let o = opts_of(&[
            "--server", "https://sig.example", "--no-relay", "--name-as", "laptop",
            "up", "--userspace", "--dir", "/srv/drop", "--shell-program", "zsh",
            "--shell-user", "guest", "--no-proxy-fallback",
        ]);
        let a = LaunchAsk::from_daemon_opts(&o, "https://sig.example");
        assert_eq!(a.server.as_deref(), Some("https://sig.example"));
        assert!(a.dir.as_deref().is_some_and(|d| d.ends_with("drop")), "{:?}", a.dir);
        assert!(a.no_relay && a.userspace && a.no_proxy_fallback && !a.relay);
        assert_eq!(a.name_as.as_deref(), Some("laptop"));
        assert_eq!(a.shell_program.as_deref(), Some("zsh"));
        assert_eq!(a.shell_user.as_deref(), Some("guest"));
        let relay = LaunchAsk::from_daemon_opts(&opts_of(&["--relay", "up"]), crate::DEFAULT_SERVER);
        assert!(relay.relay);
        let plain = LaunchAsk::from_daemon_opts(&opts_of(&["up", "--shell", "--i-know"]), crate::DEFAULT_SERVER);
        assert_eq!(plain, LaunchAsk::default(), "the shell posture is compared separately");
    }

    /// Every `up` flag survives the trip into the daemon argv and back: parse
    /// the user's command, build the argv a service/detached daemon gets, parse
    /// THAT with the real clap surface, and the daemon options are identical.
    #[test]
    fn up_flags_round_trip_through_the_daemon_argv() {
        let everything: &[&str] = &[
            "--server",
            "https://sig.example",
            "--relay",
            "--name-as",
            "box one",
            "up",
            "--install",
            "--dir",
            "/srv/My Inbox",
            "--userspace",
            "--shell",
            "--shell-only",
            "a,b",
            "--shell-program",
            "bash -l",
            "--shell-user=-odd",
            "--i-know",
            "--no-proxy-fallback",
        ];
        let full = opts_of(everything);
        // The parse captured every flag (a field left at its default here
        // would make the round trip below vacuous for that field).
        assert_eq!(
            full,
            DaemonOpts {
                server: Some("https://sig.example".into()),
                relay: true,
                no_relay: false,
                name_as: Some("box one".into()),
                dir: Some(PathBuf::from("/srv/My Inbox")),
                userspace: true,
                shell: true,
                shell_only: Some("a,b".into()),
                shell_program: Some("bash -l".into()),
                shell_user: Some("-odd".into()),
                i_know: true,
                no_proxy_fallback: true,
            }
        );
        let cases: Vec<DaemonOpts> = vec![
            full,
            opts_of(&["up", "--detach", "--no-relay", "--i-know"]),
            opts_of(&["up", "--install", "--system"]),
            opts_of(&["up"]),
        ];
        assert!(cases[1].no_relay, "--no-relay must be captured");
        for opts in cases {
            let argv = opts.daemon_argv();
            assert_eq!(argv[0], "up");
            for launch in ["--install", "--detach", "--system", "--install-system"] {
                assert!(
                    !argv.iter().any(|a| a == launch),
                    "the daemon argv must not re-launch: {argv:?}"
                );
            }
            let back = DaemonOpts::from_cli(&parse(&argv)).expect("daemon argv is an `up` command");
            assert_eq!(back, opts, "daemon argv {argv:?} lost or changed a flag");
        }
    }

    /// The guard against the next flag: every argument `up` accepts (its own
    /// and the globals it inherits) is either forwarded to the daemon argv or
    /// named above as launch-only / per-invocation. A new flag fails here until
    /// someone decides which it is, instead of being dropped silently.
    #[test]
    fn every_up_flag_is_forwarded_or_deliberately_not() {
        let mut cmd = crate::Cli::command();
        cmd.build();
        let up = cmd.find_subcommand("up").expect("`up` exists");
        let all = DaemonOpts {
            server: Some("https://x".into()),
            relay: true,
            no_relay: true,
            name_as: Some("n".into()),
            dir: Some(PathBuf::from("/d")),
            userspace: true,
            shell: true,
            shell_only: Some("a".into()),
            shell_program: Some("sh".into()),
            shell_user: Some("u".into()),
            i_know: true,
            no_proxy_fallback: true,
        }
        .daemon_argv();
        let mut seen = 0;
        for arg in up.get_arguments() {
            let id = arg.get_id().as_str();
            if LAUNCH_ONLY.contains(&id) || PER_INVOCATION.contains(&id) {
                continue;
            }
            let long = arg
                .get_long()
                .unwrap_or_else(|| panic!("`up` argument {id} has no long name"));
            let flag = format!("--{long}");
            let prefix = format!("--{long}=");
            assert!(
                all.iter().any(|a| *a == flag || a.starts_with(&prefix)),
                "`up {flag}` is not forwarded to the daemon argv and not listed as \
                 launch-only or per-invocation: `up --install`/`--detach` would drop it"
            );
            seen += 1;
        }
        assert!(seen >= 12, "expected the globals to be visible on `up` after build(); saw {seen}");
    }

    #[test]
    fn logs_read_what_the_running_daemon_writes() {
        // A service-managed daemon writes the journal even if an old
        // daemon.log from a past `up --detach` is still on disk.
        assert_eq!(log_source(true, true), LogSource::Journal);
        assert_eq!(log_source(true, false), LogSource::Journal);
        assert_eq!(log_source(false, true), LogSource::ConsoleLog);
        assert_eq!(log_source(false, false), LogSource::DiagTimeline);
    }
}

/// Backoff between `up`'s attempts to reach signaling while the network is
/// down: 1, 2, 4, 8, 16, then every 30 seconds. Pure, so it is unit-tested.
pub(crate) fn signaling_backoff(attempt: u32) -> Duration {
    Duration::from_secs((1u64 << attempt.min(5)).min(30))
}

/// The daemon's FIRST connect to signaling, made patient.
///
/// `up` used to make one attempt and exit on failure, so a daemon started at
/// boot before the network (or on a laptop waking without wifi) died at once,
/// and `up --detach` reported it as running. A daemon's job is to be there
/// when the network comes back: retry with backoff, say once that it is
/// waiting, and carry on. Only the daemon does this; a one-shot verb still
/// fails fast with the one-line network message.
///
/// A server URL that cannot be valid is refused at once rather than retried,
/// so a typo in `--server` is not reported as a network outage forever.
pub(crate) async fn connect_signaling_patiently(
    context: &filament_transport::TransportContext,
    server: &str,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
) -> Result<filament_signal::Client> {
    if !(server.starts_with("http://") || server.starts_with("https://")) {
        anyhow::bail!("--server must be an http:// or https:// URL, got '{server}'");
    }
    let mut attempt: u32 = 0;
    loop {
        match crate::net::connect_signaling(context, server, tx.clone()).await {
            Ok(client) => {
                if attempt > 0 {
                    ui::say(&format!(
                        "  {} network is back; connected to {server}",
                        ui::paint(ui::Tone::Ok, ui::glyph_ok())
                    ));
                }
                return Ok(client);
            }
            Err(e) => {
                let wait = signaling_backoff(attempt);
                if attempt == 0 {
                    // An untrusted certificate is not the network: say so, or
                    // the person checks their wifi while a proxy re-signs TLS.
                    let raw = format!("{e:#}");
                    let why = if filament_signal::tls::is_certificate_text(&raw) {
                        format!("{} Retrying (ctrl-c to stop).", filament_signal::tls::untrusted_line_for(&raw))
                    } else {
                        "waiting for network: can't reach the tunlion server yet; retrying (ctrl-c to stop)".to_string()
                    };
                    ui::say(&format!("  {} {why}", ui::paint(ui::Tone::Warn, "!")));
                }
                ui::debug(&format!(
                    "  signaling connect failed ({e:#}); retry in {}s",
                    wait.as_secs()
                ));
                crate::sdnotify::status("waiting for network");
                attempt = attempt.saturating_add(1);
                // The receive invocation's outer cancellation race covers both
                // this backoff and the connect await; no process policy here.
                tokio::time::sleep(wait).await;
            }
        }
    }
}

#[cfg(test)]
mod patient_connect_tests {
    use super::signaling_backoff;
    use std::time::Duration;

    #[test]
    fn backoff_doubles_then_holds_at_thirty_seconds() {
        let secs: Vec<u64> = (0..9).map(|a| signaling_backoff(a).as_secs()).collect();
        assert_eq!(secs, vec![1, 2, 4, 8, 16, 30, 30, 30, 30]);
        assert_eq!(signaling_backoff(u32::MAX), Duration::from_secs(30), "never overflows");
    }
}

/// The lines a foreground `up` prints when a daemon already serves this
/// config directory: what runs, and the commands that show, stop or follow
/// it. Pure, so the wording is tested.
pub(crate) fn already_running_lines(pid: u32) -> (String, String, Vec<String>) {
    (
        format!("a daemon is already running (pid {pid})"),
        "it serves this config directory already, so this `up` started nothing.".to_string(),
        vec![
            "see it:  tunlion status".to_string(),
            "stop it:  tunlion down --yes".to_string(),
            "follow its log:  tunlion logs -f".to_string(),
        ],
    )
}

/// A foreground `up` found a daemon already serving: say so and exit
/// `DAEMON_ALREADY_RUNNING` (16). It used to follow that daemon's log until
/// ctrl-c, so a script that ran `up` twice hung. `up --detach` over a daemon
/// with the same settings still exits 0 ("nothing to do").
fn already_running_exit(pid: u32) -> ! {
    let (head, detail, steps) = already_running_lines(pid);
    ui::problem(&head, &detail, &steps);
    std::process::exit(crate::exit_codes::DAEMON_ALREADY_RUNNING)
}

/// Exit status of an `up` that lost the single-instance election while its
/// console is daemon.log, i.e. the background child of `up --detach`. Internal
/// to `up --detach`, which reads it as "a daemon is already running" and itself
/// exits 0 (an `up --detach` asks for a running daemon, and one is running).
pub(crate) const UP_LOST_ELECTION_EXIT: i32 = 11;

/// Say that a daemon is already running and nothing was started.
pub(crate) fn already_running(pid: Option<u32>) {
    ui::say(&format!(
        "  {} daemon already running{}; nothing to do",
        ui::paint(ui::Tone::Ok, ui::glyph_ok()),
        pid.map(|p| format!(" (pid {p})")).unwrap_or_default()
    ));
}


/// Why the daemon lock could not be taken, in words that name the real cause.
/// It always said "(is the config directory writable?)", including for a
/// config path longer than the system allows (ENAMETOOLONG), where the
/// directory was perfectly writable and the path was the problem.
pub(crate) fn lock_error(e: std::io::Error, lock_path: &std::path::Path) -> anyhow::Error {
    let shown = short_path(lock_path);
    let why = match platform::storage_failure(&e) {
        Some(platform::StorageFailure::NameTooLong) => format!(
            "the config directory path is too long for this system ({} bytes); point TUNLION_CONFIG_DIR or XDG_CONFIG_HOME at a shorter path",
            lock_path.as_os_str().len()
        ),
        Some(platform::StorageFailure::ReadOnly) => {
            "the config directory is on a read-only filesystem".to_string()
        }
        Some(platform::StorageFailure::Permission) => {
            "the config directory is not writable by this user".to_string()
        }
        Some(platform::StorageFailure::NoSpace) => {
            "the disk holding the config directory is full".to_string()
        }
        None => e.to_string(),
    };
    anyhow::Error::new(e).context(format!("cannot take the daemon lock {shown}: {why}"))
}

/// A path for a message: whole when it is reasonable, otherwise its start and
/// end around an ellipsis, so a 4 KB path does not bury the sentence.
fn short_path(p: &std::path::Path) -> String {
    let s = p.display().to_string();
    if s.chars().count() <= 160 {
        return s;
    }
    let head: String = s.chars().take(60).collect();
    let tail: String = {
        let v: Vec<char> = s.chars().collect();
        v[v.len() - 60..].iter().collect()
    };
    format!("{head}...{tail}")
}

#[cfg(test)]
mod lock_error_tests {
    use super::lock_error;

    /// The blind test's >4096-byte config path: `up` blamed writability, the
    /// real error was ENAMETOOLONG. The message names the length problem, and
    /// only a permission problem is called one.
    #[test]
    fn a_lock_error_names_its_real_cause() {
        let p = std::path::Path::new("/x/up.lock");
        let long = lock_error(
            std::io::Error::new(std::io::ErrorKind::InvalidFilename, "File name too long"),
            p,
        );
        let long = format!("{long:#}");
        assert!(long.contains("too long") && !long.contains("writable"), "{long}");
        let ro = format!(
            "{:#}",
            lock_error(std::io::Error::new(std::io::ErrorKind::ReadOnlyFilesystem, "ro"), p)
        );
        assert!(ro.contains("read-only"), "{ro}");
        let perm = format!(
            "{:#}",
            lock_error(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "no"), p)
        );
        assert!(perm.contains("not writable"), "{perm}");
        let other = format!("{:#}", lock_error(std::io::Error::other("boom"), p));
        assert!(other.contains("boom") && !other.contains("writable"), "{other}");
    }

    /// The same through a REAL lock attempt on a path past PATH_MAX.
    #[test]
    fn a_config_path_past_the_limit_is_reported_as_too_long() {
        if !cfg!(unix) {
            return;
        }
        let top = std::env::temp_dir().join(format!("tl-deep-{}", std::process::id()));
        let mut deep = top.clone();
        for _ in 0..24 {
            deep.push("d".repeat(200));
        }
        let lock = deep.join("up.lock");
        assert!(lock.as_os_str().len() > 4096);
        let e = crate::platform::InstanceLock::try_acquire(&lock)
            .err()
            .expect("a path past PATH_MAX cannot be locked");
        let msg = format!("{:#}", lock_error(e, &lock));
        assert!(msg.contains("too long"), "{msg}");
        assert!(msg.len() < 1200, "the message must not quote the whole 4 KB path: {} bytes", msg.len());
        let _ = std::fs::remove_dir_all(&top);
    }
}
