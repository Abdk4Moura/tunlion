pub mod fs_at;
pub mod pty;
pub mod win_pty;
pub(crate) mod member_stream;
pub(crate) mod recv_signals;
#[cfg(feature = "forward-server")]
pub(crate) mod panel_term;
mod control;
mod hosts_grant;
pub(crate) use hosts_grant::remove_old_hosts_grant;
mod install_source;
pub(crate) mod names_facts;
pub(crate) mod listeners;
mod locks;
pub(crate) use locks::assert_no_instance_lock_at_exit;
mod process;
pub(crate) mod launchd;
mod service;
mod install_service;
pub(crate) use install_service::install_system_service;
mod overlay;
pub(crate) use overlay::{prepare_overlay, reexec_after_overlay_grant, GRANT_ATTEMPTED_ENV};
#[cfg(target_os = "macos")]
mod utun_helper;
/// The Windows overlay service: installing it, removing it, its SCM entry.
#[cfg(windows)]
mod overlay_service;

/// Should this privileged step go ahead? Asked at a terminal; `--yes`
/// answers it; a non-interactive run without `--yes` only reports. The one
/// consent rule for the macOS network helper and the Windows overlay service.
#[cfg(any(target_os = "macos", windows))]
pub(crate) fn agreed(caps: &crate::UiCapability, action: &str) -> bool {
    caps.yes || (caps.interactive && caps.confirm(action).is_ok())
}
/// Whether the macOS network helper an install loaded serves.
#[cfg(any(target_os = "macos", test))]
mod helper_serves;
/// The Touch ID helper process; its own arms live here, never in the caller.
pub(crate) mod touchid;
/// Catching SIGINT and SIGTERM for an open ask; whether stdin is a pipe.
mod interrupts;
pub(crate) use interrupts::{InterruptCatch, catch_interrupts, stdin_is_held_pipe};
/// The roaming key helper process (security keys and phones), Linux and macOS.
pub(crate) mod fido;
#[cfg(test)]
mod tests;
pub use control::{
    SOCKET_PATH_MAX, control_socket_path, current_username, prepare_socket_dir, read_sockets,
    sweep_stale_temp_files, warm_daemon_missing,
};
pub(crate) use control::{control_sock_path_if_served, read_socket_path, serve_control};
pub use locks::{
    DevicesFileLock, InstanceLock, LockHolder, create_private_dir_all,
    instance_lock_holder,
};
pub use process::{
    Escalate, FORCED_STOP_NOTE, StopAsk, TreeSignal, ask_daemon_to_stop, boot_token,
    contain_with_daemon, daemon_runtime_dir, die_with_daemon, escalate, own_process_group, owner_only_mode,
    process_exists, process_group_alive, process_is_detached, process_start_token, process_stopped,
    signal_process_group, spawn_recorded, stdio_is_file, stdout_reader_gone, stop_self,
};
pub(crate) use process::{config_digest, runtime_base, RuntimeBase};
#[cfg(windows)]
pub(crate) use process::listen_for_stop_request;
#[cfg(any(windows, test))]
pub(crate) use process::stop_event_names;
pub use install_source::{Channel, DetectedBy, Detection, InstallSource, UpdateAction};
pub use service::{ANDROID_NO_INSTALL, ServiceHost};
pub(crate) use service::retire_stale_system_service;
#[cfg(not(target_os = "linux"))]
pub(crate) use service::SystemTier;
#[cfg(target_os = "windows")]
pub use service::add_firewall_rule;
pub(crate) use service::{
    SYSTEMD_UNIT, systemd_exec_start, systemd_system_unit, Posture, lend_from_argv, posture_words, polkit_resolved_rule, POLKIT_RESOLVED_RULE_PATH, process_is_elevated, service_posture, windows_command_line,
};
#[cfg(target_os = "macos")]
use self::service::LAUNCHD_LABEL;

use std::path::{Path, PathBuf};

use anyhow::Result;

/// Shell invocation now lives in the peer-loop crate (a process rule with no
/// host opinion); this path re-exports it so existing callers keep resolving.
pub use filament_peerloop::shell::exec::ExecUserContext;

/// Platform-specific paths for the tunlion CLI.
///
/// Uses the `directories` crate for proper OS placement:
/// - Linux:   `$XDG_CONFIG_HOME/tunlion` (falls back to `$HOME/.config/tunlion`)
/// - macOS:   `$HOME/Library/Application Support/tunlion`
/// - Windows: `%APPDATA%/tunlion`
///
/// All paths honor `TUNLION_CONFIG_DIR` as an override (hermetic tests,
/// custom deployments).
pub struct Paths;

/// Resolve a Unix account record through the reentrant password API. `None`
/// asks for the daemon's effective uid; a named account is looked up exactly.
/// Returns None for a missing account or an unusable (non-absolute) home, so
/// callers can fail closed instead of guessing.
#[cfg(unix)]
fn passwd_user_context(name: Option<&str>) -> Option<ExecUserContext> {
    use std::ffi::{CStr, CString};

    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwnam_r/getpwuid_r write only into `pwd` and `buf`, both
    // owned here and sized as passed; `result` is either null or `&pwd`.
    let rc = unsafe {
        match name {
            Some(name) => {
                let c_name = CString::new(name).ok()?;
                libc::getpwnam_r(
                    c_name.as_ptr(),
                    &mut pwd,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut result,
                )
            }
            None => libc::getpwuid_r(
                libc::geteuid(),
                &mut pwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            ),
        }
    };
    if rc != 0 || result.is_null() {
        return None;
    }

    let field = |p: *mut libc::c_char| -> Option<String> {
        if p.is_null() {
            return None;
        }
        // SAFETY: the passwd call above populated a NUL-terminated string in
        // `buf` (or a static string) that lives as long as this borrow.
        unsafe { CStr::from_ptr(p) }
            .to_str()
            .ok()
            .map(str::to_string)
    };
    let name = field(pwd.pw_name).filter(|s| !s.is_empty())?;
    let home = field(pwd.pw_dir).filter(|s| Path::new(s.as_str()).is_absolute())?;
    let shell = field(pwd.pw_shell).filter(|s| !s.is_empty());
    Some(ExecUserContext {
        name,
        home: PathBuf::from(home),
        shell,
        uid: Some(pwd.pw_uid),
    })
}

/// The daemon's live login environment, used only to refine the passwd facts
/// for the daemon's own account (a test or container may set HOME to a
/// different absolute directory). Dropped accounts never consult this.
#[cfg(unix)]
fn daemon_login_env() -> (Option<String>, Option<PathBuf>, Option<String>) {
    let name = std::env::var("USER")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("LOGNAME").ok().filter(|s| !s.is_empty()));
    let home = std::env::var("HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    let shell = std::env::var("SHELL").ok().filter(|s| !s.is_empty());
    (name, home, shell)
}

impl Paths {
    /// Config directory root.
    pub fn config_dir() -> PathBuf {
        #[cfg(test)]
        audit_unlocked_config_read();
        if let Some(d) = Self::explicit_config_dir() {
            return d;
        }
        Self::platform_config_dir()
    }

    /// The config directory named by `TUNLION_CONFIG_DIR`, if one was chosen
    /// explicitly (empty counts as unset).
    fn explicit_config_dir() -> Option<PathBuf> {
        std::env::var_os("TUNLION_CONFIG_DIR")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
    }

    /// Whether this process was given an explicit config directory: it reads
    /// only that directory's sockets, never the system service's.
    pub fn config_dir_explicit() -> bool {
        Self::explicit_config_dir().is_some()
    }

    fn platform_config_dir() -> PathBuf {
        // Always `tunlion`. Never read or write a `filament` directory: the two
        // tools can be installed side by side on one machine, and each must keep
        // its own identity, pairings and grants.
        if let Some(proj) = directories::ProjectDirs::from("", "", "tunlion") {
            return proj.config_dir().to_path_buf();
        }
        // #184: route through home_dir() (USERPROFILE on Windows) instead of a
        // bare HOME read that falls back to "." on Windows.
        Self::home_dir().join(".config").join("tunlion")
    }

    /// Resolve a config-relative path (file or subdirectory).
    pub fn config_path(relative: impl AsRef<Path>) -> PathBuf {
        Self::config_dir().join(relative)
    }

    /// Platform-aware home directory for the current user.
    /// Unix: `$HOME`, else the password database's home for this uid.
    /// Windows: `%USERPROFILE%`. Falls back to `"."` when neither says; a
    /// caller that would PERSIST a path derived from it uses `home_dir_known`.
    pub fn home_dir() -> PathBuf {
        Self::home_dir_known().unwrap_or_else(|| PathBuf::from("."))
    }

    /// The home directory, or None when nothing names one. `env -u HOME` (cron,
    /// a container, a service manager) is not "no home": the password database
    /// still knows it, and reading it is what `getent passwd` does. Without
    /// this, `init` wrote `dir ./Tunlion` to the config, a path that names a
    /// different directory from every working directory the daemon runs in.
    /// Only an absolute answer counts.
    pub fn home_dir_known() -> Option<PathBuf> {
        #[cfg(unix)]
        {
            if let Ok(h) = std::env::var("HOME") {
                if !h.is_empty() {
                    return Some(PathBuf::from(h));
                }
            }
            passwd_home().filter(|p| p.is_absolute())
        }
        #[cfg(windows)]
        {
            std::env::var("USERPROFILE").ok().filter(|h| !h.is_empty()).map(PathBuf::from)
        }
        #[cfg(not(any(unix, windows)))]
        {
            None
        }
    }

    /// Platform-aware shell for PTY sessions. Returns `(argv, can_use_user)`.
    ///
    /// Resolution order (first match wins):
    /// 1. `shell_program` (from `--shell-program` flag)
    /// 2. `TUNLION_SHELL` env var
    /// 3. `tunlion set shell` config (passed via `shell_config`)
    /// 4. `$SHELL` on Unix / powershell→cmd on Windows
    /// 5. Hardcoded fallback (`/bin/bash` → `/bin/sh` / `cmd.exe`)
    ///
    /// The value is argv-split so it can carry args: `bash -l`, `pwsh -NoLogo`.
    /// On Unix, `shell_user` uses `runuser -l`; on Windows it's unsupported
    /// because running a process as another user requires either elevated
    /// privileges (CreateProcessAsUser) or the target user's credentials
    /// (CreateProcessWithLogonW), both of which have security implications.
    pub fn shell_argv(shell_program: Option<&str>, shell_config: Option<&str>, shell_user: Option<&str>) -> (Vec<String>, bool) {
        let configured = shell_program
            .map(|s| s.to_string())
            .or_else(|| std::env::var("TUNLION_SHELL").ok().filter(|s| !s.is_empty()))
            .or_else(|| shell_config.map(|s| s.to_string()));
        // Only a configured value is argv-split. The default is one program
        // path, and on Windows it usually has a space in it
        // (`C:\Program Files\PowerShell\7\pwsh.exe`): splitting it ran
        // `C:\Program` and every shell session failed to spawn.
        let parts: Vec<String> = match configured {
            Some(s) => split_shell_setting(&s),
            None => vec![Self::default_shell()],
        };
        #[cfg(unix)]
        {
            let argv = match shell_user {
                Some(user) => login_drop_argv(user),
                None => parts,
            };
            (argv, true)
        }
        #[cfg(windows)]
        {
            (parts, false)
        }
        #[cfg(not(any(unix, windows)))]
        {
            (parts, true)
        }
    }

    /// The argv that runs one `tunlion exec` program, dropped to `shell_user`
    /// through the SAME mechanism `shell_argv` uses for the PTY (`runuser` on
    /// Unix). The exec path spawns argv[] directly with no shell, so the drop
    /// uses runuser's command form (`-u <user> -- <program> <args>`) instead of
    /// `-l <user>`, which would need a shell to carry the command and lose argv
    /// exactness. `-p` keeps the exact, already-filtered environment the
    /// library built: without it runuser rewrites HOME/USER/LOGNAME, which
    /// would defeat both the target-user policy and an explicit `--env`
    /// override. No user: the argv is returned unchanged.
    ///
    /// Err where the PTY drop does not exist (Windows, see `shell_argv`): the
    /// caller must REFUSE the exec rather than run it as the daemon user, which
    /// would hand the peer the very authority `--shell-user` was set to remove.
    pub fn exec_as_user_argv(
        program: &str,
        args: &[String],
        shell_user: Option<&str>,
    ) -> std::result::Result<Vec<String>, String> {
        let mut direct = Vec::with_capacity(args.len() + 1);
        direct.push(program.to_string());
        direct.extend(args.iter().cloned());
        let Some(user) = shell_user else {
            return Ok(direct);
        };
        #[cfg(unix)]
        {
            Ok(command_drop_argv(user, direct))
        }
        #[cfg(not(unix))]
        {
            let _ = direct;
            Err(format!(
                "exec refused: --shell-user {user} is set but this platform cannot run a command as another account, and running it as the daemon user would ignore that setting"
            ))
        }
    }

    /// The account `tunlion exec` will actually run as, resolved before the
    /// child environment is built. `None` means the daemon user.
    ///
    /// Unix `--shell-user`: name/home/shell/uid come from the password
    /// database, never from the daemon's HOME/USER/SHELL. An unresolvable
    /// account is an error, so the exec is refused instead of running with the
    /// daemon's identity environment. For the daemon's own account the live
    /// login environment is preferred when it names an absolute home, with
    /// passwd as the fallback (the same rule `home_dir` uses).
    ///
    /// Windows: only the daemon's own account can be served; `--shell-user` is
    /// refused because deriving another account's profile needs its token
    /// (`CreateEnvironmentBlock`) or credentials. No daemon profile is ever
    /// handed to a target account.
    pub fn exec_user_context(user: Option<&str>) -> std::result::Result<ExecUserContext, String> {
        #[cfg(unix)]
        {
            if let Some(name) = user {
                return passwd_user_context(Some(name)).ok_or_else(|| {
                    format!(
                        "exec refused: --shell-user {name} is not a resolvable local account (password database lookup failed); running as the daemon user would ignore that setting"
                    )
                });
            }
            if let Some(passwd) = passwd_user_context(None) {
                let (env_name, env_home, env_shell) = daemon_login_env();
                return Ok(ExecUserContext {
                    name: env_name.unwrap_or(passwd.name),
                    home: env_home.unwrap_or(passwd.home),
                    shell: env_shell.or(passwd.shell),
                    uid: passwd.uid,
                });
            }
            // No passwd entry for the daemon user (minimal container). Keep the
            // existing env-based fallback for the daemon itself; a target user
            // still fails closed above.
            let (name, _, shell) = daemon_login_env();
            Ok(ExecUserContext {
                name: name.unwrap_or_default(),
                home: Self::home_dir(),
                shell,
                uid: None,
            })
        }
        #[cfg(windows)]
        {
            if let Some(name) = user {
                return Err(format!(
                    "exec refused: --shell-user {name} is set but Windows cannot derive a target account's token environment; refusing to run with the daemon's profile"
                ));
            }
            Ok(ExecUserContext {
                name: std::env::var("USERNAME")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_default(),
                home: Self::home_dir_known().unwrap_or_else(|| PathBuf::from(".")),
                shell: None,
                uid: None,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            if let Some(name) = user {
                return Err(format!(
                    "exec refused: --shell-user {name} is not supported on this platform"
                ));
            }
            Ok(ExecUserContext {
                name: String::new(),
                home: Self::home_dir(),
                shell: None,
                uid: None,
            })
        }
    }

    /// The shell a terminal on this machine would open for this account.
    ///
    /// Unix: the login shell the password database records (what sshd
    /// runs), then `$SHELL`, then bash, then sh.
    ///
    /// Windows, mirroring OpenSSH for Windows: the machine's configured
    /// `HKLM\SOFTWARE\OpenSSH` `DefaultShell` when it names an existing
    /// program, else PowerShell 7 (`pwsh`) when installed, else Windows
    /// PowerShell, else cmd. An explicit `--shell-program`, `TUNLION_SHELL`
    /// or `tunlion set shell-program` comes before all of this.
    fn default_shell() -> String {
        #[cfg(unix)]
        {
            passwd_user_context(None)
                .and_then(|u| u.shell)
                .filter(|s| !s.is_empty() && Path::new(s).exists())
                .or_else(|| std::env::var("SHELL").ok().filter(|s| !s.is_empty()))
                .unwrap_or_else(|| {
                    if Path::new("/bin/bash").exists() { "/bin/bash".into() } else { "/bin/sh".into() }
                })
        }
        #[cfg(windows)]
        {
            if let Some(configured) = openssh_default_shell() {
                return configured;
            }
            let program_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
            let pwsh = Path::new(&program_files).join(r"PowerShell\7\pwsh.exe");
            if pwsh.exists() {
                return pwsh.to_string_lossy().into_owned();
            }
            let account = account_environment().unwrap_or_default();
            if let Some(path) = filament_peerloop::shell::user_env::path_of(&account) {
                if let Some(found) = std::env::split_paths(path)
                    .map(|d| d.join("pwsh.exe"))
                    .find(|p| p.is_file())
                {
                    return found.to_string_lossy().into_owned();
                }
            }
            if Path::new("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe").exists() {
                "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".into()
            } else if Path::new("C:\\Windows\\System32\\cmd.exe").exists() {
                "C:\\Windows\\System32\\cmd.exe".into()
            } else {
                "cmd.exe".into()
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            "/bin/sh".into()
        }
    }
}

/// A configured shell value as argv: a value that names an existing program
/// as a whole (a Windows path with spaces in it) is that one program, anything
/// else is split on whitespace so it can carry arguments (`pwsh -NoLogo`).
pub(super) fn split_shell_setting(value: &str) -> Vec<String> {
    let whole = value.trim();
    if !whole.is_empty() && Path::new(whole).is_file() {
        return vec![whole.to_string()];
    }
    value.split_whitespace().map(str::to_string).collect()
}

/// OpenSSH for Windows' `DefaultShell` (`HKLM\SOFTWARE\OpenSSH`), when the
/// machine sets one that exists: the owner already chose what a remote
/// terminal opens here.
#[cfg(windows)]
fn openssh_default_shell() -> Option<String> {
    let out = command("reg")
        .args(["query", r"HKLM\SOFTWARE\OpenSSH", "/v", "DefaultShell"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_reg_sz(&String::from_utf8_lossy(&out.stdout), "DefaultShell")
        .filter(|p| Path::new(p).is_file())
}

/// The data of `name` in `reg query` output (`    name    REG_SZ    data`).
#[allow(dead_code)] // Windows only, tested everywhere
/// This terminal's window as `(cols, rows)`, or `None` when it cannot tell
/// (no terminal, or one that reports a zero dimension). A caller that must
/// send a size sends `filament_peerloop::shell::UNKNOWN_SIZE`; a resize with
/// no size is not sent.
pub fn terminal_size() -> Option<(u16, u16)> {
    crossterm::terminal::size().ok().filter(|(c, r)| *c > 0 && *r > 0)
}

pub fn parse_reg_sz(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let l = l.trim();
        let rest = l.strip_prefix(name)?.trim_start();
        let rest = rest
            .strip_prefix("REG_EXPAND_SZ")
            .or_else(|| rest.strip_prefix("REG_SZ"))?;
        Some(rest.trim().to_string()).filter(|s| !s.is_empty())
    })
}

/// The home directory the password database records for this effective uid.
#[cfg(unix)]
pub(super) fn passwd_home() -> Option<PathBuf> {
    use std::ffi::CStr;
    let uid = unsafe { libc::geteuid() };
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: getpwuid_r writes only into `pwd` and `buf`, both owned here and
    // sized as passed; `result` is either null or `&pwd`.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
        return None;
    }
    let dir = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_str().ok()?;
    (!dir.is_empty()).then(|| PathBuf::from(dir))
}

/// Tighten a directory we just created to owner-only, where the platform has
/// POSIX modes. BOTH ARMS LIVE HERE, per docs/design/platform-boundaries.md: on
/// Windows a directory created under the user's profile inherits an ACL that is
/// already owner-only, so there is nothing to set, and saying so in code is the
/// difference between "portable" and "never tested on the other platform".
/// Best effort: a config dir that exists with the wrong mode is not a reason to
/// fail the command that created it.
pub fn tighten_new_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

// The inbox/content directory creation moved to filament-transfer with the
// receiver's path bounds. Re-exported so every existing caller keeps its path.
pub use filament_transfer::path_bounds::{create_content_dirs, create_inbox_dir};

/// Keep the config dir owner-only on EVERY start: it holds keys, grants and the proxy token, and a dir someone
/// loosened (or a tool created 0755) would expose new files' NAMES and any file
/// a writer forgot to restrict. Only a directory this user owns, that is not a
/// symlink, and that is not a shared sticky dir (a TUNLION_CONFIG_DIR pointed
/// at /tmp must never be chmodded) is touched. Windows: the profile ACL is
/// already owner-only.
pub fn tighten_config_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let Ok(md) = std::fs::symlink_metadata(dir) else { return };
        let mode = md.permissions().mode();
        let mine = md.uid() == unsafe { libc::getuid() };
        if md.is_dir() && mine && mode & 0o1000 == 0 && mode & 0o077 != 0 {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

/// The file's identity number (its inode), so a replaced file reads as another
/// even when its size and time match. Windows has none readable from
/// metadata: 0, and the size and time stamp decide.
pub fn file_inode(m: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::ino(m)
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        0
    }
}

/// Open an owner-only (0600 on unix) log-style file, creating it if needed,
/// for appending, or truncating when `truncate`. An existing file with a
/// looser mode is tightened through the handle. Used for diag.jsonl and the
/// daemon logs, which carry peer names, addresses and activity.
pub fn open_private_log(path: &Path, truncate: bool) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata().map(|m| m.permissions().mode() & 0o077 != 0).unwrap_or(false) {
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
    }
    Ok(file)
}

/// Create a NEW file for writing that is owner-only (0600 on unix) from the
/// moment it exists: the mode is passed to the create itself, so there is no
/// window in which another account could open it, and it does not depend on
/// the process umask (a daemon started with umask 0 made 0666 sidecars).
/// Fails if anything (a file, a planted symlink) already sits at `path`.
/// Windows: files take the containing directory's ACL; nothing to set here.
///
/// Moved to `filament-peerloop::recv` with the `.part.meta` sidecar that is its
/// only production consumer; re-exported so `platform::create_new_private` and
/// its mode test keep resolving to the one implementation.
pub use filament_peerloop::recv::create_new_private;

/// The same received-file mode for something auto-extract just created at
/// `path` (never a symlink: extraction skips links and never overwrites):
/// 0644 under the umask, or 0755 for a directory or an executable. Windows:
/// nothing to set.
pub fn publish_received_path(path: &Path, executable: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Ok(());
        }
        let base = if executable { 0o755 } else { 0o644 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(base & !filament_peerloop::recv::process_umask()))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, executable);
        Ok(())
    }
}

/// Permission bits of the file at `path` (the link itself, never its target),
/// or None where the platform has no POSIX modes. Lets portable tests assert
/// owner-only files without a platform branch of their own.
#[cfg(test)]
pub fn file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path).ok().map(|m| m.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

// ------------------------------------------------------ termination signal --

/// Wait for a signal that ends the process from outside (SIGTERM, SIGHUP,
/// SIGQUIT on Unix) and return the conventional exit status for it (128 + n).
/// Never resolves where there is no such signal to wait for. A caller holding
/// the terminal in raw mode restores it before exiting: a signal skips every
/// Drop, so a guard alone would leave the user's shell stair-stepping.
pub async fn termination_signal() -> i32 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut term), Ok(mut hup), Ok(mut quit)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
            signal(SignalKind::quit()),
        ) else {
            return std::future::pending::<i32>().await;
        };
        tokio::select! {
            _ = term.recv() => 143,
            _ = hup.recv() => 129,
            _ = quit.recv() => 131,
        }
    }
    #[cfg(not(unix))]
    {
        std::future::pending::<i32>().await
    }
}

// ------------------------------------------------------------ SecretFile --

// The safe restricted-file writer now lives in the standalone `secret-write`
// crate. Re-exported here so existing `crate::platform::SecretFile` call sites
// (identity.rs, sshkeys.rs, capability.rs, main.rs, overlay.rs, settings.rs)
// keep resolving unchanged.
pub use secret_write::SecretFile;

/// Host key-persistence adapter for the standalone `filament-id` crate: it
// ------------------------------------------------------- mount prerequisite --

/// Whether this machine can present a local mount at all, checked before any
/// connection is made. Linux needs the FUSE device: without /dev/fuse (a
/// container started without `--device /dev/fuse`, or no fuse module) the mount
/// can only fail, and it used to fail late, as exit 1, after saying "mounted".
/// Err carries the sentence to show; elsewhere the platform adapter reports
/// its own prerequisite.
pub fn mount_prerequisite() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if !Path::new("/dev/fuse").exists() {
            return Err(
                "this machine cannot mount: /dev/fuse is missing. Install FUSE (the fuse3 package), or start the container with --device /dev/fuse, then run the mount again"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Set in the environment of the daemon `spawn_detached` starts. See `up_cmd`.
pub const DETACHED_CHILD_ENV: &str = "TUNLION_DETACHED_CHILD";

/// Resolves when this process is asked to terminate (SIGTERM on unix). Never
/// resolves where there is no such request to wait for (Windows has no
/// SIGTERM; a console close arrives as Ctrl-C/Ctrl-Break there). Installing
/// the handler replaces SIGTERM's default action, so the caller must exit.
pub async fn terminate_requested() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            term.recv().await;
            return;
        }
    }
    std::future::pending::<()>().await
}

/// Spawn `exe` with `args` detached from this process's terminal, its stdout
/// and stderr appended to `log`. One portable operation with two arms, written
/// together: the unix arm detaches with `setsid`, the Windows arm with
/// `CREATE_NO_WINDOW | DETACHED_PROCESS`; both redirect the child's console to
/// the same log file. The caller polls the pidfile itself for "is it up yet"
/// (`daemon_alive` is portable since #204).
///
/// The two arms MUST ship together. #215 was a half-written detach: the
/// Windows arm computed the log path and then discarded it, so `logs`,
/// `up`-follows and `--detach` all dead-ended on a file that never appeared.
/// Whether a terminal clipboard write (OSC 52) can plausibly land somewhere.
/// macOS and Windows sessions always have a clipboard. On Linux and the BSDs
/// only a graphical session (X11 or Wayland) has one; a headless box, a
/// console, or a plain ssh login has none we can know about, so `send` must
/// not claim "(copied to clipboard)" there.
pub fn clipboard_reachable() -> bool {
    #[cfg(any(target_os = "macos", windows))]
    {
        true
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
        set("DISPLAY") || set("WAYLAND_DISPLAY")
    }
}

/// What a FUSE mount needs before `mount` may say "mounted": the kernel
/// device and (unless root, which can mount directly) the setuid helper the
/// `fuser` crate execs. `Err` names the missing piece and how to install it,
/// per distro. Elsewhere (macOS/Windows have their own stacks) nothing to check.
pub fn fuse_prerequisites() -> std::result::Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let install = fuse_install_hint();
        if !Path::new("/dev/fuse").exists() {
            return Err(format!(
                "FUSE is not available here: /dev/fuse does not exist. Load the module with `sudo modprobe fuse`{}; inside a container, start it with `--device /dev/fuse --cap-add SYS_ADMIN`.",
                if install.is_empty() { String::new() } else { format!(" (and install it: `{install}`)") }
            ));
        }
        let root = unsafe { libc::geteuid() } == 0;
        let helper = ["fusermount3", "fusermount"].iter().any(|h| {
            std::env::var_os("PATH")
                .map(|p| std::env::split_paths(&p).any(|d| d.join(h).is_file()))
                .unwrap_or(false)
        });
        if !root && !helper {
            return Err(format!(
                "FUSE's mount helper (fusermount3) is not installed, so this user cannot mount. Install it: `{}`",
                if install.is_empty() { "your distribution's fuse3 package" } else { install }
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(())
    }
}

/// The install command for FUSE 3 on this Linux distribution, from the
/// os-release file (read only). Empty when the distribution is not recognised.
#[cfg(target_os = "linux")]
fn fuse_install_hint() -> &'static str {
    let text = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .map(|v| v.trim_matches('"').to_ascii_lowercase())
            .unwrap_or_default()
    };
    let ids = format!("{} {}", field("ID="), field("ID_LIKE="));
    let has = |n: &str| ids.split_whitespace().any(|w| w == n);
    if has("debian") || has("ubuntu") {
        "sudo apt install fuse3"
    } else if has("fedora") || has("rhel") || has("centos") {
        "sudo dnf install fuse3"
    } else if has("arch") {
        "sudo pacman -S fuse3"
    } else if has("alpine") {
        "sudo apk add fuse3"
    } else if has("opensuse") || has("suse") || has("sles") {
        "sudo zypper install fuse3"
    } else {
        ""
    }
}

/// Every child process tunlion starts is built here, never with a bare
/// `Command::new` (cli/tests/surface_spawn.rs holds that line).
///
/// Why: on Windows a process with no console of its own (the daemon after
/// `up --detach`, which `spawn_detached` starts with DETACHED_PROCESS, or one
/// started at logon) hands every console child (netsh, icacls, whoami, reg,
/// schtasks, taskkill, ssh, ...) a brand new console window, which flashes on
/// screen. So when this process has no console, children get CREATE_NO_WINDOW.
/// When it does have one (an interactive `tunlion` in a terminal), children
/// inherit it as before, so an interactive child such as `ssh` keeps working.
/// Elsewhere this is `Command::new`.
pub fn command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut c = std::process::Command::new(program); // spawn-helper
    // A raised open-file limit (filament_peerloop::fd_limit) is this
    // process's, never its children's.
    filament_peerloop::fd_limit::restore_in_child(&mut c);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if let Some(flags) = no_console_flags() {
            c.creation_flags(flags);
        }
    }
    c
}

/// `command` for tokio: the same rule, for the async spawn sites.
pub fn tokio_command(program: impl AsRef<std::ffi::OsStr>) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(program); // spawn-helper
    filament_peerloop::fd_limit::restore_in_tokio_child(&mut c);
    #[cfg(windows)]
    {
        if let Some(flags) = no_console_flags() {
            c.creation_flags(flags);
        }
    }
    c
}

/// CREATE_NO_WINDOW when this process has no console window, else None.
#[cfg(windows)]
fn no_console_flags() -> Option<u32> {
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    // SAFETY: GetConsoleWindow takes no arguments and only reads this
    // process's console attachment.
    let hwnd = unsafe { windows_sys::Win32::System::Console::GetConsoleWindow() };
    hwnd.is_null().then_some(CREATE_NO_WINDOW)
}

pub const READY_PIPE_ENV: &str = "TUNLION_READY_FD";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyEdge {
    Ready,
    Closed,
    Timeout,
}

pub struct ReadyPipeReader {
    #[cfg(unix)]
    fd: std::os::fd::OwnedFd,
    #[cfg(windows)]
    handle: std::os::windows::io::OwnedHandle,
}

impl ReadyPipeReader {
    pub fn wait_until_ready(&mut self, timeout: std::time::Duration) -> ReadyEdge {
        #[cfg(unix)]
        {
            use std::io::Read;
            use std::os::fd::AsRawFd;
            let deadline = std::time::Instant::now() + timeout;
            loop {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                let ms = left.as_millis().min(i32::MAX as u128) as i32;
                let mut pfd = libc::pollfd {
                    fd: self.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: valid pollfd on owned descriptor.
                let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return ReadyEdge::Closed;
                }
                if rc == 0 {
                    return ReadyEdge::Timeout;
                }
                let mut buf = [0u8; 1];
                let mut f = unsafe {
                    use std::os::fd::FromRawFd;
                    std::mem::ManuallyDrop::new(std::fs::File::from_raw_fd(self.fd.as_raw_fd()))
                };
                return match f.read(&mut buf) {
                    Ok(1) => ReadyEdge::Ready,
                    _ => ReadyEdge::Closed,
                };
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            let deadline = std::time::Instant::now() + timeout;
            let raw = self.handle.as_raw_handle();
            loop {
                let mut avail: u32 = 0;
                // SAFETY: raw is a valid pipe read handle owned by self.
                let ok = unsafe {
                    windows_sys::Win32::System::Pipes::PeekNamedPipe(
                        raw,
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        &mut avail,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    return ReadyEdge::Closed;
                }
                if avail > 0 {
                    let mut buf = [0u8; 1];
                    let mut read = 0u32;
                    let ok = unsafe {
                        windows_sys::Win32::Storage::FileSystem::ReadFile(
                            raw,
                            buf.as_mut_ptr(),
                            1,
                            &mut read,
                            std::ptr::null_mut(),
                        )
                    };
                    return if ok != 0 && read == 1 {
                        ReadyEdge::Ready
                    } else {
                        ReadyEdge::Closed
                    };
                }
                if std::time::Instant::now() >= deadline {
                    return ReadyEdge::Timeout;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = timeout;
            ReadyEdge::Timeout
        }
    }
}

static READY_NOTIFIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Child side of the inherited ready pipe: writes one byte and closes the
/// inherited write descriptor/handle. Best-effort and idempotent.
pub fn notify_ready_pipe() {
    if READY_NOTIFIED.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let Ok(raw) = std::env::var(READY_PIPE_ENV) else {
        return;
    };
    let Ok(val) = raw.trim().parse::<usize>() else {
        return;
    };
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        if let Ok(fd) = i32::try_from(val) {
            if fd >= 0 {
                // SAFETY: inherited write-end pipe descriptor passed once via READY_PIPE_ENV.
                let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
                let _ = f.write_all(b"1");
                let _ = f.flush();
            }
        }
    }
    #[cfg(windows)]
    {
        use std::io::Write;
        use std::os::windows::io::{FromRawHandle, RawHandle};
        if val != 0 {
            // SAFETY: inherited write-end pipe handle passed once via READY_PIPE_ENV.
            let mut f = unsafe { std::fs::File::from_raw_handle(val as RawHandle) };
            let _ = f.write_all(b"1");
            let _ = f.flush();
        }
    }
}

pub fn spawn_detached(exe: &Path, args: &[&str], log: &Path) -> Result<std::process::Child> {
    let (child, _) = spawn_detached_inner(exe, args, log, false)?;
    Ok(child)
}

pub fn spawn_detached_with_ready(
    exe: &Path,
    args: &[&str],
    log: &Path,
) -> Result<(std::process::Child, Option<ReadyPipeReader>)> {
    spawn_detached_inner(exe, args, log, true)
}

fn spawn_detached_inner(
    exe: &Path,
    args: &[&str],
    log: &Path,
    with_ready_pipe: bool,
) -> Result<(std::process::Child, Option<ReadyPipeReader>)> {
    // Name the path in every failure: a HOME that does not exist used to print
    // only "No such file or directory (os error 2)", which names nothing.
    if let Some(parent) = log.parent() {
        create_private_dir_all(parent).map_err(|e| {
            anyhow::anyhow!("cannot create the config directory {}: {e}", parent.display())
        })?;
    }
    let log_file = open_private_log(log, false)
        .map_err(|e| anyhow::anyhow!("cannot open the daemon log {}: {e}", log.display()))?;
    let mut cmd = command(exe);
    cmd.args(args);
    // Marks the child as the detached daemon, whose console is `log`: it must
    // never follow that log (see up_cmd). Windows needs this; unix also
    // compares the inode.
    cmd.env(DETACHED_CHILD_ENV, "1");
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::from(log_file.try_clone()?));
    cmd.stderr(std::process::Stdio::from(log_file));
    #[cfg(unix)]
    let (reader, _writer_keep) = if with_ready_pipe {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let mut fds = [0i32; 2];
        // SAFETY: pipe with a two-element array. pipe2 does not exist on
        // macOS, so both ends are marked close-on-exec with fcntl; only the
        // write end is kept open in the child, by pre_exec below.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        for fd in [&r, &w] {
            // SAFETY: fcntl on a descriptor this function owns.
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        let w_raw = w.as_raw_fd();
        cmd.env(READY_PIPE_ENV, w_raw.to_string());
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(move || {
                libc::setsid();
                let flags = libc::fcntl(w_raw, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(w_raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }
        (Some(ReadyPipeReader { fd: r }), Some(w))
    } else {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        (None, None)
    };
    #[cfg(windows)]
    let (reader, _writer_keep) = {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        const DETACHED_PROCESS: u32 = 0x00000008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
        stop_std_handle_inheritance();
        if with_ready_pipe {
            let mut sa = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: std::ptr::null_mut(),
                bInheritHandle: 1,
            };
            let mut r_raw: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
            let mut w_raw: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
            let ok = unsafe {
                windows_sys::Win32::System::Pipes::CreatePipe(&mut r_raw, &mut w_raw, &mut sa, 0)
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let r = unsafe { OwnedHandle::from_raw_handle(r_raw as _) };
            let w = unsafe { OwnedHandle::from_raw_handle(w_raw as _) };
            unsafe {
                windows_sys::Win32::Foundation::SetHandleInformation(
                    r.as_raw_handle() as _,
                    windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT,
                    0,
                );
            }
            cmd.env(READY_PIPE_ENV, (w.as_raw_handle() as usize).to_string());
            (Some(ReadyPipeReader { handle: r }), Some(w))
        } else {
            (None, None)
        }
    };
    #[cfg(not(any(unix, windows)))]
    {
        let _ = with_ready_pipe;
        anyhow::bail!("detached spawn is not supported on this platform");
    }
    let child = cmd.spawn()?;
    drop(_writer_keep);
    Ok((child, reader))
}

/// Keep this process's own stdin/stdout/stderr out of a detached daemon.
///
/// Windows `CreateProcess` is called with handle inheritance on (it has to be,
/// for the log file the daemon writes to), and that passes on EVERY inheritable
/// handle this process holds, not only the three it was given. A `tunlion`
/// started with its output captured (PowerShell `$x = tunlion up --detach`, a
/// redirect, a CI step, a scheduled task wrapper) holds the capturing pipe as
/// an inheritable stdout, so the daemon kept a stray copy of it for its whole
/// life and the caller waited for an end of file that never came: `up
/// --detach` printed "serving" and never returned (observed on a real
/// windows-latest runner, a 54-minute hang until the job was cancelled).
/// Unix is unaffected: Rust opens every descriptor close-on-exec and the
/// child's 0/1/2 are replaced.
///
/// Clearing the inherit flag on our three standard handles is enough and is
/// safe for later spawns: a child given `Stdio::inherit()` receives a fresh
/// inheritable duplicate, not the original handle.
#[cfg(windows)]
fn stop_std_handle_inheritance() {
    use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: GetStdHandle has no preconditions; SetHandleInformation only
        // changes a flag on a handle this process owns and fails cleanly on a
        // null or invalid one.
        unsafe {
            let h = GetStdHandle(which);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

// ------------------------------------------------------------- environment --

/// The OS default environment for a new process of this account, read
/// fresh now: Windows' `CreateEnvironmentBlock` on this process's token
/// (an `Err` for a service account), the pam_env defaults on Unix. A served
/// exec or shell is built on it, never on this process's own environment
/// (`filament_peerloop::shell::user_env`).
pub fn account_environment() -> std::result::Result<Vec<(String, String)>, String> {
    filament_peerloop::shell::user_env::os_account_environment()
}

/// The daemon's own PATH. Search-path fallback for `argv[0]` only where the
/// account default carries none and there is no standard path to offer:
/// Windows. Unix falls back to the standard sshd path instead.
#[cfg(windows)]
pub fn daemon_path() -> Option<String> {
    std::env::var_os("PATH").map(|p| p.to_string_lossy().into_owned())
}

#[cfg(not(windows))]
pub fn daemon_path() -> Option<String> {
    None
}

// --------------------------------------------------- process identity --

/// The absolute path of the executable backing a live process, or `None` when
/// the pid does not name a process we can inspect (a dead or recycled pid).
/// This is the identity check behind `daemon_alive`: a command-line substring
/// can be defeated by renaming the binary, the executable path cannot.
///
/// Linux reads the `/proc/<pid>/exe` symlink, macOS asks libproc for the pid's
/// image path, and Windows asks the kernel for the full image name (there is no
/// /proc on either). The arms must ship together; a missing variant makes
/// `daemon_alive` constant-false on that platform, which is the #204 bug this
/// predicate exists to close for good.
/// Another process's full argv, where the platform exposes it to the same
/// user (Linux: `/proc/<pid>/cmdline`). None elsewhere; callers say what they
/// could not read rather than guess.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn process_argv(pid: u32) -> Option<Vec<String>> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    Some(
        raw.split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect(),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn process_argv(_pid: u32) -> Option<Vec<String>> {
    None
}

/// The launchd service target (`gui/<uid>/autumated.tunlion` or
/// `system/autumated.tunlion`) whose running job is `pid`, or None. Always
/// None off macOS.
pub fn launchd_target_running(pid: u32) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let uid = unsafe { libc::getuid() };
        for target in [
            format!("gui/{uid}/{LAUNCHD_LABEL}"),
            format!("system/{LAUNCHD_LABEL}"),
        ] {
            let Ok(out) = command("launchctl").args(["print", &target]).output() else {
                continue;
            };
            if out.status.success() && launchd_pid(&String::from_utf8_lossy(&out.stdout)) == Some(pid) {
                return Some(target);
            }
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        None
    }
}

/// The running pid in `launchctl print <target>` output (`\tpid = 123`).
pub fn launchd_pid(print: &str) -> Option<u32> {
    print.lines().find_map(|l| {
        let (k, v) = l.trim().split_once(" = ")?;
        (k == "pid").then(|| v.trim().parse().ok()).flatten()
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn process_exe_path(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(target_os = "macos")]
#[link(name = "proc")]
unsafe extern "C" {
    fn proc_pidpath(pid: i32, buffer: *mut u8, buffersize: u32) -> i32;
}

#[cfg(target_os = "macos")]
pub fn process_exe_path(pid: u32) -> Option<PathBuf> {
    let mut buf = vec![0u8; 4096];
    let n = unsafe { proc_pidpath(pid as i32, buf.as_mut_ptr(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    // proc_pidpath may include the NUL terminator in its return count.
    let mut end = (n as usize).min(buf.len());
    if end > 0 && buf[end - 1] == 0 {
        end -= 1;
    }
    String::from_utf8(buf[..end].to_vec()).ok().map(PathBuf::from)
}

#[cfg(target_os = "windows")]
pub fn process_exe_path(pid: u32) -> Option<PathBuf> {
    unsafe {
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
            fn QueryFullProcessImageNameW(h: isize, flags: u32, buf: *mut u16, size: *mut u32) -> i32;
            fn CloseHandle(h: isize) -> i32;
        }
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h == 0 {
            return None;
        }
        let mut buf = [0u16; 512];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(h);
        if ok == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..size as usize]);
        Some(PathBuf::from(path))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "windows")))]
pub fn process_exe_path(_pid: u32) -> Option<PathBuf> {
    None
}

// ------------------------------------------------------------ hostname --

/// The machine's hostname as the OS reports it, or `None` when it cannot be
/// read. Unix asks the kernel (`gethostname`) rather than reading
/// /etc/hostname, which macOS does not have; Windows reads COMPUTERNAME.
#[cfg(unix)]
pub fn os_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = String::from_utf8_lossy(&buf[..end]).trim().to_string();
    (!name.is_empty()).then_some(name)
}

#[cfg(windows)]
pub fn os_hostname() -> Option<String> {
    std::env::var("COMPUTERNAME").ok().filter(|s| !s.trim().is_empty())
}

// ------------------------------------------------------- InstallSource --
// How this copy was installed (receipt, package database, path pattern) and
// what `tunlion update` may do about it: platform/install_source.rs.

/// Whether this build can publish a downloaded folder file. Browse and preview
/// are protocol-level everywhere; download publication needs the `mount-server`
/// feature and a pinned no-clobber publisher. Linux and Windows both provide one
/// (`download_output::OwnedDownload`); Windows publishes through a retained
/// directory HANDLE and does not claim directory-entry durability.

/// The hidden `__win-pty-smoke` test command. Both arms here so the command
/// itself is portable: Windows runs the relay smoke; elsewhere it refuses.
#[cfg(feature = "test-hooks")]
pub fn win_pty_smoke(mode: &str) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        crate::platform::win_pty::smoke(mode)
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!("__win-pty-smoke {mode}: the Windows PTY relay exists only on Windows")
    }
}

/// The account this process runs as (its effective uid's login name) and
/// whether it is root. Off Unix, the user name the environment gives, never
/// root.
pub(crate) fn daemon_account() -> (String, bool) {
    #[cfg(unix)]
    {
        use std::ffi::CStr;
        let uid = unsafe { libc::geteuid() };
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf = vec![0 as libc::c_char; 16 * 1024];
        // SAFETY: getpwuid_r writes only into `pwd` and `buf`, both owned here.
        let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
        let name = (rc == 0 && !result.is_null() && !pwd.pw_name.is_null())
            .then(|| unsafe { CStr::from_ptr(pwd.pw_name) }.to_str().ok().map(str::to_string))
            .flatten()
            .unwrap_or_else(|| uid.to_string());
        (name, process_is_root())
    }
    #[cfg(not(unix))]
    {
        (std::env::var("USERNAME").unwrap_or_else(|_| "user".into()), false)
    }
}

/// Ensure the systemd-resolved polkit rule for the current user is installed.
/// Returns true when it is in place or root needs none; false where there is
/// no such rule or it could not be written.
pub(crate) fn ensure_resolved_polkit_rule() -> bool {
    #[cfg(target_os = "linux")]
    {
        install_service::ensure_resolved_polkit_rule()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// This process is root: uid 0 for both the real and the effective user.
/// Never true off Unix, where a temporary shell is not served.
pub(crate) fn process_is_root() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::getuid() == 0 && libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Can this build serve a temporary-access SHELL (a real interactive PTY on the
/// host's account)? Unix builds with the PTY server only, today.
pub fn temporary_shell_supported() -> bool {
    cfg!(all(unix, feature = "pty-server"))
}

pub fn folder_download_supported() -> bool {
    cfg!(all(any(target_os = "linux", target_os = "windows"), feature = "mount-server"))
}

/// Policy routing for exit nodes, kept behind the platform adapter so the rest
/// of the tree stays free of `cfg(target_os)`.
///
/// The exit-node design (docs/design/subnet-routes.md) is expressed in iproute2
/// terms: a dedicated table, a rule, and carve-outs. That vocabulary is Linux's.
/// macOS and Windows have policy routing, but neither speaks these commands, so
/// the honest portable contract is "supported, or say so", not a silent no-op
/// that would leave a caller believing traffic is tunnelled when it is not.
pub mod policy_route {
    /// Whether this platform can install the exit-route policy at all.
    pub fn supported() -> bool {
        cfg!(target_os = "linux")
    }

    /// The current default gateway, if one can be determined.
    pub fn default_gateway() -> Option<String> {
        #[cfg(target_os = "linux")]
        {
            let out = crate::platform::command("ip")
                .args(["-4", "route", "show", "default"])
                .output()
                .ok()?;
            let text = String::from_utf8_lossy(&out.stdout);
            let mut fields = text.split_whitespace();
            while let Some(f) = fields.next() {
                if f == "via" {
                    return fields.next().map(str::to_string);
                }
            }
            None
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    /// Run one `ip` plan produced by `exit_route`.
    ///
    /// Every step is attempted even after one fails, because a partly-applied
    /// plan whose CARVE-OUTS succeeded is strictly safer than one abandoned
    /// after the default route went in. Deleting something already absent is
    /// success, not failure: reconciliation is repeated and idempotent.
    pub fn run_plan(plan: &[Vec<String>]) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            let mut failures = Vec::new();
            for step in plan {
                match crate::platform::command("ip").args(step).output() {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => {
                        let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                        if !err.contains("No such process") && !err.contains("not found") {
                            failures.push(format!("ip {}: {err}", step.join(" ")));
                        }
                    }
                    Err(e) => failures.push(format!("ip {}: {e}", step.join(" "))),
                }
            }
            return if failures.is_empty() { Ok(()) } else { Err(failures.join("; ")) };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = plan;
            Err("policy routing is implemented for Linux only".to_string())
        }
    }
}

/// Whether a compiled terminfo entry for `name` is installed on this machine.
///
/// Used to decide the TERM a remote shell gets (l2::effective_term): forwarding
/// a terminal name the machine has no entry for makes curses programs refuse
/// outright ("missing or unsuitable terminal: xterm-kitty"). Probes ncurses' own
/// search path -- $TERMINFO, ~/.terminfo, $TERMINFO_DIRS, then the system
/// directories -- in both the first-character and the hex-code subdirectory
/// layouts (Linux and macOS respectively). `name` must already be validated by
/// the caller: it comes from a peer and is joined onto directories here.
///
/// Windows has no terminfo (ConPTY), so every name is "available" and the
/// requested one is kept.
pub fn terminfo_exists(name: &str) -> bool {
    #[cfg(unix)]
    {
        let Some(first) = name.chars().next() else { return false };
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(d) = std::env::var_os("TERMINFO") {
            dirs.push(d.into());
        }
        dirs.push(Paths::home_dir().join(".terminfo"));
        if let Some(list) = std::env::var_os("TERMINFO_DIRS") {
            dirs.extend(std::env::split_paths(&list).filter(|p| !p.as_os_str().is_empty()));
        }
        for d in [
            "/etc/terminfo",
            "/lib/terminfo",
            "/usr/share/terminfo",
            "/usr/lib/terminfo",
            "/usr/local/share/terminfo",
        ] {
            dirs.push(d.into());
        }
        let hex = format!("{:x}", first as u32);
        dirs.iter().any(|d| {
            d.join(first.to_string()).join(name).is_file() || d.join(&hex).join(name).is_file()
        })
    }
    #[cfg(not(unix))]
    {
        let _ = name;
        true
    }
}

/// The local console's modes around an interactive remote PTY.
///
/// WINDOWS: crossterm's raw mode only clears line input, echo and processed
/// input. It never sets ENABLE_VIRTUAL_TERMINAL_INPUT, so mouse events (and
/// arrow, function and other special keys) arrive as INPUT_RECORDs that a plain
/// stdin byte read never sees: a remote tmux asking for mouse reports never got
/// one, while `--ssh` worked because OpenSSH for Windows sets the flag itself.
/// `enable_vt` adds VT input, clears quick-edit (with ENABLE_EXTENDED_FLAGS, or
/// the change is ignored) so clicks are not kept for the console's own
/// selection, and adds VT output processing so the remote app's mouse request is
/// honoured even on the classic console host. `restore` puts back the exact
/// original modes. Only mode numbers are kept, never a HANDLE: in windows-sys
/// 0.59 a HANDLE is a raw pointer (not Send) and this lives in async code.
///
/// ELSEWHERE: a terminal already delivers mouse and keys as bytes in raw mode,
/// so every call is a no-op.
pub struct ConsoleModes {
    #[cfg(windows)]
    input: Option<u32>,
    #[cfg(windows)]
    output: Option<u32>,
}

impl ConsoleModes {
    /// Record the console's modes as they are now, BEFORE anything changes them.
    pub fn snapshot() -> Self {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::{STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
            ConsoleModes {
                input: win_console_get(STD_INPUT_HANDLE),
                output: win_console_get(STD_OUTPUT_HANDLE),
            }
        }
        #[cfg(not(windows))]
        {
            ConsoleModes {}
        }
    }

    /// Call AFTER entering raw mode.
    pub fn enable_vt(&self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::{
                ENABLE_EXTENDED_FLAGS, ENABLE_QUICK_EDIT_MODE, ENABLE_VIRTUAL_TERMINAL_INPUT,
                ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
            };
            if let Some(cur) = win_console_get(STD_INPUT_HANDLE) {
                let want = (cur | ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_EXTENDED_FLAGS)
                    & !ENABLE_QUICK_EDIT_MODE;
                win_console_set(STD_INPUT_HANDLE, want);
            }
            if let Some(cur) = win_console_get(STD_OUTPUT_HANDLE) {
                win_console_set(STD_OUTPUT_HANDLE, cur | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }

    /// Put back exactly what `snapshot` recorded.
    pub fn restore(&self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::{STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
            if let Some(m) = self.input {
                win_console_set(STD_INPUT_HANDLE, m);
            }
            if let Some(m) = self.output {
                win_console_set(STD_OUTPUT_HANDLE, m);
            }
        }
    }
}

/// Let the console interpret the escape sequences the menus and colours write.
///
/// WINDOWS: a classic console host (a Start Menu launch on Windows 10) has VT
/// output processing OFF until a program asks for it. Nothing asked before the
/// first menu drew, so `\x1b[2K` and the colour codes could print as literal
/// `←[2K` until a later crossterm call happened to switch it on. Output only:
/// VT *input* would change how keys reach crossterm, which the pickers rely on.
///
/// ELSEWHERE: terminals already interpret escapes; a no-op.
pub fn enable_vt_output() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
        for handle in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            if let Some(cur) = win_console_get(handle) {
                if cur & ENABLE_VIRTUAL_TERMINAL_PROCESSING == 0 {
                    win_console_set(handle, cur | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                }
            }
        }
    }
}

/// True when this process is the only one attached to its console, which is
/// what a Start Menu or Explorer launch looks like: the console window was made
/// for us and closes the moment we exit. Run from cmd/PowerShell/Terminal, the
/// shell shares the console, so the count is at least two.
///
/// ELSEWHERE: there is no such window to lose; always false.
pub fn console_is_ours() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::GetConsoleProcessList;
        let mut ids = [0u32; 4];
        // SAFETY: writes at most `ids.len()` process ids into a valid buffer and
        // returns how many processes share the console (0 on failure).
        let attached = unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) };
        attached == 1
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Keep THIS process alive through console Ctrl-C/Ctrl-Break: the Start Menu
/// launcher shares its console with the child it runs, the child decides what
/// Ctrl-C means, and the launcher must not die of it and take the window with
/// it. A handler, not the inherited "ignore" flag, so the child keeps normal
/// Ctrl-C behaviour. Elsewhere there is no such launcher; a no-op.
pub fn ignore_console_interrupts() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT};
        unsafe extern "system" fn handler(kind: u32) -> windows_sys::Win32::Foundation::BOOL {
            i32::from(kind == CTRL_C_EVENT || kind == CTRL_BREAK_EVENT)
        }
        // SAFETY: registers a plain function pointer that touches no state.
        unsafe {
            SetConsoleCtrlHandler(Some(handler), 1);
        }
    }
}

/// Windows has the validated download publisher (mount-server), so the CLI
/// offers Download there.
#[cfg(all(test, target_os = "windows", feature = "mount-server"))]
#[test]
fn windows_offers_folder_download() {
    assert!(folder_download_supported());
}

#[cfg(windows)]
fn win_console_get(which: u32) -> Option<u32> {
    use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle};
    let mut mode: u32 = 0;
    // SAFETY: GetStdHandle has no preconditions; GetConsoleMode writes one u32
    // through a valid pointer and fails cleanly on a non-console handle.
    let ok = unsafe { GetConsoleMode(GetStdHandle(which), &mut mode) };
    (ok != 0).then_some(mode)
}

#[cfg(windows)]
fn win_console_set(which: u32, mode: u32) {
    use windows_sys::Win32::System::Console::{GetStdHandle, SetConsoleMode};
    // SAFETY: as above; a failure leaves the console unchanged.
    unsafe {
        SetConsoleMode(GetStdHandle(which), mode);
    }
}

/// A deterministic Unix PTY fixture: emit a prefix, wait for a line, emit its
/// continuation, then wait again. No interactive Windows console coverage is
/// implied by this fixture; that requires a different host-specific driver.
#[cfg(test)]
pub fn pty_mode_test_argv(before: &str, after: &str) -> Option<Vec<String>> {
    #[cfg(unix)]
    {
        Some(vec![
            "/bin/sh".into(),
            "-c".into(),
            "stty -echo; printf '%s' \"$1\"; IFS= read -r line; printf '%s' \"$2\"; IFS= read -r line".into(),
            "pty-mode-test".into(),
            before.into(),
            after.into(),
        ])
    }
    #[cfg(not(unix))]
    {
        let _ = (before, after);
        None
    }
}

/// Create a symlink, for tests that need a symlinked entry in a fixture.
///
/// Both arms live here because platform differences belong in `platform/` (docs/design/platform-boundaries.md):
/// the budget for platform-conditional blocks in every file outside this directory is 0, so moving the
/// branch here is exactly what that budget asks for. The `Result` is the point: creating a symlink on
/// Windows needs SeCreateSymbolicLinkPrivilege (or Developer Mode), so a caller checks the capability
/// rather than guessing it from the platform, and an error means "this host cannot exercise that arm",
/// not "the product is broken".
/// The platform fact effective_term relies on, tested where the conditional
/// lives: on unix an invented terminal name has no terminfo entry, and a name
/// every CI image ships does. (On Windows terminfo_exists is true by design.)
#[cfg(all(test, unix))]
#[test]
fn terminfo_lookup_distinguishes_known_from_invented_names() {
    assert!(!terminfo_exists("definitely-not-a-real-terminal-x9"));
    assert!(terminfo_exists("xterm-256color"), "every Linux/macOS image ships xterm-256color");
}

#[cfg(test)]
pub fn symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        // Creating a file-typed link to an existing directory can succeed, but
        // that link cannot be traversed as a directory. Do not treat successful
        // creation as proof that the target type matched.
        if target.is_dir() {
            std::os::windows::fs::symlink_dir(target, link)
        } else {
            std::os::windows::fs::symlink_file(target, link)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link);
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no symlink support on this platform"))
    }
}

// --------------------------------------------------------------- disk space --

/// Bytes available to this (unprivileged) user on the filesystem holding `dir`,
/// or `None` when the platform cannot say. Used to refuse a transfer that cannot
/// fit BEFORE accepting it, instead of discovering ENOSPC half way through and
/// reporting it as a checksum failure.
pub fn free_space(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return None;
        }
        let unit = if st.f_frsize as u64 > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
        Some((st.f_bavail as u64).saturating_mul(unit))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let mut avail: u64 = 0;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut avail,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 { None } else { Some(avail) }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        None
    }
}

/// A local storage failure a receiver reports to the sender as a typed refusal
/// instead of going silent. See `storage_failure`.
///
/// The vocabulary lives in `filament-peerloop::host`, because the host trait
/// classifies io errors with it; this path re-exports it so every existing
/// caller keeps resolving unchanged.
pub use filament_peerloop::host::StorageFailure;

/// Classify an io error as a storage failure, or `None` for anything else.
///
/// Moved to `filament-peerloop::recv` with the receive mechanics that consume
/// it (`WriteFailure`, the typed refusal); re-exported so every existing
/// `platform::storage_failure` caller keeps resolving to the one classifier.
pub use filament_peerloop::recv::storage_failure;

mod recv_daemon;
pub(crate) use recv_daemon::*;

mod stdin;
pub(crate) use stdin::{read_stdin_timeout, spawn_stdin, RawStdin};

/// Ask the running daemon for its live L3 state over the control socket.
/// Without an answer the caller reads the PID-checked `l3-state.json`
/// record the daemon wrote.
pub async fn l3_state_over_control() -> crate::ctl::DaemonReply<serde_json::Value> {
    crate::ctl::try_l3_state().await
}

/// `up --detach` from a caller that captures its output must return: the
/// detached daemon may not keep the caller's pipe open (see
/// `stop_std_handle_inheritance`). Real processes and a real pipe; Windows only,
/// because that is where handle inheritance passes the pipe on.
#[cfg(all(test, windows))]
mod detach_inheritance_tests {
    use std::io::Read;
    use std::time::{Duration, Instant};

    const MIDDLE_ENV: &str = "TUNLION_TEST_DETACH_MIDDLE_LOG";
    const TEST_PATH: &str = "platform::detach_inheritance_tests::a_detached_child_does_not_hold_the_callers_output_open";

    #[test]
    fn a_detached_child_does_not_hold_the_callers_output_open() {
        // Middle role: this same test binary, run by the outer test with its
        // stdout on a pipe. It starts a long-lived detached grandchild exactly
        // as `up --detach` starts the daemon, prints the pid, and exits.
        if let Ok(log) = std::env::var(MIDDLE_ENV) {
            let ping = std::path::PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()))
                .join("System32\\PING.EXE");
            let child = super::spawn_detached(&ping, &["-n", "60", "127.0.0.1"], std::path::Path::new(&log))
                .expect("spawn_detached");
            crate::outln!("GRANDCHILD={}", child.id());
            return;
        }
        let dir = std::env::temp_dir().join(format!("tunlion-detach-inherit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("grandchild.log");
        let exe = std::env::current_exe().unwrap();
        let mut middle = super::command(&exe)
            .args([TEST_PATH, "--exact", "--nocapture", "--test-threads=1"])
            .env(MIDDLE_ENV, &log)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut out = middle.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let started = Instant::now();
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = out.read_to_string(&mut text);
            let _ = tx.send(text);
        });
        let status = middle.wait().unwrap();
        // ping -n 60 lives about 59 s. EOF must come when the middle exits,
        // not when the grandchild does.
        let got = rx.recv_timeout(Duration::from_secs(20));
        let text = got.as_deref().unwrap_or("");
        // The harness prints "test <name> ... " before the test's own output,
        // so the marker can sit mid-line.
        let grandchild = text.split_once("GRANDCHILD=").and_then(|(_, rest)| {
            rest.chars().take_while(char::is_ascii_digit).collect::<String>().parse::<u32>().ok()
        });
        if let Some(pid) = grandchild {
            let _ = super::command("taskkill").args(["/F", "/PID", &pid.to_string()]).output();
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success(), "middle process failed: {status}");
        assert!(
            got.is_ok(),
            "the caller's stdout pipe stayed open after the middle exited ({:?}): the detached child inherited it",
            started.elapsed()
        );
        assert!(grandchild.is_some(), "middle never reported its detached child; output: {text:?}");
    }
}

/// The forced-stop note names what this platform actually did.
#[test]
fn the_forced_stop_note_names_what_was_done() {
    #[cfg(not(windows))]
    assert!(FORCED_STOP_NOTE.contains("SIGKILL"));
    #[cfg(windows)]
    assert!(
        FORCED_STOP_NOTE.contains("stop request") && FORCED_STOP_NOTE.contains("terminated") && !FORCED_STOP_NOTE.contains("SIG"),
        "{FORCED_STOP_NOTE}"
    );
}

/// `down` and the daemon must derive the same event name from the pid, and it
/// must name exactly one pid (no prefix collisions such as 12 vs 123).
#[test]
fn stop_event_names_are_per_pid_global_then_local() {
    let [g, l] = stop_event_names(123);
    assert_eq!(g, "Global\\tunlion-stop-123");
    assert_eq!(l, "Local\\tunlion-stop-123");
    assert_ne!(stop_event_names(12), stop_event_names(123));
}

/// A real daemon-side listener and a real `down`-side request, in one process:
/// the event is created under this pid, `ask_daemon_to_stop` sets it and the
/// listener fires. A pid with no listener reports NoListener, never Sent.
#[cfg(windows)]
#[test]
fn a_stop_request_reaches_the_daemons_listener() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let rx = listen_for_stop_request().expect("create the stop event");
    assert_eq!(ask_daemon_to_stop(std::process::id()).unwrap(), StopAsk::Sent);
    rt.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("the listener fired")
            .expect("sender kept");
    });
    // No process creates events under an impossible pid.
    assert_eq!(ask_daemon_to_stop(u32::MAX - 3).unwrap(), StopAsk::NoListener);
}

/// The stop request across two real processes, as `down` and the daemon use it.
/// This replaces the request-file tests (pid-scoped, consumed once, a foreign
/// or stale request ignored): a child plays the daemon and listens on its own
/// event; asking any other pid must not stop it; two downs asking at once are
/// both delivered and stop it once; and once it has exited nothing is left
/// behind, so a later process given that pid cannot be stopped by a stale ask.
#[cfg(windows)]
#[test]
fn a_stop_request_is_pid_scoped_and_dies_with_the_daemon() {
    use std::io::BufRead;
    use std::time::{Duration, Instant};
    const ROLE: &str = "TUNLION_TEST_STOP_LISTENER_ROLE";
    const TEST_PATH: &str = "platform::a_stop_request_is_pid_scoped_and_dies_with_the_daemon";
    if std::env::var_os(ROLE).is_some() {
        // Daemon role: listen like recv_signals does and exit only when asked.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let rx = listen_for_stop_request().expect("the daemon role creates its stop event");
        crate::outln!("LISTENING");
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(60), rx)
                .await
                .expect("asked to stop within 60s")
                .expect("sender kept");
        });
        crate::outln!("STOPPED-BY-REQUEST");
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let mut daemon = command(&exe)
        .args([TEST_PATH, "--exact", "--nocapture", "--test-threads=1"])
        .env(ROLE, "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pid = daemon.id();
    let out = daemon.stdout.take().unwrap();
    let (tx, lines) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let saw = |marker: &str, within: Duration| -> bool {
        let until = Instant::now() + within;
        loop {
            match lines.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(line) if line.contains(marker) => return true,
                Ok(_) => continue,
                Err(_) => return false,
            }
        }
    };
    if !saw("LISTENING", Duration::from_secs(30)) {
        let _ = daemon.kill();
        panic!("the daemon role never reported its stop event");
    }
    // A request for any other pid never reaches this daemon.
    assert_eq!(ask_daemon_to_stop(u32::MAX - 5).unwrap(), StopAsk::NoListener);
    std::thread::sleep(Duration::from_millis(500));
    let still_running = daemon.try_wait().unwrap().is_none();
    if !still_running {
        panic!("a request for another pid stopped this daemon");
    }
    // Two downs at once: both are delivered, the daemon stops once.
    let first = ask_daemon_to_stop(pid).unwrap();
    let second = ask_daemon_to_stop(pid).unwrap();
    if first != StopAsk::Sent || second != StopAsk::Sent {
        let _ = daemon.kill();
        panic!("both requests must be delivered: {first:?} {second:?}");
    }
    let stopped = saw("STOPPED-BY-REQUEST", Duration::from_secs(20));
    if !stopped {
        let _ = daemon.kill();
    }
    let status = daemon.wait().unwrap();
    assert!(stopped, "the daemon did not stop on its request");
    assert!(status.success(), "the daemon role failed: {status}");
    // Gone with the daemon: nothing is left that a later process with this pid
    // would inherit.
    assert_eq!(ask_daemon_to_stop(pid).unwrap(), StopAsk::NoListener);
}

/// The privileged overlay helper's entry, checked before any other
/// start-up: the macOS network helper (`tunlion utun-helper ...`) or the
/// Windows overlay service (`tunlion overlay-service ...`). `None` when argv
/// is not that, and on other systems.
pub fn network_helper_entry() -> Option<std::process::ExitCode> {
    #[cfg(target_os = "macos")]
    if std::env::args().nth(1).as_deref() == Some("utun-helper") {
        return Some(utun_helper::main(&std::env::args().skip(2).collect::<Vec<_>>()));
    }
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some("overlay-service") {
        return Some(overlay_service::main(&std::env::args().skip(2).collect::<Vec<_>>()));
    }
    None
}

/// `up --install`: offer the privileged overlay helper (kernel overlay for a
/// user daemon): the macOS network helper, the Windows overlay service.
/// Nothing to offer elsewhere.
pub fn network_helper_offer(caps: &crate::UiCapability) {
    #[cfg(target_os = "macos")]
    utun_helper::offer(caps);
    #[cfg(windows)]
    overlay_service::offer(caps);
    #[cfg(not(any(target_os = "macos", windows)))]
    let _ = caps;
}

/// `tunlion uninstall`: remove the macOS network helper or the Windows
/// overlay service. Nothing elsewhere.
pub fn network_helper_remove(caps: &crate::UiCapability) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    return utun_helper::remove(caps);
    #[cfg(windows)]
    return overlay_service::remove(caps);
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = caps;
        Ok(())
    }
}

/// A note when the installed helper needs a refresh (another protocol than
/// this binary, which `tunlion update` does not update; on macOS installed
/// without exit nodes allowed; on Windows installed for another account).
/// None elsewhere, or when it is current or absent.
pub fn network_helper_note() -> Option<String> {
    #[cfg(target_os = "macos")]
    return utun_helper::stale_note();
    #[cfg(windows)]
    return overlay_service::stale_note();
    #[cfg(not(any(target_os = "macos", windows)))]
    None
}

/// After `tunlion update` replaced the binary: say how to refresh the
/// helper, only when it needs one ([`network_helper_note`]).
pub fn network_helper_after_update() {
    if let Some(note) = network_helper_note() {
        crate::render::line(&note);
    }
}

/// The helpers a release archive carries beside the CLI.
pub const HELPER_NAMES: [&str; 2] = ["tunlion-touchid", "tunlion-fido"];

/// Write a program to `path`, runnable once written: 0755 on unix, where a
/// file is not a program until its mode says so; elsewhere the write is all.
/// How `tunlion update` stages the new build (which it then runs, to ask it
/// about this device's state, before the swap) and the helpers beside it.
pub fn write_executable_blocking(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Put the staged build at `exe`, the path of the binary running now. Unix:
/// rename over it (the kernel keeps the old inode alive for the running
/// process). Windows: rename the running exe out of the way to `.old` first
/// (MoveFile on the same volume succeeds on an in-use .exe), then the new
/// build into place; the `.old` file is removed on the next update.
pub fn swap_in_running_exe_blocking(staging: &Path, exe: &Path) -> Result<()> {
    use anyhow::Context;
    #[cfg(windows)]
    {
        let old = exe.with_extension("old");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(exe, &old).with_context(|| format!("renaming {} -> {}", exe.display(), old.display()))?;
        std::fs::rename(staging, exe).with_context(|| format!("installing new {}", exe.display()))?;
    }
    #[cfg(not(windows))]
    std::fs::rename(staging, exe).with_context(|| format!("replacing {}", exe.display()))?;
    Ok(())
}

/// After `tunlion update` replaced the binary: install the helpers the same
/// archive carried, beside the new CLI. Nothing elsewhere.
pub fn install_updated_helpers(exe: &std::path::Path, helpers: Vec<(&'static str, Vec<u8>)>) {
    #[cfg(unix)]
    for (name, helper) in helpers {
        let what = if name == "tunlion-touchid" { "Touch ID" } else { "security key" };
        let dest = exe.with_file_name(name);
        let staging = dest.with_extension("update-staging");
        let installed = write_executable_blocking(&staging, &helper).and_then(|_| std::fs::rename(&staging, &dest));
        match installed {
            Ok(()) => crate::render::helper_installed(what, &dest),
            Err(e) => {
                let _ = std::fs::remove_file(&staging);
                // The CLI is updated and works; owner approval falls back to
                // another owner credential, so this is a note, not a failure.
                crate::render::helper_install_failed(what, &e);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (exe, helpers);
}

/// Test guard: a test must not read the process config directory unless it holds
/// the config lock (`lock_test_config` / `scratch_config_dir`). Another test's
/// config would otherwise leak in and flake it. Only a test-harness thread is
/// checked (its name is the test path); background threads run while their test
/// still holds the lock. Detection is best-effort in parallel runs, where a lock
/// held by another test hides a miss, and exact with `TUNLION_CFG_AUDIT=1` and
/// `--test-threads=1` (the main thread then runs the tests; the audit prints
/// each unlocked read instead of panicking). a test that re-runs this binary as a helper
/// sets `TUNLION_TEST_SUBPROCESS` for the child, which has its own config dir.
#[cfg(test)]
fn audit_unlocked_config_read() {
    let audit = std::env::var_os("TUNLION_CFG_AUDIT").is_some();
    let thread = std::thread::current();
    let Some(name) = thread.name().filter(|n| n.contains("::") || (audit && *n == "main")) else { return };
    if std::env::var_os("TUNLION_TEST_SUBPROCESS").is_some() {
        return;
    }
    let free = match crate::tests::TEST_CONFIG_LOCK.get() {
        None => true,
        Some(m) => !matches!(m.try_lock(), Err(std::sync::TryLockError::WouldBlock)),
    };
    if free {
        if audit {
            let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("CFG-AUDIT-UNLOCKED {name}\n").as_bytes());
        } else {
            panic!("test {name} reads the config dir without holding the config lock; take crate::tests::scratch_config_dir(..)");
        }
    }
}

/// The account switch for a login shell on a pseudoterminal, as this
/// platform has it (root only; the account name passed
/// `tunlion_objects::account_name_ok`, so it is never an option). Linux:
/// util-linux `runuser -l`. macOS has no runuser: `su -l`, which root runs
/// without a password. A one-shot command is added by
/// `filament_peerloop::shell::ShellHost::exec_cmd_args`, which knows both forms.
#[cfg(unix)]
pub fn login_drop_argv(user: &str) -> Vec<String> {
    if cfg!(target_os = "macos") {
        vec!["su".into(), "-l".into(), user.into()]
    } else {
        vec!["runuser".into(), "-l".into(), "--".into(), user.into()]
    }
}

/// Is `argv` the [`login_drop_argv`] switch (a terminal for another
/// account)? Pure.
#[cfg(unix)]
pub fn is_login_drop(argv: &[String]) -> bool {
    let switch = login_drop_argv("x");
    argv.first().and_then(|a| std::path::Path::new(a).file_name()) == Some(std::ffi::OsStr::new(&switch[0]))
}

/// The account switch for one command run argv-exact with the environment
/// the exec path already built (`-p`/`-m`: nothing rewritten). Linux:
/// `runuser -p -u <user> -- <argv>`. macOS: `su -m <user>` runs root's shell
/// as the account with the environment kept; `exec "$0" "$@"` hands it the
/// argv word for word, never re-parsed.
#[cfg(unix)]
pub fn command_drop_argv(user: &str, direct: Vec<String>) -> Vec<String> {
    let mut argv: Vec<String> = if cfg!(target_os = "macos") {
        vec!["su".into(), "-m".into(), user.into(), "-c".into(), r#"exec "$0" "$@""#.into()]
    } else {
        vec!["runuser".into(), "-p".into(), "-u".into(), user.into(), "--".into()]
    };
    argv.extend(direct);
    argv
}

#[cfg(all(test, unix))]
mod account_switch_tests {
    use super::*;

    /// The argv-exact form really is exact: each word arrives as one word,
    /// whatever it holds. Run with this host's /bin/sh standing in for the
    /// switch (the part after `-c` is what the account's shell is given).
    #[test]
    fn the_command_switch_passes_every_word_unparsed() {
        let words = vec!["printf".to_string(), "[%s]".to_string(), "a b".to_string(), "$HOME".to_string(), "'q'".to_string(), ";x".to_string()];
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"exec "$0" "$@""#)
            .args(&words)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "[a b][$HOME]['q'][;x]");
        let argv = command_drop_argv("alice", words.clone());
        assert!(argv.ends_with(&words), "the command's words follow the switch unchanged");
        if cfg!(target_os = "macos") {
            assert_eq!(&argv[..5], ["su", "-m", "alice", "-c", r#"exec "$0" "$@""#]);
            assert_eq!(login_drop_argv("alice"), ["su", "-l", "alice"]);
        } else {
            assert_eq!(&argv[..5], ["runuser", "-p", "-u", "alice", "--"]);
            assert_eq!(login_drop_argv("alice"), ["runuser", "-l", "--", "alice"]);
        }
    }
}

/// The uid and gid of account `name` in the password database.
#[cfg(unix)]
fn passwd_ids(name: &str) -> Option<(libc::uid_t, libc::gid_t)> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwnam_r writes only into `pwd` and `buf`, both owned here
    // and sized as passed; `result` is either null or `&pwd`.
    let rc = unsafe { libc::getpwnam_r(c_name.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    (rc == 0 && !result.is_null()).then_some((pwd.pw_uid, pwd.pw_gid))
}

/// Is `name` an account on this machine? Unix: the password database.
/// Windows: the account database. A name that cannot be an account is none.
/// Blocking (it may ask a directory service).
pub fn account_exists(name: &str) -> bool {
    if !tunlion_objects::account_name_ok(name) {
        return false;
    }
    #[cfg(unix)]
    {
        passwd_ids(name).is_some()
    }
    // Windows: LookupAccountNameW also resolves groups, well-known names and
    // the computer or domain name, and may wait on a domain controller. Each
    // of those answers ends in a refusal (Windows never switches accounts),
    // so it fails closed.
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER};
        use windows_sys::Win32::Security::LookupAccountNameW;
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let (mut sid_len, mut dom_len, mut kind) = (0u32, 0u32, 0i32);
        // SAFETY: a sizing call: null buffers with zero lengths; the API only
        // writes the lengths and the use.
        let ok = unsafe {
            LookupAccountNameW(std::ptr::null(), wide.as_ptr(), std::ptr::null_mut(), &mut sid_len, std::ptr::null_mut(), &mut dom_len, &mut kind)
        };
        ok != 0 || unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// A TCP connection to `addr` made as `account` would make it: on Linux the
/// socket is created under the account's file-system uid and gid (on a
/// thread of its own, which takes them only for that call), so a local
/// service and the firewall see the account, not the daemon. `None`, and the
/// platforms without a per-thread file-system identity, connect as the
/// daemon. Blocking.
pub fn connect_as(addr: std::net::SocketAddr, account: &Option<String>) -> std::io::Result<std::net::TcpStream> {
    #[cfg(target_os = "linux")]
    if let Some(name) = account {
        let (uid, gid) = passwd_ids(name)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, format!("no account {name}")))?;
        let made = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: setfsgid/setfsuid change only this thread's
                    // file-system identity; both are put back before it ends.
                    let (old_gid, old_uid) = unsafe { (libc::setfsgid(gid), libc::setfsuid(uid)) };
                    let sock = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::STREAM, None);
                    unsafe {
                        libc::setfsuid(old_uid as libc::uid_t);
                        libc::setfsgid(old_gid as libc::gid_t);
                    }
                    sock
                })
                .join()
                .unwrap_or_else(|_| Err(std::io::Error::other("the socket thread panicked")))
        })?;
        made.connect(&addr.into())?;
        return Ok(made.into());
    }
    let _ = account;
    std::net::TcpStream::connect(addr)
}

#[cfg(all(test, unix))]
mod account_facts_tests {
    use super::*;

    #[test]
    fn an_account_exists_by_the_password_database_and_a_bad_name_never_does() {
        assert!(account_exists("root"));
        let me = passwd_user_context(None).map(|u| u.name).unwrap_or_default();
        if !me.is_empty() {
            assert!(account_exists(&me));
        }
        for none in ["tunlion-no-such-account-xyz", "-oProxyCommand=x", "", "a/b"] {
            assert!(!account_exists(none), "{none:?}");
        }
    }

    #[test]
    fn a_loopback_connection_as_this_account_reaches_the_service() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let me = passwd_user_context(None).map(|u| u.name);
        for account in [None, me] {
            let c = connect_as(addr, &account).unwrap();
            let (s, peer) = l.accept().unwrap();
            assert_eq!(peer, c.local_addr().unwrap());
            drop(s);
        }
    }
}
