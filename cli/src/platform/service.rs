use anyhow::Result;
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::PathBuf;

// --------------------------------------------------------- ServiceHost --

/// Whether this process holds elevated privileges (root on Unix, an elevated
/// token on Windows).
///
/// Shared with the Windows TUN backend: Wintun 0.5 reports only "Failed to
/// create adapter" and discards the Win32 error, so the token state is what
/// separates "not elevated" from an unrelated adapter failure.
pub(crate) fn process_is_elevated() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        // #173: this used to return true unconditionally, on the
        // assumption that the only caller was an already-elevated
        // re-launch. It is ALSO the first, non-elevated call, so the UAC
        // re-launch could never run. Query the token elevation state
        // instead.
        unsafe {
            unsafe extern "system" {
                fn GetCurrentProcess() -> isize;
                fn OpenProcessToken(h: isize, access: u32, tok: *mut isize) -> i32;
                fn GetTokenInformation(tok: isize, cls: u32, buf: *mut u8, len: u32, ret: *mut u32) -> i32;
                fn CloseHandle(h: isize) -> i32;
            }
            const TOKEN_QUERY: u32 = 0x0008;
            const TOKEN_ELEVATION: u32 = 20;
            let mut tok: isize = 0;
            let h = GetCurrentProcess();
            if OpenProcessToken(h, TOKEN_QUERY, &mut tok) == 0 {
                return false;
            }
            let mut elev: u32 = 0;
            let mut ret: u32 = 0;
            let ok = GetTokenInformation(
                tok,
                TOKEN_ELEVATION,
                (&mut elev as *mut u32).cast::<u8>(),
                std::mem::size_of::<u32>() as u32,
                &mut ret,
            );
            CloseHandle(tok);
            ok != 0 && elev != 0
        }
    }
    #[cfg(not(any(unix, windows)))]
    { false }
}

/// The detected service manager on this platform.
///
/// Supports two install tiers:
/// - **system**: privileged, kernel TUN, autostart at boot (requires admin).
/// - **user**: unprivileged, userspace-only, autostart at logon.
///
/// `tunlion up --install` installs the user tier and nothing else. The system
/// tier is only ever an explicit `--install --system`: a root service is a
/// different consent from "keep receiving while I am logged in", and asking
/// for it implicitly (the old "try system first" order) handed the receiver to
/// root on any machine where elevation happened to succeed.
///
/// Every installer takes the daemon's argv as a LIST (`["up", "--shell", ..]`)
/// and encodes it for its own format: a quoted systemd ExecStart, one plist
/// `<string>` per element, a CommandLineToArgvW-safe command line. Splicing a
/// pre-joined string was how the plist ended up with `--shell` as raw text
/// between `<string>` elements, which launchd never passes as an argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceHost {
    Systemd,
    Launchd,
    WindowsService,
    None,
}

/// Outcome of an install attempt.
pub enum InstallResult {
    /// Privileged system-level service installed. (There is no "fell back to
    /// a user service" outcome: a declined elevation is an error, never a
    /// quiet switch to the other tier.)
    System,
}

/// What `up --install --system` is on a service host. The one decision; every
/// system-tier path asks [`ServiceHost::system_tier`], and no answer installs
/// a daemon under another identity than the user's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SystemTier {
    /// The same identity with more rights: Linux's unit runs with `User=` the
    /// installer and ambient CAP_NET_ADMIN (`install_service`).
    SameIdentity,
    /// Refused, and anything an earlier release installed for it is retired:
    /// a system service would run as root with root's config directory, a
    /// second identity, and the user service already has the kernel overlay
    /// (macOS: the network helper).
    NotNeeded,
    /// No working system tier (Windows: no service protocol yet), or no
    /// service manager.
    Unsupported,
}

/// Where `up --install --system` put the root LaunchDaemon up to 0.9.10,
/// named after LAUNCHD_LABEL. Only ever removed now.
#[allow(dead_code)] // macOS only
const LAUNCH_DAEMON_PLIST: &str = "/Library/LaunchDaemons/autumated.tunlion.plist";

/// On Android the app is the service manager: it runs `tunlion up --userspace`
/// in its own foreground service, so there is nothing for `--install` to create.
pub const ANDROID_NO_INSTALL: &str = "`up --install` is not available on Android: the Android app keeps the daemon running. Run `tunlion up --userspace` (the app does this for you).";

impl ServiceHost {
    pub fn detect() -> Self {
        #[cfg(target_os = "linux")]
        {
            if Self::has_systemd() { return ServiceHost::Systemd; }
            ServiceHost::None
        }
        #[cfg(target_os = "macos")]
        { ServiceHost::Launchd }
        #[cfg(target_os = "windows")]
        { ServiceHost::WindowsService }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        { ServiceHost::None }
    }

    /// Does this host have a system tier, and is it the same identity as the
    /// user service? See [`SystemTier`].
    pub(crate) fn system_tier(self) -> SystemTier {
        match self {
            ServiceHost::Systemd => SystemTier::SameIdentity,
            ServiceHost::Launchd => SystemTier::NotNeeded,
            ServiceHost::WindowsService | ServiceHost::None => SystemTier::Unsupported,
        }
    }

    pub fn supports_install(&self) -> bool {
        !matches!(self, ServiceHost::None)
    }

    pub fn install_instructions(&self) -> String {
        match self {
            ServiceHost::Systemd => String::new(),
            ServiceHost::Launchd => "On macOS, create a LaunchAgent plist in ~/Library/LaunchAgents/ and load it with launchctl.".into(),
            // No Windows service exists (#177): say what gives the overlay and
            // names instead, from the one hint.
            ServiceHost::WindowsService => format!(
                "On Windows the kernel overlay and device names come from {}.",
                filament_peerloop::mesh::kernel_overlay_how(filament_peerloop::mesh::OverlayPlatform::Windows)
            ),
            ServiceHost::None if cfg!(target_os = "android") => ANDROID_NO_INSTALL.into(),
            ServiceHost::None => "No service manager detected. Start tunlion with `tunlion up` in a terminal, or configure your init system manually.".into(),
        }
    }

    /// Attempt privileged install (system-level). Returns Ok if the privileged
    /// path completed, Err if elevation was declined or unavailable, or the
    /// install itself failed. Never falls back to a user service: the caller
    /// asked for a system one, and the other tier is a different thing.
    ///
    /// Linux does not come through here: `up --install --system` there is
    /// `install_service::install_system_service`, which writes a unit with
    /// `User=` and ambient CAP_NET_ADMIN instead of a bare root service.
    pub fn install_system(&self, exe: &Path, argv: &[String]) -> Result<InstallResult> {
        // Refused before any elevation prompt (the hidden `--install-system`
        // child comes through here too).
        if self.system_tier() == SystemTier::NotNeeded {
            return Err(anyhow::anyhow!(crate::render::system_tier_not_needed()));
        }
        // If already elevated (root on unix, admin on Windows), do the actual
        // system install directly. Otherwise, try to elevate.
        if self.is_elevated() {
            self.do_install_system(exe, argv)?;
            return Ok(InstallResult::System);
        }
        let elevated = self.try_elevate(exe, argv)?;
        if elevated {
            return Ok(InstallResult::System);
        }
        Err(anyhow::anyhow!("elevation declined"))
    }

    fn is_elevated(&self) -> bool {
        process_is_elevated()
    }

    fn do_install_system(&self, exe: &Path, argv: &[String]) -> Result<()> {
        // No Linux arm. The one that lived here wrote a unit with no `User=`,
        // so the receiver ran as root, and ignored both systemctl results.
        // Linux's system tier is `up --install --system` (install_service.rs).
        let _ = (exe, argv);
        match self {
            #[cfg(target_os = "windows")]
            ServiceHost::WindowsService => {
                // 0.8.5 (rec 4): a machine-wide Windows service cannot work yet.
                // `sc create` registers the exe as an SCM service, but tunlion
                // is a plain console program with no service protocol, so
                // `sc start` always times out (exit 1053). Until that protocol
                // exists, refuse clearly instead of half-installing. The default
                // per-user autostart (HKCU Run) is unaffected and never reaches
                // this path.
                Err(anyhow::anyhow!(
                    "a machine-wide Windows service is not supported yet: tunlion has no service protocol, \
                     so the installed service could never start. The per-user autostart (the default) is \
                     already installed. See #177."
                ))
            }
            ServiceHost::Systemd => Err(anyhow::anyhow!(
                "a system service on Linux is `tunlion up --install --system`"
            )),
            _ => Err(anyhow::anyhow!("system install not supported")),
        }
    }

    /// Install user-level autostart (no elevation needed).
    pub fn install_user(&self, exe: &Path, argv: &[String]) -> Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            ServiceHost::Systemd => {
                install_systemd_user(exe, argv)
            }
            #[cfg(target_os = "windows")]
            ServiceHost::WindowsService => {
                // #173: per-user autostart via HKCU Run. No elevation needed:
                // autostarting a user's own file receiver at logon is not an
                // administrative act, and the first-run wizard must not demand
                // UAC for it (matches systemd --user and the LaunchAgent). A
                // machine-wide service is the explicit --install-system path.
                install_run_key(exe, argv)
            }
            #[cfg(target_os = "macos")]
            ServiceHost::Launchd => {
                install_launch_agent(exe, argv)
            }
            _ if cfg!(target_os = "android") => Err(anyhow::anyhow!(ANDROID_NO_INSTALL)),
            _ => Err(anyhow::anyhow!("no service manager detected")),
        }
    }

    /// Uninstall any previously-registered service or autostart.
    pub fn uninstall(&self) {
        match self {
            #[cfg(target_os = "linux")]
            ServiceHost::Systemd => {
                let _ = crate::platform::command("systemctl")
                    .args(["--user", "disable", "--now", SYSTEMD_UNIT])
                    .status();
                let _ = crate::platform::command("systemctl")
                    .args(["disable", "--now", SYSTEMD_UNIT])
                    .status();
            }
            #[cfg(target_os = "windows")]
            ServiceHost::WindowsService => {
                // #173: `sc delete` needs admin; only run it when elevated (the
                // machine-wide service path). The per-user autostart is removed
                // with the HKCU Run entry, which needs no elevation.
                if self.is_elevated() {
                    let _ = crate::platform::command("sc")
                        .args(["delete", WINDOWS_SERVICE_NAME])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                }
                let _ = crate::platform::command("reg")
                    .args([
                        "delete",
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                        "/v", WINDOWS_AUTOSTART_NAME,
                        "/f",
                    ])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
                let _ = crate::platform::command("schtasks")
                    .args(["/delete", "/tn", WINDOWS_AUTOSTART_NAME, "/f"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
            #[cfg(target_os = "macos")]
            ServiceHost::Launchd => {
                let _ = crate::platform::launchd::unload(&format!("gui/{}/{LAUNCHD_LABEL}", unsafe { libc::getuid() }));
                if let Some(home) = std::env::var_os("HOME") {
                    let plist = PathBuf::from(home).join(format!("Library/LaunchAgents/{LAUNCHD_LABEL}.plist"));
                    let _ = std::fs::remove_file(plist);
                }
            }
            _ => {}
        }
    }

    /// Try to elevate and re-run ourselves with admin privileges. Returns
    /// true if the elevation dialog was accepted, false if declined.
    fn try_elevate(&self, exe: &Path, argv: &[String]) -> Result<bool> {
        // The elevated child re-runs `up` with the same daemon flags plus the
        // hidden `--install-system`, which makes it write the system service
        // and exit. (The pkexec arm that lived here ran `<exe> --install-system
        // <every flag as ONE argument>`, which clap rejects before any install.)
        let elevated_argv = elevated_install_argv(argv);
        let _ = (exe, &elevated_argv);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::ffi::OsStrExt;

            unsafe extern "system" {
                fn ShellExecuteExW(pExecInfo: *mut SHELLEXECUTEINFOW) -> i32;
                fn WaitForSingleObject(h: isize, ms: u32) -> u32;
                fn GetExitCodeProcess(h: isize, code: *mut u32) -> i32;
                fn CloseHandle(h: isize) -> i32;
                fn GetLastError() -> u32;
            }

            // SHELLEXECUTEINFOW, fields through hProcess. repr(C) keeps the
            // Windows x64 layout (int nShow is followed by pointer alignment).
            #[repr(C)]
            struct SHELLEXECUTEINFOW {
                cb_size: u32,
                f_mask: u32,
                hwnd: isize,
                lp_verb: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show: i32,
                h_inst_app: isize,
                lp_id_list: isize,
                lp_class: *const u16,
                hkey_class: isize,
                dw_hot_key: u32,
                h_icon: isize,
                h_process: isize,
            }

            const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
            const SW_HIDE: i32 = 0;

            let exe_win: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            let args = windows_args_line(&elevated_argv);
            let args_win: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();
            let verb: Vec<u16> = "runas\0".encode_utf16().collect();

            let mut sei = SHELLEXECUTEINFOW {
                cb_size: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
                f_mask: SEE_MASK_NOCLOSEPROCESS,
                hwnd: 0,
                lp_verb: verb.as_ptr(),
                lp_file: exe_win.as_ptr(),
                lp_parameters: args_win.as_ptr(),
                lp_directory: std::ptr::null(),
                n_show: SW_HIDE,
                h_inst_app: 0,
                lp_id_list: 0,
                lp_class: std::ptr::null(),
                hkey_class: 0,
                dw_hot_key: 0,
                h_icon: 0,
                h_process: 0,
            };

            let ret = unsafe { ShellExecuteExW(&mut sei) };
            if ret == 0 {
                let code = unsafe { GetLastError() };
                if code == 1223 {
                    // ERROR_CANCELLED — user declined UAC
                    return Ok(false);
                }
                anyhow::bail!("elevation failed to launch: {}", code);
            }
            let h = sei.h_process;
            if h == 0 {
                return Ok(false);
            }
            // #177: wait for the elevated child and read its exit code. The
            // old ShellExecuteW returned the moment the UAC prompt was shown,
            // so the parent claimed "installed as a system service" before the
            // child had even run. A failed install must never print success.
            unsafe {
                WaitForSingleObject(h, 120_000); // generous bound; sc create is fast
                let mut exit_code: u32 = 0;
                GetExitCodeProcess(h, &mut exit_code);
                CloseHandle(h);
                if exit_code == 0 {
                    return Ok(true);
                }
            }
            anyhow::bail!("elevated install failed; the service was not created")
        }
        #[cfg(not(target_os = "windows"))]
        { Ok(false) }
    }

    #[cfg(target_os = "linux")]
    fn has_systemd() -> bool {
        Path::new("/run/systemd/system").is_dir()
    }
}

// The names registered with the OS service managers (systemd unit
// `tunlion.service`, launchd label `autumated.tunlion`, HKCU Run value and
// scheduled task `Tunlion`, SCM service `tunlion`, firewall rule `Tunlion
// QUIC`). Every start, stop, status, log, uninstall and sudoers rule must name
// the SAME thing, and none may be filament's, since both tools can be
// installed side by side. Pinned by `frozen_service_names`.
pub(crate) const SYSTEMD_UNIT: &str = "tunlion";
#[allow(dead_code)] // macOS only
pub(super) const LAUNCHD_LABEL: &str = "autumated.tunlion";
#[allow(dead_code)] // Windows only
const WINDOWS_AUTOSTART_NAME: &str = "Tunlion";
#[allow(dead_code)] // Windows only
const WINDOWS_SERVICE_NAME: &str = "tunlion";
#[allow(dead_code)] // Windows only
const WINDOWS_FIREWALL_RULE: &str = "name=Tunlion QUIC";

#[cfg(test)]
mod frozen_service_names {
    /// Each digest is SHA-256 of the literal (`printf '%s' '<name>' |
    /// sha256sum`); a find-and-replace cannot keep a digest in step.
    #[test]
    fn frozen_service_names() {
        use sha2::{Digest, Sha256};
        for (name, value, digest) in [
            ("SYSTEMD_UNIT", super::SYSTEMD_UNIT, "931e7d3a2f5b8af576a8b7401605527f62ef670364021e8b7ea8bbcd76a5b828"),
            ("LAUNCHD_LABEL", super::LAUNCHD_LABEL, "1682586d67d66cdd3064800d94e8e5450f72a33a6410484969822f45977f8276"),
            ("WINDOWS_AUTOSTART_NAME", super::WINDOWS_AUTOSTART_NAME, "5a48d0f29c16f94f2c7d9ec0ee1a94a814a225d4385e4ab8961ae3506bda6d21"),
            ("WINDOWS_SERVICE_NAME", super::WINDOWS_SERVICE_NAME, "931e7d3a2f5b8af576a8b7401605527f62ef670364021e8b7ea8bbcd76a5b828"),
            ("WINDOWS_FIREWALL_RULE", super::WINDOWS_FIREWALL_RULE, "bcc6d3bc87bccdca4e38f824d518b8509a592fd4635ad9322d6d9b7e22ec5bfa"),
        ] {
            let got: String = Sha256::digest(value.as_bytes())
                .as_slice()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(got, digest, "frozen service name {name} changed");
        }
    }
}

// ----------------------------------------------- service argv encoders --
//
// The daemon's argv reaches four service formats. Each gets the SAME list and
// encodes it for itself, so an argument is either passed exactly or the format
// says it cannot be. These are pure so their output is unit-tested on every
// platform, not just the one that ships the format.

/// Escape text for an XML element body or attribute value.
#[allow(dead_code)] // macOS (plist) and Windows (task XML) only
pub(crate) fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// A launchd plist that runs `exe` with `argv`, one `<string>` per element,
/// and sends the daemon's stdout and stderr to `log`: a launchd job with no
/// output path writes to /dev/null, so the daemon's own log went nowhere.
/// `log` is where `tunlion logs` and `tunlion doctor` look.
#[allow(dead_code)] // macOS only
pub(crate) fn launchd_plist(label: &str, exe: &Path, argv: &[String], log: &Path) -> String {
    let mut args = format!("    <string>{}</string>\n", xml_escape(&exe.display().to_string()));
    for a in argv {
        args.push_str(&format!("    <string>{}</string>\n", xml_escape(a)));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{}</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{log}</string>
  <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"#,
        xml_escape(label),
        log = xml_escape(&log.display().to_string())
    )
}

/// One word for a systemd `ExecStart=` line. systemd expands `%` specifiers
/// and `$VAR` everywhere in the line, so those are doubled; anything that
/// would split or confuse the word is double-quoted with C-style escapes.
fn systemd_word(s: &str) -> String {
    let escaped = s.replace('%', "%%").replace('$', "$$");
    let plain = !escaped.is_empty()
        && escaped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._,=:@+-%$".contains(c));
    if plain {
        return escaped;
    }
    let mut out = String::from("\"");
    for c in escaped.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The `ExecStart=` value (without the key) that runs `exe` with `argv`.
#[allow(dead_code)] // Linux only
pub(crate) fn systemd_exec_start(exe: &Path, argv: &[String]) -> String {
    let mut line = systemd_word(&exe.display().to_string());
    for a in argv {
        line.push(' ');
        line.push_str(&systemd_word(a));
    }
    line
}

/// Service lines every tunlion systemd unit carries, user and system alike.
///
/// Remote shells (`tunlion shell`, `exec`) run as children of the daemon, so
/// they live in its cgroup. With the default `KillMode=control-group` every
/// restart (the 45 s watchdog, an upgrade, `down`) killed every session that
/// had been opened through tunlion, including the one doing the upgrade.
/// `KillMode=process` stops only the daemon, as sshd.service does for the same
/// reason. `OOMPolicy=continue`: the default (`stop`) stops the whole service
/// when the kernel OOM-kills any one process in it, so one runaway shell
/// command would take the daemon down with it.
pub(crate) const SYSTEMD_SESSION_LINES: &str = "KillMode=process\nOOMPolicy=continue\n";

/// The per-user systemd unit `up --install` writes on Linux.
#[allow(dead_code)] // Linux only
pub(crate) fn systemd_user_unit(exe: &Path, argv: &[String]) -> String {
    format!(
        "[Unit]\nDescription=Tunlion drop target (trusted devices only)\nAfter=network-online.target\n\n[Service]\nType=notify\nExecStart={}\nRestart=always\nRestartSec=2\nWatchdogSec=45\n{SYSTEMD_SESSION_LINES}\n[Install]\nWantedBy=default.target\n",
        systemd_exec_start(exe, argv)
    )
}

/// The machine-wide unit `up --install --system` writes
/// (`/etc/systemd/system/tunlion.service`).
#[allow(dead_code)] // Linux only
/// Where the system service's polkit rule lives.
pub(crate) const POLKIT_RESOLVED_RULE_PATH: &str = "/etc/polkit-1/rules.d/50-tunlion-resolved.rules";

/// The polkit rule that lets the system service's user (not root, only
/// CAP_NET_ADMIN) tell systemd-resolved about the overlay link's DNS: the four
/// resolve1 actions the resolver adapter calls to point one link at the name responder,
/// for that one user and nothing else. Without it resolved refuses a
/// non-root caller and `ping dovm` cannot work. Pure.
pub(crate) fn polkit_resolved_rule(user: &str) -> String {
    let user: String = user.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')).collect();
    format!(
        "// tunlion: lets the system unit ({user}) register device names with systemd-resolved.\n\
         polkit.addRule(function(action, subject) {{\n\
         \x20   if (subject.user == \"{user}\" &&\n\
         \x20       [\"org.freedesktop.resolve1.set-dns-servers\",\n\
         \x20        \"org.freedesktop.resolve1.set-domains\",\n\
         \x20        \"org.freedesktop.resolve1.set-default-route\",\n\
         \x20        \"org.freedesktop.resolve1.revert\"].indexOf(action.id) >= 0) {{\n\
         \x20       return polkit.Result.YES;\n\
         \x20   }}\n\
         }});\n"
    )
}

/// How the system service runs, from who installs it and the accounts it lends
/// (the `shell-user` list).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Posture {
    /// As that account, with CAP_NET_ADMIN and nothing else: it lends only
    /// itself, so nothing needs to be switched to.
    Account(String),
    /// As plain root: it lends several accounts (or root), and only root can
    /// switch to another account. No capability list: a bounding set on root
    /// contains nothing and blocks the switch.
    Root,
}

/// The posture for `installer` lending `lend` (empty = the installer alone).
/// One account that is not root: the daemon runs as it. Anything else: root.
/// Pure.
pub(crate) fn service_posture(installer: &str, lend: &[String]) -> Posture {
    let own = [installer.to_string()];
    match if lend.is_empty() { &own[..] } else { lend } {
        [one] if one != "root" => Posture::Account(one.clone()),
        _ => Posture::Root,
    }
}

/// The sentence the install says about how the service runs. Pure.
pub(crate) fn posture_words(p: &Posture, lend: &[String]) -> String {
    match p {
        Posture::Account(a) => format!("The service runs as {a} and lends only {a}."),
        Posture::Root => format!(
            "The service runs as root because it lends {}: only root can switch to another account.",
            if lend.is_empty() { "root".to_string() } else { lend.join(", ") }
        ),
    }
}

/// The accounts named by `--shell-user` in a daemon's argument list (a comma
/// list), in the order given. Pure.
pub(crate) fn lend_from_argv(argv: &[String]) -> Vec<String> {
    let mut it = argv.iter();
    let mut value: Option<&str> = None;
    while let Some(a) = it.next() {
        if a == "--shell-user" {
            value = it.next().map(String::as_str);
        } else if let Some(v) = a.strip_prefix("--shell-user=") {
            value = Some(v);
        }
    }
    value
        .map(|v| v.split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect())
        .unwrap_or_default()
}

pub(crate) fn systemd_system_unit(posture: &Posture, home: &str, exec_start: &str) -> String {
    let (user_line, caps) = match posture {
        Posture::Account(user) => (
            format!("User={user}\n"),
            "AmbientCapabilities=CAP_NET_ADMIN\nCapabilityBoundingSet=CAP_NET_ADMIN\n",
        ),
        Posture::Root => (String::new(), ""),
    };
    format!(
        "[Unit]\n\
         Description=Tunlion drop target (trusted devices only)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=notify\n\
         {user_line}\
         Environment=HOME={home}\n\
         Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
         ExecStart={exec_start}\n\
         RuntimeDirectory=tunlion\n\
         RuntimeDirectoryMode=0755\n\
         {caps}\
         Restart=always\n\
         RestartSec=2\n\
         WatchdogSec=45\n\
         {SYSTEMD_SESSION_LINES}\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

/// Quote one argument the way CommandLineToArgvW (and the MSVC runtime)
/// splits it back: backslashes are literal except before a quote, where they
/// must be doubled.
#[allow(dead_code)] // Windows only
fn windows_arg(s: &str) -> String {
    if !s.is_empty() && !s.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '"')) {
        return s.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in s.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// The arguments part of a Windows command line (no program name).
#[allow(dead_code)] // Windows only
pub(crate) fn windows_args_line(argv: &[String]) -> String {
    argv.iter().map(|a| windows_arg(a)).collect::<Vec<_>>().join(" ")
}

/// A full Windows command line: quoted program, then the arguments.
#[allow(dead_code)] // Windows only
pub(crate) fn windows_command_line(exe: &Path, argv: &[String]) -> String {
    let exe = format!("\"{}\"", exe.display());
    if argv.is_empty() {
        exe
    } else {
        format!("{exe} {}", windows_args_line(argv))
    }
}

/// The argv an elevated child runs: the daemon argv with the hidden
/// `--install-system` added to `up`, so the child installs and exits.
fn elevated_install_argv(argv: &[String]) -> Vec<String> {
    let mut out: Vec<String> = argv.to_vec();
    let at = out.iter().position(|a| a == "up").map(|i| i + 1).unwrap_or(0);
    if at == 0 {
        out.insert(0, "up".into());
        out.insert(1, "--install-system".into());
    } else {
        out.insert(at, "--install-system".into());
    }
    out
}

/// Run a command and turn anything but a zero exit into an error that names
/// the command, so a caller can say exactly which step failed.
#[allow(dead_code)] // Linux and macOS installers
fn run_checked(program: &str, args: &[&str]) -> Result<()> {
    let shown = std::iter::once(program)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    match crate::platform::command(program).args(args).status() {
        Ok(st) if st.success() => Ok(()),
        Ok(st) => anyhow::bail!("`{shown}` failed ({st})"),
        Err(e) => anyhow::bail!("could not run `{shown}`: {e}"),
    }
}

// ------------------------------------------------- platform installers --

#[cfg(target_os = "linux")]
fn install_systemd_user(exe: &Path, argv: &[String]) -> Result<()> {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let unit_dir = PathBuf::from(&home).join(".config/systemd/user");
    std::fs::create_dir_all(&unit_dir)?;
    let unit = unit_dir.join(format!("{SYSTEMD_UNIT}.service"));
    std::fs::write(&unit, systemd_user_unit(exe, argv))?;
    // Each step's result is checked: `daemon-reload` failing (no user bus, as
    // in a bare ssh session or a container) means `enable` cannot work either,
    // and the user must hear which one broke, not "installed".
    run_checked("systemctl", &["--user", "daemon-reload"])
        .and_then(|_| run_checked("systemctl", &["--user", "enable", "--now", SYSTEMD_UNIT]))
        .map_err(|e| {
            anyhow::anyhow!(
                "wrote {} but {e}. Finish by hand: systemctl --user daemon-reload && systemctl --user enable --now {SYSTEMD_UNIT}",
                unit.display()
            )
        })
}

#[cfg(target_os = "windows")]
fn install_run_key(exe: &Path, argv: &[String]) -> Result<()> {
    // Per-user autostart via HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
    // Runs as the current user at logon with no elevation. This is the default
    // background receiver on Windows.
    let cmd = windows_command_line(exe, argv);
    let out = crate::platform::command("reg")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v", WINDOWS_AUTOSTART_NAME,
            "/t", "REG_SZ",
            "/d", &cmd,
            "/f",
        ])
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("reg add HKCU Run failed: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(target_os = "windows")]
#[allow(dead_code)]
fn install_scheduled_task(exe: &Path, argv: &[String]) -> Result<()> {
    let task_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger/></Triggers>
  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType></Principal></Principals>
  <Actions><Exec><Command>{}</Command><Arguments>{}</Arguments></Exec></Actions>
</Task>"#,
        xml_escape(&exe.display().to_string()),
        xml_escape(&windows_args_line(argv))
    );
    let tmp = std::env::temp_dir().join("tunlion-task.xml");
    std::fs::write(&tmp, &task_xml)?;
    let out = crate::platform::command("schtasks")
        .args(["/create", "/tn", WINDOWS_AUTOSTART_NAME, "/xml", &tmp.to_string_lossy(), "/f"])
        .output()?;
    let _ = std::fs::remove_file(&tmp);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("schtasks failed: {}", stderr.trim());
    }
    Ok(())
}

/// Load a plist into a launchd domain, replacing any copy already loaded
/// (every re-run of `up --install`).
#[cfg(target_os = "macos")]
fn launchctl_bootstrap(domain: &str, plist: &Path) -> Result<()> {
    let path = plist.display().to_string();
    crate::platform::launchd::replace(domain, LAUNCHD_LABEL, &path).map_err(|e| {
        anyhow::anyhow!("wrote {path} but {e}. Load it by hand: launchctl bootstrap {domain} {path}")
    })
}

/// The file the service's daemon writes its log to, made ready: the one
/// `tunlion logs` follows and `tunlion doctor` names (`daemon.log` in the
/// config directory). Its directory exists before the job starts.
#[cfg(target_os = "macos")]
fn daemon_log_for_service() -> Result<PathBuf> {
    let log = crate::platform::Paths::config_path("daemon.log");
    if let Some(dir) = log.parent() {
        secret_write::create_private_dir_all(dir)?;
    }
    Ok(log)
}

#[cfg(target_os = "macos")]
fn install_launch_agent(exe: &Path, argv: &[String]) -> Result<()> {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let dir = PathBuf::from(&home).join("Library/LaunchAgents");
    std::fs::create_dir_all(&dir)?;
    let plist = dir.join(format!("{LAUNCHD_LABEL}.plist"));
    let log = daemon_log_for_service()?;
    std::fs::write(&plist, launchd_plist(LAUNCHD_LABEL, exe, argv, &log))?;
    launchctl_bootstrap(&format!("gui/{}", unsafe { libc::getuid() }), &plist)
}

/// `up --install` and `uninstall`: retire what an earlier release installed
/// for a system tier this host no longer has ([`SystemTier::NotNeeded`]), so
/// no second daemon keeps running under root's identity. On macOS that is the
/// LaunchDaemon at [`LAUNCH_DAEMON_PLIST`], booted out and removed through the
/// one privileged runner (sudo). Declined or failed (a non-interactive run
/// without `--yes` included): said, with exactly what to run, and the caller
/// goes on, so neither the install nor the rest of `uninstall` is lost over
/// it. Nothing to do elsewhere.
pub(crate) fn retire_stale_system_service(caps: &crate::UiCapability) {
    if ServiceHost::detect().system_tier() != SystemTier::NotNeeded {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let target = format!("system/{LAUNCHD_LABEL}");
        match retire_launch_daemon_blocking(caps, &target) {
            None => {}
            Some(true) => crate::render::stale_system_service_removed(),
            Some(false) => crate::render::stale_system_service_left(&target, LAUNCH_DAEMON_PLIST),
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = caps;
}

/// None when no LaunchDaemon is installed; otherwise whether it is gone.
/// Blocking: file IO, and launchctl through `launchd::unload*` (under sudo
/// when not root).
#[cfg(target_os = "macos")]
fn retire_launch_daemon_blocking(caps: &crate::UiCapability, target: &str) -> Option<bool> {
    if !Path::new(LAUNCH_DAEMON_PLIST).exists() {
        return None;
    }
    if unsafe { libc::geteuid() } == 0 {
        return Some(crate::platform::launchd::unload(target).is_ok() && std::fs::remove_file(LAUNCH_DAEMON_PLIST).is_ok());
    }
    crate::render::stale_system_service_removing(target, LAUNCH_DAEMON_PLIST);
    if !super::utun_helper::agreed(caps, "remove the root system service") {
        return Some(false);
    }
    if crate::platform::launchd::unload_elevated(target, super::utun_helper::sudo_prefix(caps)).is_err() {
        return Some(false);
    }
    use std::ffi::OsStr;
    let rm = [OsStr::new("/bin/rm"), OsStr::new("-f"), OsStr::new(LAUNCH_DAEMON_PLIST)];
    Some(super::utun_helper::sudo_status(caps, &rm).is_ok_and(|s| s.success()))
}

#[cfg(test)]
mod service_argv_encoding {
    use super::*;

    fn argv(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// The plist carries every argument as its own `<string>`, escaped. The
    /// defect this pins: `--shell` spliced as raw text inside `<array>`, which
    /// launchd does not pass to the program at all.
    #[test]
    fn plist_has_one_string_element_per_argument() {
        let a = argv(&["up", "--name-as=a,b", "--dir=/Users/k/A&B <x>", "--userspace"]);
        let p = launchd_plist("autumated.tunlion", Path::new("/opt/tun lion/tunlion"), &a, Path::new("/Users/k/.config/tunlion/daemon.log"));
        let start = p.find("<array>").expect("array");
        let end = p.find("</array>").expect("array end");
        let body = &p[start + "<array>".len()..end];
        let strings: Vec<&str> = body
            .split("<string>")
            .skip(1)
            .map(|s| s.split("</string>").next().unwrap())
            .collect();
        assert_eq!(
            strings,
            vec![
                "/opt/tun lion/tunlion",
                "up",
                "--name-as=a,b",
                "--dir=/Users/k/A&amp;B &lt;x&gt;",
                "--userspace",
            ]
        );
        // Nothing but whitespace between the elements: no raw argument text.
        let stripped: String = body
            .split("<string>")
            .map(|s| s.split("</string>").nth(1).unwrap_or(""))
            .collect::<String>();
        assert!(stripped.trim().is_empty(), "raw text inside <array>: {stripped:?}");
        assert!(p.contains("<key>Label</key><string>autumated.tunlion</string>"));
    }

    /// A launchd job with no output path writes its stdout and stderr to
    /// /dev/null: the Mac daemon's log went nowhere. The plist names the
    /// daemon log for both streams.
    #[test]
    fn plist_sends_the_daemons_output_to_its_log() {
        let a = argv(&["up"]);
        let log = Path::new("/Users/k/Library/Application Support/tunlion/daemon.log");
        let p = launchd_plist("autumated.tunlion", Path::new("/opt/tunlion"), &a, log);
        for key in ["StandardOutPath", "StandardErrorPath"] {
            assert!(
                p.contains(&format!("<key>{key}</key><string>{}</string>", log.display())),
                "{key} missing in:\n{p}"
            );
        }
    }

    #[test]
    fn xml_escape_covers_the_five_entities() {
        assert_eq!(xml_escape(r#"a&b<c>d"e'f"#), "a&amp;b&lt;c&gt;d&quot;e&apos;f");
    }

    #[test]
    fn systemd_exec_start_quotes_what_would_split_or_expand() {
        let a = argv(&[
            "up",
            "--name-as=a,b",
            "--dir=/home/u/My Files",
            "--shell-program=bash -l",
            "--name-as=100%",
            "--server=https://x.example/$HOME",
            "--shell-user=say \"hi\"",
        ]);
        let line = systemd_exec_start(Path::new("/usr/local/bin/tunlion"), &a);
        assert_eq!(
            line,
            "/usr/local/bin/tunlion up --name-as=a,b \"--dir=/home/u/My Files\" \
             \"--shell-program=bash -l\" --name-as=100%% \
             --server=https://x.example/$$HOME \"--shell-user=say \\\"hi\\\"\""
        );
        let unit = systemd_user_unit(Path::new("/usr/local/bin/tunlion"), &argv(&["up", "--userspace"]));
        assert!(unit.contains("\nExecStart=/usr/local/bin/tunlion up --userspace\n"), "{unit}");
    }

    /// The service's user may make exactly the resolve1 calls that point the
    /// overlay link at the name responder, and the rule names that user only.
    /// Without it systemd-resolved refuses the user-run daemon, so
    /// `ping dovm` cannot work under `up --install --system`.
    #[test]
    fn the_polkit_rule_gives_the_service_user_only_the_four_resolve1_actions() {
        let rule = polkit_resolved_rule("alice");
        assert!(rule.contains("subject.user == \"alice\""), "{rule}");
        let actions: Vec<&str> = rule.lines().flat_map(|l| l.split('"')).filter(|x| x.starts_with("org.freedesktop.")).collect();
        assert_eq!(
            actions,
            [
                "org.freedesktop.resolve1.set-dns-servers",
                "org.freedesktop.resolve1.set-domains",
                "org.freedesktop.resolve1.set-default-route",
                "org.freedesktop.resolve1.revert"
            ]
        );
        assert!(!rule.contains("action.id.indexOf(\"org.freedesktop.resolve1.\")"), "no wildcard over resolve1");
        // A user name cannot break out of the string.
        assert!(!polkit_resolved_rule("a\"b); evil(").contains("evil("), "{}", polkit_resolved_rule("a\"b); evil("));
        assert!(POLKIT_RESOLVED_RULE_PATH.starts_with("/etc/polkit-1/rules.d/"));
    }

    /// A restart must not kill the shells tunlion opened, and one OOM-killed
    /// child must not stop the service: both units say so, inside [Service].
    #[test]
    fn systemd_units_keep_sessions_across_restarts() {
        let user = systemd_user_unit(Path::new("/usr/local/bin/tunlion"), &argv(&["up"]));
        let system = systemd_system_unit(&Posture::Account("u".into()), "/home/u", "/usr/local/bin/tunlion up");
        for unit in [&user, &system] {
            let service = unit
                .split("[Service]\n")
                .nth(1)
                .and_then(|rest| rest.split("\n[Install]").next())
                .unwrap_or_else(|| panic!("no [Service] section:\n{unit}"));
            let lines: Vec<&str> = service.lines().collect();
            assert!(lines.contains(&"KillMode=process"), "{unit}");
            assert!(lines.contains(&"OOMPolicy=continue"), "{unit}");
            assert!(lines.contains(&"Restart=always"), "{unit}");
            assert!(lines.contains(&"WatchdogSec=45"), "{unit}");
        }
        assert!(system.contains("\nUser=u\n") && system.contains("\nExecStart=/usr/local/bin/tunlion up\n"));
        assert!(system.contains("\n\n[Install]\nWantedBy=multi-user.target\n"), "{system}");
        assert!(user.contains("\n\n[Install]\nWantedBy=default.target\n"), "{user}");
    }

    /// One lent account: the service runs as it, with CAP_NET_ADMIN only.
    /// Several (or root): plain root, with no capability lines at all, because
    /// a bounding set on root contains nothing and blocks switching accounts.
    #[test]
    fn the_service_runs_as_the_one_account_it_lends_or_as_plain_root() {
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(service_posture("builder", &[]), Posture::Account("builder".into()));
        assert_eq!(service_posture("builder", &names(&["builder"])), Posture::Account("builder".into()));
        assert_eq!(service_posture("root", &[]), Posture::Root);
        assert_eq!(service_posture("builder", &names(&["builder", "root"])), Posture::Root);
        assert_eq!(service_posture("root", &names(&["builder", "alice"])), Posture::Root);
        let own = systemd_system_unit(&Posture::Account("builder".into()), "/home/builder", "x up");
        assert!(own.contains("\nUser=builder\n") && own.contains("\nAmbientCapabilities=CAP_NET_ADMIN\nCapabilityBoundingSet=CAP_NET_ADMIN\n"));
        let root = systemd_system_unit(&Posture::Root, "/root", "x up");
        assert!(!root.contains("User=") && !root.contains("Capability"), "plain root:\n{root}");
        // The read socket's directory exists for either posture.
        assert!(own.contains("\nRuntimeDirectory=tunlion\nRuntimeDirectoryMode=0755\n") && root.contains("\nRuntimeDirectory=tunlion\n"));
        // Never root with a bounding set.
        for p in [Posture::Root, Posture::Account("builder".into())] {
            let u = systemd_system_unit(&p, "/h", "x up");
            assert!(!(u.contains("User=root") && u.contains("CapabilityBoundingSet")), "{u}");
        }
        let words = posture_words(&Posture::Root, &names(&["builder", "root"]));
        assert!(words.contains("runs as root") && words.contains("builder, root"), "{words}");
    }

    #[test]
    fn the_lend_list_is_read_from_the_daemons_arguments() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(lend_from_argv(&a(&["up", "--shell-user", "builder, root"])), a(&["builder", "root"]));
        assert_eq!(lend_from_argv(&a(&["up", "--shell-user=alice"])), a(&["alice"]));
        assert!(lend_from_argv(&a(&["up", "--shell"])).is_empty());
    }

    #[test]
    fn windows_command_line_round_trips_the_msvc_rules() {
        assert_eq!(windows_arg("plain"), "plain");
        assert_eq!(windows_arg(""), "\"\"");
        assert_eq!(windows_arg("a b"), "\"a b\"");
        assert_eq!(windows_arg("C:\\x y\\"), "\"C:\\x y\\\\\"");
        assert_eq!(windows_arg("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(
            windows_command_line(Path::new("C:\\T\\tunlion.exe"), &argv(&["up", "--dir=C:\\My Files"])),
            "\"C:\\T\\tunlion.exe\" up \"--dir=C:\\My Files\""
        );
    }

    #[test]
    fn elevated_child_runs_up_with_install_system() {
        assert_eq!(
            elevated_install_argv(&argv(&["up", "--shell", "--dir=/x"])),
            argv(&["up", "--install-system", "--shell", "--dir=/x"])
        );
        assert_eq!(elevated_install_argv(&[]), argv(&["up", "--install-system"]));
    }

    /// Guard: macOS never maps to installing a root LaunchDaemon again. A
    /// root launchd job reads root's config directory, a second identity that
    /// knocked the owner's device off its mesh (2027-01-01), and the user
    /// service already has the kernel overlay through the network helper.
    #[test]
    fn macos_has_no_separate_identity_system_tier() {
        assert_eq!(ServiceHost::Launchd.system_tier(), SystemTier::NotNeeded);
        assert_eq!(ServiceHost::Systemd.system_tier(), SystemTier::SameIdentity);
        assert_eq!(ServiceHost::WindowsService.system_tier(), SystemTier::Unsupported);
        assert_eq!(ServiceHost::None.system_tier(), SystemTier::Unsupported);
        // Refused before elevation, with the one sentence from render.rs.
        let e = ServiceHost::Launchd
            .install_system(Path::new("/nonexistent/tunlion"), &argv(&["up"]))
            .err()
            .expect("the macOS system tier must refuse");
        assert_eq!(e.to_string(), crate::render::system_tier_not_needed());
        assert_eq!(LAUNCH_DAEMON_PLIST, format!("/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist"));
    }
}

#[cfg(target_os = "windows")]
pub fn add_firewall_rule(exe: &Path) {
    let _ = crate::platform::command("netsh")
        .args(["advfirewall", "firewall", "add", "rule",
            WINDOWS_FIREWALL_RULE, "dir=in", "action=allow",
            "protocol=udp",
            "program=", &exe.display().to_string(),
            "enable=yes"])
        .output();
}

