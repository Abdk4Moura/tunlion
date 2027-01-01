//! Installing and removing the Windows overlay service, and its SCM entry.
//!
//! Windows only; `platform` exposes it through the same portable functions
//! as the macOS network helper (`network_helper_offer` / `_remove` / `_note`).
//!
//! The service (`filament_peerloop::l3::tun::overlay_svc`) is this same
//! binary, copied with the wintun.dll beside it to `%ProgramFiles%\tunlion`
//! (administrators-only) and run by the SCM as LocalSystem:
//! `"...\tunlion.exe" overlay-service serve --owner-sid <sid> --protocol <n>
//! --adapter <name> [--allow-route <prefix>]... [--allow-exit]`. `main.rs`
//! routes `overlay-service` here before any other start-up, so the SYSTEM
//! process reads no config, no keys and no environment-driven settings.
//!
//! `overlay-service install` run by a standard user asks for one
//! administrator approval (UAC) and installs the service for THAT user's
//! SID: the elevated copy is told the SID, since an over-the-shoulder
//! approval runs it as another account. `up --install` offers it, the
//! desktop installer runs it, and `tunlion uninstall` removes it.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use filament_peerloop::l3::tun::overlay_svc::{self as svc, ServiceOptions, DISPLAY, INSTALL_DIR, PIPE, SERVICE};

use crate::{ui, UiCapability};

/// The service's log (its stderr), beside its binary.
const LOG: &str = "overlay-service.log";
/// ERROR_CANCELLED: the person declined the UAC prompt.
const ERROR_CANCELLED: i32 = 1223;

/// `tunlion overlay-service serve|install [options] | uninstall`.
pub(crate) fn main(args: &[String]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match args.as_slice() {
        ["serve", rest @ ..] => svc::parse_options(rest, None).map_err(anyhow::Error::msg).and_then(scm::run),
        ["install", rest @ ..] => install(rest),
        ["uninstall"] => uninstall_blocking(),
        _ => Err(anyhow::anyhow!(
            "usage: tunlion overlay-service serve|install|uninstall (options: --owner-sid, --allow-route, --allow-exit, --adapter)"
        )),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui::critical(&format!("overlay-service: {e:#}"));
            ExitCode::FAILURE
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// `%ProgramFiles%`, from the shell's known folder (never the environment,
/// which the person controls).
fn program_files() -> Result<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};
    unsafe {
        let mut p: *mut u16 = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, std::ptr::null_mut(), &mut p);
        if hr != 0 || p.is_null() {
            bail!("locate Program Files: HRESULT {hr:#x}");
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
        CoTaskMemFree(p.cast());
        Ok(PathBuf::from(s))
    }
}

/// Where the service's binary lives.
fn install_dir() -> Result<PathBuf> {
    Ok(program_files()?.join(INSTALL_DIR))
}

/// Run this binary's `overlay-service <args>` with an administrator's
/// approval (the UAC prompt), wait for it, and return its success. The
/// elevated copy prints nothing here; its failure names the command to run
/// in an Administrator terminal to see why.
fn elevated(args: &[String]) -> Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    let exe = std::env::current_exe()?;
    // Every argument is a validated token without spaces or quotes.
    let params = std::iter::once("overlay-service".to_string()).chain(args.iter().cloned()).collect::<Vec<_>>().join(" ");
    let (verb, file, p) = (wide("runas"), wide(&exe.display().to_string()), wide(&params));
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = p.as_ptr();
        info.nShow = 0; // SW_HIDE
        if ShellExecuteExW(&mut info) == 0 {
            let err = GetLastError() as i32;
            if err == ERROR_CANCELLED {
                bail!("the administrator approval was declined");
            }
            bail!("ask for administrator approval: {}", std::io::Error::from_raw_os_error(err));
        }
        if info.hProcess.is_null() {
            bail!("the elevated step did not start");
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1u32;
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        if code != 0 {
            bail!(
                "the elevated step failed (exit {code}); run it as Administrator to see why: {} {params}",
                exe.display()
            );
        }
    }
    Ok(())
}

/// `overlay-service install`: as a standard user, ask for the approval and
/// install for this account; as Administrator, install.
fn install(rest: &[&str]) -> Result<()> {
    let me = svc::current_user_sid();
    let o = svc::parse_options(rest, me.as_deref()).map_err(anyhow::Error::msg)?;
    if !crate::platform::process_is_elevated() {
        // Nothing to approve when this build already serves this account
        // (the desktop installer runs this on every update).
        if me.as_deref() == Some(o.owner.as_str()) && current(&o.owner, svc::installed_image_path().as_deref()) {
            crate::render::line("overlay service: installed, this build (nothing to do)");
            return Ok(());
        }
        let mut args = svc::service_args(&o);
        args[1] = "install".into();
        return elevated(&args[1..].to_vec());
    }
    install_elevated_blocking(&o)
}

/// Administrator: copy this binary and its wintun.dll to Program Files,
/// register the service for `o`, start it and see it serve.
fn install_elevated_blocking(o: &ServiceOptions) -> Result<()> {
    let exe = std::env::current_exe().context("resolve this binary")?;
    let src_dir = exe.parent().context("this binary's folder")?.to_path_buf();
    let dll = src_dir.join("wintun.dll");
    if !dll.exists() {
        bail!("{} is missing: the service needs WireGuard's signed wintun.dll beside tunlion.exe", dll.display());
    }
    let dir = install_dir()?;
    let binary = dir.join("tunlion.exe");
    scm::stop()?;
    if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("{} is a link; refusing to install through it", dir.display());
    }
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    if !same_file_blocking(&exe, &binary) {
        place_blocking(&exe, &binary)?;
        place_blocking(&dll, &dir.join("wintun.dll"))?;
    }
    let image = svc::image_path(&binary.display().to_string(), o);
    scm::install(&image)?;
    scm::start()?;
    crate::render::overlay_service_installed(&binary.display().to_string(), &o.owner, PIPE);
    Ok(())
}

fn same_file_blocking(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Put `src` at `dst`: copy beside it, move the old one aside (a running
/// binary can be renamed, not replaced), then rename into place.
fn place_blocking(src: &Path, dst: &Path) -> Result<()> {
    let new = dst.with_extension("new");
    let old = dst.with_extension("old");
    let _ = std::fs::remove_file(&new);
    std::fs::copy(src, &new).with_context(|| format!("copy {} to {}", src.display(), new.display()))?;
    let _ = std::fs::remove_file(&old);
    if dst.exists() {
        std::fs::rename(dst, &old).with_context(|| format!("move {} aside", dst.display()))?;
    }
    std::fs::rename(&new, dst).with_context(|| format!("put {} in place", dst.display()))?;
    let _ = std::fs::remove_file(&old);
    Ok(())
}

/// `overlay-service uninstall`: as a standard user, ask for the approval;
/// as Administrator, stop and delete the service (it removes its adapter
/// and names as it stops) and its folder's files.
fn uninstall_blocking() -> Result<()> {
    if !crate::platform::process_is_elevated() {
        return elevated(&["uninstall".to_string()]);
    }
    scm::stop()?;
    scm::delete()?;
    let dir = install_dir()?;
    for f in ["tunlion.exe", "wintun.dll", "tunlion.old", "wintun.old", "tunlion.new", "wintun.new", LOG] {
        match std::fs::remove_file(dir.join(f)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => crate::render::line(&format!("  could not remove {}: {e}", dir.join(f).display())),
            _ => {}
        }
    }
    let _ = std::fs::remove_dir(&dir);
    crate::render::line("overlay service removed");
    Ok(())
}

/// Is the installed service exactly this build (the same bytes)? Only
/// then is nothing to do at `up --install`.
fn runs_this_build_blocking(binary: &str) -> bool {
    let Ok(me) = std::env::current_exe() else { return false };
    match (std::fs::read(me), std::fs::read(binary)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Does the installed service (command line `image`) serve `me` with this
/// protocol and exactly this build? Then there is nothing to install.
fn current(me: &str, image: Option<&str>) -> bool {
    image.is_some_and(|i| svc::image_note(Some(i), me).is_none() && svc::parse_image_path(i).is_some_and(|(bin, _)| runs_this_build_blocking(&bin)))
}

/// When the installed service needs a refresh: what to tell the person.
/// Nothing when it is absent.
pub(crate) fn stale_note() -> Option<String> {
    let image = svc::installed_image_path()?;
    svc::image_note(Some(&image), &svc::current_user_sid()?)
}

/// The command a person runs to install it by hand.
fn install_command() -> String {
    let exe = std::env::current_exe().unwrap_or_else(|_| "tunlion".into());
    format!("{} overlay-service install", exe.display())
}

/// Exactly what installing does, for the prompt.
fn plan(exe: &Path, owner: &str) -> Vec<String> {
    vec![
        "The overlay service gives this PC a kernel overlay (every app reaches devices by name) \
         while the daemon runs as you. Installing it asks once for an administrator's approval, then:"
            .into(),
        format!(
            "  1. copies {} and the wintun.dll beside it to %ProgramFiles%\\{INSTALL_DIR} (only administrators can change it)",
            exe.display()
        ),
        format!("  2. registers and starts the Windows service {SERVICE} ({DISPLAY}), running as SYSTEM"),
        format!(
            "It listens on {PIPE} for the account {owner} only (any program you run can use it), serves \
             one session at a time, creates the overlay adapter, sets its overlay addresses and the \
             device-name rules, and routes only the overlay and private space (10/8, 172.16/12, \
             192.168/16, 100.64/10, fc00::/7) that nothing else already uses. Exit nodes are not \
             routed through it yet. It holds no keys. When the daemon stops, it removes the adapter, \
             its routes and the rules. `tunlion uninstall` removes it."
        ),
        format!("Command: {}", install_command()),
    ]
}

/// `up --install`: offer the service when the daemon will not own Wintun
/// itself, unless this build already serves this account.
pub(crate) fn offer(caps: &UiCapability) {
    let Some(me) = svc::current_user_sid() else { return };
    let image = svc::installed_image_path();
    if current(&me, image.as_deref()) {
        crate::render::line("  overlay service: installed (kernel overlay)");
        return;
    }
    if let Some(note) = image.as_deref().and_then(|i| svc::image_note(Some(i), &me)) {
        crate::render::utun_helper_warn_note(&note);
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| "tunlion".into());
    for line in plan(&exe, &me) {
        crate::render::indented_line(&line);
    }
    if !super::agreed(caps, "install the overlay service") {
        crate::render::overlay_service_not_installed(caps.interactive, &install_command());
        return;
    }
    // A reinstall keeps the allowlist and adapter chosen last time.
    let mut args = vec!["install".to_string(), "--owner-sid".into(), me.clone()];
    if let Some((_, kept)) = image.as_deref().and_then(svc::parse_image_path) {
        for p in kept.allow {
            args.extend(["--allow-route".into(), p.to_string()]);
        }
        args.extend(["--adapter".into(), kept.adapter]);
        if kept.exits {
            args.push("--allow-exit".into());
        }
    }
    let r = if crate::platform::process_is_elevated() {
        let words: Vec<&str> = args[1..].iter().map(String::as_str).collect();
        svc::parse_options(&words, None).map_err(anyhow::Error::msg).and_then(|o| install_elevated_blocking(&o))
    } else {
        elevated(&args)
    };
    match r {
        Ok(()) => crate::render::overlay_service_offer_installed(),
        Err(e) => crate::render::overlay_service_offer_failed(&e, &install_command()),
    }
}

/// `tunlion uninstall`: remove the service when it is installed.
pub(crate) fn remove(caps: &UiCapability) -> Result<()> {
    if svc::installed_image_path().is_none() {
        return Ok(());
    }
    if crate::platform::process_is_elevated() {
        return uninstall_blocking();
    }
    let dir = install_dir().map(|d| d.display().to_string()).unwrap_or_else(|_| INSTALL_DIR.into());
    crate::render::overlay_service_removing(SERVICE, &dir);
    if !super::agreed(caps, "remove the overlay service") {
        bail!(
            "the overlay service was not removed{}. Run: {} overlay-service uninstall",
            if caps.interactive { "" } else { " (non-interactive; pass --yes)" },
            std::env::current_exe().unwrap_or_else(|_| "tunlion".into()).display()
        );
    }
    elevated(&["uninstall".to_string()])
}

/// The SCM: the service's own dispatcher, and installing, starting,
/// stopping and deleting it.
mod scm {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
    use windows_sys::Win32::System::Services::*;

    const ERROR_SERVICE_EXISTS: u32 = 1073;
    const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
    const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
    const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
    /// The SCM's own bound on a state change it asked for.
    const STATE_WITHIN: Duration = Duration::from_secs(30);

    static OPTS: OnceLock<ServiceOptions> = OnceLock::new();
    static STATUS: AtomicUsize = AtomicUsize::new(0);
    static STOP: tokio::sync::Notify = tokio::sync::Notify::const_new();

    /// `overlay-service serve`: hand this process to the SCM; returns when
    /// the service has stopped.
    pub(super) fn run(o: ServiceOptions) -> Result<()> {
        let _ = OPTS.set(o);
        let mut name = wide(SERVICE);
        let table = [
            SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
            SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
        ];
        if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
            bail!("not started by the service manager: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn report(state: u32, exit: u32, wait_hint: u32) {
        let h = STATUS.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
        if h.is_null() {
            return;
        }
        let st = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
            dwWin32ExitCode: exit,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        unsafe { SetServiceStatus(h, &st) };
    }

    /// The service's stderr goes to its log beside its binary (a fresh one
    /// once it passes 1 MB).
    fn log_to_file_blocking() {
        use std::os::windows::io::IntoRawHandle;
        use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE};
        let Some(path) = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(LOG))) else { return };
        let fresh = std::fs::metadata(&path).map(|m| m.len() > 1 << 20).unwrap_or(false);
        let file = std::fs::OpenOptions::new().create(true).append(!fresh).write(true).truncate(fresh).open(&path);
        if let Ok(f) = file {
            unsafe { SetStdHandle(STD_ERROR_HANDLE, f.into_raw_handle()) };
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
        let name = wide(SERVICE);
        let h = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), std::ptr::null());
        if h.is_null() {
            return;
        }
        STATUS.store(h as usize, Ordering::SeqCst);
        log_to_file_blocking();
        report(SERVICE_START_PENDING, NO_ERROR, 10_000);
        let Some(o) = OPTS.get().cloned() else {
            report(SERVICE_STOPPED, 1, 0);
            return;
        };
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build();
        let code = match rt {
            Ok(rt) => match rt.block_on(svc::serve(o, || report(SERVICE_RUNNING, NO_ERROR, 0), STOP.notified())) {
                Ok(()) => NO_ERROR,
                Err(e) => {
                    eprintln!("overlay service: {e:#}");
                    1
                }
            },
            Err(e) => {
                eprintln!("overlay service runtime: {e}");
                1
            }
        };
        report(SERVICE_STOPPED, code, 0);
    }

    unsafe extern "system" fn handler(ctrl: u32, _ty: u32, _data: *mut c_void, _ctx: *mut c_void) -> u32 {
        match ctrl {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                report(SERVICE_STOP_PENDING, NO_ERROR, 15_000);
                STOP.notify_one();
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    /// An open SCM or service handle, closed on drop.
    struct Handle(SC_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    fn manager() -> Result<Handle> {
        let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if h.is_null() {
            bail!("open the service manager: {}", std::io::Error::last_os_error());
        }
        Ok(Handle(h))
    }

    /// The service, or `None` when it is not installed.
    fn service(m: &Handle) -> Result<Option<Handle>> {
        let name = wide(SERVICE);
        let h = unsafe { OpenServiceW(m.0, name.as_ptr(), SERVICE_ALL_ACCESS) };
        if h.is_null() {
            let e = unsafe { GetLastError() };
            if e == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(None);
            }
            bail!("open the {SERVICE} service: {}", std::io::Error::from_raw_os_error(e as i32));
        }
        Ok(Some(Handle(h)))
    }

    fn state(s: &Handle) -> Result<u32> {
        let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        if unsafe { QueryServiceStatus(s.0, &mut st) } == 0 {
            bail!("query the {SERVICE} service: {}", std::io::Error::last_os_error());
        }
        Ok(st.dwCurrentState)
    }

    /// Wait for the SCM to report `want`, within its bound: the documented
    /// way to follow a state change it carries out.
    fn reach(s: &Handle, want: u32, what: &str) -> Result<()> {
        let deadline = Instant::now() + STATE_WITHIN;
        loop {
            let now = state(s)?;
            if now == want {
                return Ok(());
            }
            if now == SERVICE_STOPPED && want == SERVICE_RUNNING {
                bail!("the {SERVICE} service stopped while starting; see %ProgramFiles%\\{INSTALL_DIR}\\{LOG}");
            }
            if Instant::now() >= deadline {
                bail!("the {SERVICE} service did not {what} within {}s (state {now})", STATE_WITHIN.as_secs());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Stop the service if it runs (it removes its session's adapter and
    /// names as it stops).
    pub(super) fn stop() -> Result<()> {
        let m = manager()?;
        let Some(s) = service(&m)? else { return Ok(()) };
        let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        if unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut st) } == 0 {
            let e = unsafe { GetLastError() };
            if e != ERROR_SERVICE_NOT_ACTIVE {
                bail!("stop the {SERVICE} service: {}", std::io::Error::from_raw_os_error(e as i32));
            }
        }
        reach(&s, SERVICE_STOPPED, "stop")
    }

    /// Create the service with command line `image`, or point the existing
    /// one at it. Automatic start, LocalSystem, restarted if it dies.
    pub(super) fn install(image: &str) -> Result<()> {
        let m = manager()?;
        let (name, display, image_w) = (wide(SERVICE), wide(DISPLAY), wide(image));
        let s = unsafe {
            CreateServiceW(
                m.0,
                name.as_ptr(),
                display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                image_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        let s = if s.is_null() {
            let e = unsafe { GetLastError() };
            if e != ERROR_SERVICE_EXISTS {
                bail!("create the {SERVICE} service: {}", std::io::Error::from_raw_os_error(e as i32));
            }
            let s = service(&m)?.context("the service exists and cannot be opened")?;
            let ok = unsafe {
                ChangeServiceConfigW(
                    s.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    image_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    display.as_ptr(),
                )
            };
            if ok == 0 {
                bail!("update the {SERVICE} service: {}", std::io::Error::last_os_error());
            }
            s
        } else {
            Handle(s)
        };
        let mut desc = wide("Gives the tunlion daemon of one Windows account its kernel overlay adapter, routes and device names.");
        let d = SERVICE_DESCRIPTIONW { lpDescription: desc.as_mut_ptr() };
        unsafe { ChangeServiceConfig2W(s.0, SERVICE_CONFIG_DESCRIPTION, &d as *const _ as *const c_void) };
        let mut actions = [
            SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5_000 },
            SC_ACTION { Type: SC_ACTION_RESTART, Delay: 30_000 },
        ];
        let fa = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: std::ptr::null_mut(),
            lpCommand: std::ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        unsafe { ChangeServiceConfig2W(s.0, SERVICE_CONFIG_FAILURE_ACTIONS, &fa as *const _ as *const c_void) };
        Ok(())
    }

    /// Start the service and wait until it reports RUNNING (its pipe exists).
    pub(super) fn start() -> Result<()> {
        let m = manager()?;
        let s = service(&m)?.context("the service is not installed")?;
        if unsafe { StartServiceW(s.0, 0, std::ptr::null()) } == 0 {
            let e = unsafe { GetLastError() };
            if e != ERROR_SERVICE_ALREADY_RUNNING {
                bail!("start the {SERVICE} service: {}", std::io::Error::from_raw_os_error(e as i32));
            }
        }
        reach(&s, SERVICE_RUNNING, "start")
    }

    /// Delete the (stopped) service.
    pub(super) fn delete() -> Result<()> {
        let m = manager()?;
        let Some(s) = service(&m)? else { return Ok(()) };
        if unsafe { DeleteService(s.0) } == 0 {
            bail!("delete the {SERVICE} service: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }
}
