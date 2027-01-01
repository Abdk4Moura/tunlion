//! Unloading a launchd job. `launchctl bootout` returns while launchd is
//! still tearing the job down: a second bootout then answers 36 (in
//! progress), and a `bootstrap` of the same label answers 5 (Input/output
//! error). Every unload goes through [`unload`], which returns only once
//! launchd no longer has the job, and every load through [`replace`], which
//! unloads first, so a `bootstrap` always finds the label free.

use std::time::Duration;

/// What one `launchctl` run reported: its exit code (None when a signal
/// ended it) and its stderr.
#[derive(Clone, Debug)]
pub(crate) struct Ran {
    pub code: Option<i32>,
    pub stderr: String,
}

/// `launchctl print`: the domain has no such service.
const NOT_FOUND: i32 = 113;
/// `launchctl bootout`: the job's teardown is already under way.
const IN_PROGRESS: i32 = 36;
/// How often launchd is asked whether the job is gone.
const PROBE_EVERY: Duration = Duration::from_millis(50);
/// launchd kills a job that has not exited within its exit timeout (20 s
/// unless the plist sets less), so a job still there after this is stuck.
/// Also the bound on a job just loaded coming up: launchd restarts a
/// KeepAlive job that exited at most every 10 s, so this covers two.
pub(crate) const GONE_WITHIN: Duration = Duration::from_secs(30);

/// Where an unload stands after one `print`.
#[derive(Debug, PartialEq, Eq)]
enum Unload {
    Gone,
    TearingDown,
    Failed(String),
}

/// Decide from the bootout's answer and a later `print` of the same target.
/// Gone only when launchd says it has no such service; still loaded after a
/// bootout launchd accepted (or was already doing) is the teardown under way;
/// anything else is launchctl's refusal. Pure.
fn unload_state(target: &str, bootout: &Ran, print: &Ran) -> Unload {
    match (print.code, bootout.code) {
        (Some(NOT_FOUND), _) => Unload::Gone,
        (Some(0), Some(0) | Some(IN_PROGRESS)) => Unload::TearingDown,
        (Some(0), code) => Unload::Failed(format!("`launchctl bootout {target}` failed ({code:?}): {}", bootout.stderr)),
        (code, _) => Unload::Failed(format!("`launchctl print {target}` failed ({code:?}): {}", print.stderr)),
    }
}

/// Unload `target` (`system/<label>` or `gui/<uid>/<label>`) and return once
/// launchd no longer has it. A job that was not loaded is unloaded already.
pub(crate) fn unload(target: &str) -> Result<(), String> {
    unload_with(target, &mut run_launchctl, &mut || std::thread::sleep(PROBE_EVERY))
}

/// Load `plist` into `domain` (`system` or `gui/<uid>`) as `label`, replacing
/// any copy already loaded: bootstrap refuses a label that is still there.
#[cfg(target_os = "macos")]
pub(crate) fn replace(domain: &str, label: &str, plist: &str) -> Result<(), String> {
    replace_with(domain, label, plist, &mut run_launchctl, &mut || std::thread::sleep(PROBE_EVERY))
}

#[cfg(any(target_os = "macos", test))]
fn replace_with(
    domain: &str,
    label: &str,
    plist: &str,
    launchctl: &mut dyn FnMut(&[&str]) -> Ran,
    pause: &mut dyn FnMut(),
) -> Result<(), String> {
    unload_with(&format!("{domain}/{label}"), launchctl, pause)?;
    let loaded = launchctl(&["bootstrap", domain, plist]);
    match loaded.code {
        Some(0) => Ok(()),
        code => Err(format!("`launchctl bootstrap {domain} {plist}` failed ({code:?}): {}", loaded.stderr)),
    }
}

fn unload_with(target: &str, launchctl: &mut dyn FnMut(&[&str]) -> Ran, pause: &mut dyn FnMut()) -> Result<(), String> {
    let bootout = launchctl(&["bootout", target]);
    let probes = GONE_WITHIN.as_millis() / PROBE_EVERY.as_millis();
    for _ in 0..probes {
        match unload_state(target, &bootout, &launchctl(&["print", target])) {
            Unload::Gone => return Ok(()),
            Unload::TearingDown => pause(),
            Unload::Failed(why) => return Err(why),
        }
    }
    Err(format!("launchd still has {target} {}s after `launchctl bootout`", GONE_WITHIN.as_secs()))
}

/// [`unload`] for a system-domain job from a process that is not root: every
/// launchctl run (the bootout and each print) goes through `elevate`, a
/// command prefix such as `["/usr/bin/sudo", "-n"]`.
#[cfg(target_os = "macos")]
pub(crate) fn unload_elevated(target: &str, elevate: &[&str]) -> Result<(), String> {
    unload_with(target, &mut |args| run_launchctl_via(elevate, args), &mut || std::thread::sleep(PROBE_EVERY))
}

fn run_launchctl(args: &[&str]) -> Ran {
    run_launchctl_via(&[], args)
}

fn run_launchctl_via(elevate: &[&str], args: &[&str]) -> Ran {
    let mut cmd = match elevate.split_first() {
        Some((program, flags)) => {
            let mut c = crate::platform::command(program);
            c.args(flags).arg("/bin/launchctl");
            c
        }
        None => crate::platform::command("/bin/launchctl"),
    };
    match cmd.args(args).output() {
        Ok(out) => Ran { code: out.status.code(), stderr: String::from_utf8_lossy(&out.stderr).trim().to_string() },
        Err(e) => Ran { code: None, stderr: format!("could not run launchctl: {e}") },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A launchctl that reports the job loaded for `loaded_probes` prints
    /// after its bootout (launchd still tearing it down), then gone; it
    /// records every run.
    struct Launchd {
        bootout: Ran,
        loaded_probes: usize,
        runs: Vec<Vec<String>>,
    }

    impl Launchd {
        fn run(&mut self, args: &[&str]) -> Ran {
            self.runs.push(args.iter().map(|a| a.to_string()).collect());
            match args[0] {
                "bootout" => self.bootout.clone(),
                "print" if self.loaded_probes > 0 => {
                    self.loaded_probes -= 1;
                    Ran { code: Some(0), stderr: String::new() }
                }
                "print" => Ran { code: Some(NOT_FOUND), stderr: "Could not find service".into() },
                "bootstrap" if self.loaded_probes > 0 => Ran { code: Some(5), stderr: "Input/output error".into() },
                "bootstrap" => ok(),
                other => panic!("unexpected launchctl {other}"),
            }
        }
    }

    fn ok() -> Ran {
        Ran { code: Some(0), stderr: String::new() }
    }

    /// The defect: `bootout` returned while launchd was still tearing the job
    /// down, and the `bootstrap` that followed failed with 5 (Input/output
    /// error). `unload` returns only once `print` no longer finds the job.
    #[test]
    fn unload_returns_only_once_launchd_no_longer_has_the_job() {
        let mut l = Launchd { bootout: ok(), loaded_probes: 3, runs: Vec::new() };
        let got = unload_with("system/x.y", &mut |a| l.run(a), &mut || {});
        assert_eq!(got, Ok(()));
        assert_eq!(l.runs[0], ["bootout", "system/x.y"]);
        let prints = l.runs.iter().filter(|r| r[0] == "print").count();
        assert_eq!(prints, 4, "three prints still found it, the fourth did not: {:?}", l.runs);
        assert_eq!(l.runs.last().map(|r| r.join(" ")), Some("print system/x.y".to_string()));
    }

    /// A second bootout during the teardown answers 36 (in progress): wait for
    /// the same condition. A job that was never loaded is unloaded already.
    #[test]
    fn a_bootout_in_progress_waits_and_nothing_loaded_is_done() {
        let mut l = Launchd { bootout: Ran { code: Some(IN_PROGRESS), stderr: "in progress".into() }, loaded_probes: 2, runs: Vec::new() };
        assert_eq!(unload_with("gui/501/x.y", &mut |a| l.run(a), &mut || {}), Ok(()));
        let mut l = Launchd { bootout: Ran { code: Some(3), stderr: "No such process".into() }, loaded_probes: 0, runs: Vec::new() };
        assert_eq!(unload_with("gui/501/x.y", &mut |a| l.run(a), &mut || {}), Ok(()));
    }

    /// A refused bootout (a system job without root) with the job still
    /// loaded fails at once, naming launchctl's answer; a job launchd never
    /// lets go of fails once the bound is reached.
    #[test]
    fn a_refused_or_stuck_bootout_is_an_error() {
        let mut l = Launchd { bootout: Ran { code: Some(1), stderr: "Operation not permitted".into() }, loaded_probes: usize::MAX, runs: Vec::new() };
        let err = unload_with("system/x.y", &mut |a| l.run(a), &mut || {}).unwrap_err();
        assert!(err.contains("Operation not permitted"), "{err}");
        assert_eq!(l.runs.len(), 2, "{:?}", l.runs);
        let mut l = Launchd { bootout: ok(), loaded_probes: usize::MAX, runs: Vec::new() };
        let err = unload_with("system/x.y", &mut |a| l.run(a), &mut || {}).unwrap_err();
        assert!(err.contains("still has system/x.y"), "{err}");
    }

    /// A load replaces the loaded copy only after launchd let go of it: the
    /// bootstrap runs once `print` stops finding the old job.
    #[test]
    fn replace_bootstraps_only_after_the_old_job_is_gone() {
        let mut l = Launchd { bootout: ok(), loaded_probes: 2, runs: Vec::new() };
        assert_eq!(replace_with("system", "x.y", "/L/x.y.plist", &mut |a| l.run(a), &mut || {}), Ok(()));
        let shown: Vec<String> = l.runs.iter().map(|r| r.join(" ")).collect();
        assert_eq!(
            shown,
            ["bootout system/x.y", "print system/x.y", "print system/x.y", "print system/x.y", "bootstrap system /L/x.y.plist"]
        );
    }

    /// Every `bootout` or `bootstrap` run in `files` (path, source), named by
    /// the file it is in through the source-scan helper (from the repository
    /// root, `/` on every platform).
    fn launch_sites(files: Vec<(std::path::PathBuf, String)>) -> Vec<String> {
        let needle = concat!("\"boot", "out\"");
        let load = concat!("[\"boot", "strap\"");
        let mut sites = Vec::new();
        for (path, text) in files {
            let body = tunlion_source_scan::production(&text);
            for _ in body.matches(needle).chain(body.matches(load)) {
                sites.push(tunlion_source_scan::workspace_rel(&path));
            }
        }
        sites.sort();
        sites
    }

    /// A site is named the same on every platform: a Windows checkout gives
    /// paths with `\\` separators, and the guard compared them with `/`
    /// literals, so it failed there with the code right.
    #[test]
    fn a_launch_site_is_named_with_slashes_on_every_platform() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let text = format!("fn f() {{ run(&[{}]); }}\n", concat!("\"boot", "out\""));
        assert_eq!(launch_sites(vec![(src.join(r"platform\launchd.rs"), text)]), ["cli/src/platform/launchd.rs"]);
    }

    /// Guard: every launchd unload and load in the CLI is these two. A
    /// `bootout` or `bootstrap` run anywhere else is the old race back.
    #[test]
    fn every_bootout_goes_through_unload() {
        let files = tunlion_source_scan::workspace_files(&["cli/src"])
            .into_iter()
            .map(|(_, path)| {
                let text = tunlion_source_scan::read(&path);
                (path, text)
            })
            .collect();
        assert_eq!(
            launch_sites(files),
            ["cli/src/platform/launchd.rs", "cli/src/platform/launchd.rs"],
            "launchctl bootout or bootstrap outside platform::launchd::{{unload, replace}}"
        );
    }
}
