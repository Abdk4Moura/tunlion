//! Unloading a launchd job.

/// What one `launchctl` run reported: its exit code (None when a signal
/// ended it) and its stderr.
#[derive(Clone, Debug)]
pub(crate) struct Ran {
    pub code: Option<i32>,
    pub stderr: String,
}

const NOT_FOUND: i32 = 113;
const IN_PROGRESS: i32 = 36;

/// The callers' behaviour today: bootout, ignore the answer, go on.
pub(crate) fn unload_with(target: &str, launchctl: &mut dyn FnMut(&[&str]) -> Ran, _pause: &mut dyn FnMut()) -> Result<(), String> {
    let _ = launchctl(&["bootout", target]);
    Ok(())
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

    /// Guard: every launchd unload in the CLI is this one. A `bootout` run
    /// anywhere else is the old race back.
    #[test]
    fn every_bootout_goes_through_unload() {
        let needle = concat!("\"boot", "out\"");
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src.clone()];
        let mut sites = Vec::new();
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&path).expect("read");
                    let body = text.split("#[cfg(test)]\nmod tests").next().unwrap_or("");
                    for _ in body.matches(needle) {
                        sites.push(path.strip_prefix(&src).expect("under src").display().to_string());
                    }
                }
            }
        }
        assert_eq!(sites, ["platform/launchd.rs"], "launchctl bootout outside platform::launchd::unload");
    }
}
