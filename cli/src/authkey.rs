//! Reading a join key without putting it in argv.
//!
//! `tunlion add --for runner --out key` still works, and a file on disk is the
//! right answer when a secret manager mounts one. The friction is that a CI box
//! has to receive the file before it can join, so the one command people expect
//! (`tailscale up --authkey=...`) has no tunlion equivalent. Reading the same
//! material from an environment variable or a file (including stdin) gives that
//! command without making the key an argument: argv lands in `ps` output and in
//! shell history, and env vars do not.
//!
//! Precedence: an explicit `--join-key-file` (or `-` for stdin) wins, then
//! `TUNLION_JOIN_KEY`. The value is trimmed and held in `Zeroizing` so it does
//! not linger in a freed buffer.

use anyhow::{bail, Context, Result};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

/// The one environment variable a key (a join key or an invitation) is read
/// from when no file is named.
pub(crate) const AUTH_KEY_ENV: &str = "TUNLION_JOIN_KEY";

/// The material, if any, from the explicit path (or stdin for `-`), else from
/// the environment. `Ok(None)` means "no key was offered", not an error.
pub(crate) fn from_env_or_file(explicit: Option<&Path>) -> Result<Option<Zeroizing<String>>> {
    if let Some(path) = explicit {
        let raw = if path == Path::new("-") {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .context("read the join key from stdin")?;
            s
        } else {
            std::fs::read_to_string(path)
                .with_context(|| format!("read the join key from {}", path.display()))?
        };
        return Ok(Some(clean(raw)?));
    }
    let taken = TAKEN_FROM_ENV.get().cloned().flatten().map(|z| z.to_string());
    from_env_value(taken.or_else(|| std::env::var(AUTH_KEY_ENV).ok()))
}

/// The key `main` took out of the environment, if any.
static TAKEN_FROM_ENV: std::sync::OnceLock<Option<Zeroizing<String>>> = std::sync::OnceLock::new();

/// Read `TUNLION_JOIN_KEY` once and remove it from this process's
/// environment, so no daemon or child started from here inherits it
/// (`/proc/<pid>/environ` of a detached daemon would hold it for its life).
/// Called first thing in `main_inner`, before any runtime or other thread
/// exists: changing the environment is only sound with no thread that could
/// read it at the same time.
pub(crate) fn take_from_env_before_threads() {
    let v = std::env::var(AUTH_KEY_ENV).ok().map(Zeroizing::new);
    if v.is_some() {
        // SAFETY: called on the only running thread, before the runtime is
        // built (on Windows, the spawning thread is parked in `join`).
        unsafe { std::env::remove_var(AUTH_KEY_ENV) };
    }
    let _ = TAKEN_FROM_ENV.set(v);
}

/// The material in the environment variable's value, if any. Pure.
pub(crate) fn from_env_value(raw: Option<String>) -> Result<Option<Zeroizing<String>>> {
    match raw {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(clean(raw)?)),
        _ => Ok(None),
    }
}

/// Trim, refuse empties, and hold the result in `Zeroizing`. Pure so the shape
/// is testable without touching the environment.
pub(crate) fn clean(raw: String) -> Result<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("the join key is empty");
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

#[cfg(test)]
mod tests {
    use super::clean;

    #[test]
    fn a_key_is_trimmed_and_zeroized_on_drop() {
        let key = clean("  filament-invite:v2:abc\n".to_string()).unwrap();
        assert_eq!(&*key, "filament-invite:v2:abc");
    }

    #[test]
    fn only_tunlion_join_key_is_read_from_the_environment() {
        assert_eq!(super::AUTH_KEY_ENV, "TUNLION_JOIN_KEY");
        assert!(super::from_env_value(None).unwrap().is_none());
        assert!(super::from_env_value(Some("  ".into())).unwrap().is_none());
        // No source file in the CLI or the peer loop names an older spelling
        // outside its test module. The needles are built so this file does
        // not match itself.
        let old = [concat!("TUNLION_", "AUTHKEY"), concat!("TUNLION_", "INVITE"), concat!("TUNLION_", "AUTH_KEY")];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut scanned = 0usize;
        let mut hits = Vec::new();
        for dir in [root.join("src"), root.join("../crates/filament-peerloop/src")] {
            let mut stack = vec![dir];
            while let Some(d) = stack.pop() {
                for e in std::fs::read_dir(&d).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.extension().is_some_and(|x| x == "rs") {
                        let src = std::fs::read_to_string(&p).unwrap().replace("\r\n", "\n");
                        let code = &src[..src.find("#[cfg(test)]\nmod ").unwrap_or(src.len())];
                        scanned += 1;
                        for n in old {
                            if code.contains(n) {
                                hits.push(format!("{} names {n}", p.display()));
                            }
                        }
                    }
                }
            }
        }
        assert!(scanned > 100, "scanned only {scanned} files");
        assert!(hits.is_empty(), "{hits:?}");
        // The key is taken out of the environment in `main_inner` before the
        // runtime is built, and nowhere later.
        let main = include_str!("main.rs").replace("\r\n", "\n");
        let take = main.find("crate::authkey::take_from_env_before_threads();").expect("main takes the key");
        let rt = main.find("tokio::runtime::Builder::").unwrap();
        let entry = main.find("fn main_inner()").unwrap();
        assert!(entry < take && take < rt, "taken in main_inner before the runtime");
        assert!(!include_str!("dispatch.rs").replace("\r\n", "\n").contains(concat!("remove_var(crate::authkey::", "AUTH_KEY_ENV)")));
    }

    /// The old verbs, flags and environment name are gone with no aliases, so
    /// a script, gate, help line or UI string that still uses one fails for
    /// real. This scans everything that invokes or prints them, so a branch
    /// that brings one back is red here instead of broken on main. The
    /// needles are built so this file does not match itself.
    #[test]
    fn no_source_uses_the_old_key_verbs_flags_or_env() {
        let verbs = [concat!("key", " create"), concat!("key", " revoke"), concat!("keys", " --json")];
        let exact = [
            concat!("\"key\"", ", \"create\""),
            concat!("\"key\"", ".into(), \"create\""),
            concat!("\"key\"", ", \"revoke\""),
            concat!("tunlion ", "keys --"),
            concat!("tunlion ", "keys`"),
            concat!("\"keys\"", ", \"--json\""),
            concat!("--auth", "-key"),
            concat!("TUNLION_", "AUTH_KEY"),
        ];
        let hits_in = |line: &str| -> Vec<&str> {
            let mut h: Vec<&str> = exact.iter().copied().filter(|n| line.contains(n)).collect();
            for v in verbs {
                for (i, _) in line.match_indices(v) {
                    let before = line[..i].chars().next_back().unwrap_or(' ');
                    let after = line[i + v.len()..].chars().next().unwrap_or(' ');
                    if " `'\"(".contains(before) && !after.is_alphanumeric() {
                        h.push(v);
                    }
                }
            }
            h
        };
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let dirs = [
            "cli/src", "cli/tests", "cli/skills", "crates", "desktop", "android/app/src", "lab", "scripts",
            ".github/workflows", "docs", "frontend/src", "frontend/public",
        ];
        let exts = ["rs", "sh", "py", "md", "yml", "yaml", "slint", "kt", "ps1", "json", "html", "ts", "tsx"];
        let skip = ["docs/archive", "target", "node_modules", "build", ".gradle"];
        let (mut scanned, mut hits) = (0usize, Vec::new());
        let mut stack: Vec<std::path::PathBuf> = dirs.iter().map(|d| repo.join(d)).filter(|p| p.exists()).collect();
        stack.push(repo.join("README.md"));
        while let Some(p) = stack.pop() {
            let rel = p.strip_prefix(&repo).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                if skip.iter().any(|s| rel == *s || rel.ends_with(&format!("/{s}"))) {
                    continue;
                }
                for e in std::fs::read_dir(&p).unwrap() {
                    stack.push(e.unwrap().path());
                }
                continue;
            }
            if !p.extension().and_then(|x| x.to_str()).is_some_and(|x| exts.contains(&x)) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else { continue };
            scanned += 1;
            for (n, line) in text.lines().enumerate() {
                for h in hits_in(line) {
                    hits.push(format!("{rel}:{}: {h}", n + 1));
                }
            }
        }
        assert!(scanned > 500, "scanned only {scanned} files");
        assert!(hits.is_empty(), "the old spelling is gone (use join-key, join-keys, --join-key, TUNLION_JOIN_KEY):\n{}", hits.join("\n"));
    }

    #[test]
    fn an_empty_key_is_refused_rather_than_sent_as_a_join() {
        let err = clean("   \n".to_string()).unwrap_err().to_string();
        assert!(err.contains("empty"), "{err}");
    }
}
