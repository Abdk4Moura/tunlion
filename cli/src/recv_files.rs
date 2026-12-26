//! Receive-side file mechanics: the CLI half.
//!
//! The host-free leaves moved to `filament-peerloop::recv` (issue #465-style
//! extraction, receive slice): the name-collision rule, the whole-file digest,
//! the `PartMeta` sidecar, the resumable-partial lifecycle, the storage-failure
//! vocabulary, the `StdoutSink`/`IncomingFile` state, the whole-file verify and
//! the confinement-safe `.part` open. This file re-exports them so every
//! `crate::recv_files::…` call site keeps resolving, and keeps only what is
//! genuinely the CLI's:
//!
//!   * the inbox helpers (`inbox_problem`, `inbox_to_check`, `daemon_inbox_marker`):
//!     they read the machine's config, the pidfile and the filesystem layout.
//!
//! The engine's refusal sentences and partial table are re-exported, not
//! copied (`tests/cli_integration/one_engine_copy.rs`).
//!
//! Nothing here re-implements a moved mechanism: the library owns the single
//! implementation and the CLI calls it.
#![allow(unused_imports)]

use crate::protocol;
use crate::settings;
use crate::ui;
use crate::{chrono_now, human, up_log};
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

// The moved receive leaves. Re-exported so `crate::recv_files::…` (and the
// crate-root re-exports in `main.rs`) keep resolving to the ONE implementation
// in the peer-loop crate.
pub(crate) use filament_peerloop::recv::{
    IncomingFile, PARTIAL_TTL_SECS, PartMeta, Partial, RecvReport, StdoutSink, WriteFailure,
    age_words, discard_partial, expire_partials, full_hash, numbered_name, partials_json,
    resumable_partials, stdout_put, unique_path, verify_incoming,
};
// The confined `.part` open needs the beneath-root primitive the library's
// `mount-server` feature owns; the CLI always enables it on its
// filament-peerloop dependency (cli/Cargo.toml), so this is unconditional.
pub(crate) use filament_peerloop::recv::{safe_create_part, safe_resume_part};
// The engine's refusal sentences and partial table: the daemon runs these; `status`
// and the tests read the same ones.
pub(crate) use filament_peerloop::recv::files::{inbox_refusal, partial_status_lines, storage_refusal};

/// Free space under which `inbox_problem` calls the inbox's disk full.
const INBOX_FULL_BELOW: u64 = 1024 * 1024;

/// What `status` and `doctor` say about an inbox, when something is wrong with
/// it: missing, not a directory, or on a full disk. `None` otherwise.
pub(crate) fn inbox_problem(dir: &Path) -> Option<String> {
    match std::fs::metadata(dir) {
        // A full disk refuses every file as surely as a missing inbox: say it
        // here too (it was not flagged at 100%).
        Ok(m) if m.is_dir() => crate::platform::free_space(dir)
            .filter(|free| *free < INBOX_FULL_BELOW)
            .map(|free| {
                format!(
                    "the disk holding inbox {} is full ({} free): files sent here are refused until space is freed",
                    dir.display(),
                    human(free)
                )
            }),
        Ok(_) => Some(format!(
            "inbox {} is not a directory: files sent here are refused until it is",
            dir.display()
        )),
        Err(_) => Some(format!(
            "inbox {} is missing: the daemon recreates it when the next file arrives (or create it: mkdir -p {})",
            dir.display(),
            dir.display()
        )),
    }
}

/// Where the running daemon keeps its inbox, beside its pidfile: `status` and
/// `doctor` check that directory, which `up --dir` may have set.
pub(crate) fn daemon_inbox_marker() -> PathBuf {
    crate::pidfile().with_file_name("up.inbox")
}

/// The inbox to check: the running daemon's, else the configured one.
pub(crate) fn inbox_to_check(daemon_running: bool) -> PathBuf {
    daemon_running
        .then(|| std::fs::read_to_string(daemon_inbox_marker()).ok())
        .flatten()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| crate::drop_dir(None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("filament-test-partmode-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A fresh `.part` is owner-only from the create itself: the bytes of a
    /// download in progress are not readable by other accounts. Exercises the
    /// re-exported library implementation through the CLI's own name.
    #[tokio::test]
    async fn fresh_part_is_owner_only() {
        let d = mode_dir("fresh");
        let p = d.join("data.bin.part");
        drop(super::safe_create_part(&p).await.unwrap());
        if let Some(m) = crate::platform::file_mode(&p) {
            assert_eq!(m & 0o777, 0o600, "a fresh .part must be 0600, got {m:o}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Resuming a partial an older build left group/world readable tightens it.
    #[tokio::test]
    async fn resumed_part_is_tightened_to_owner_only() {
        let d = mode_dir("resume");
        let p = d.join("data.bin.part");
        let f = std::fs::File::create(&p).unwrap();
        crate::platform::fs_at::set_mode_via_handle(&f, 0o666).unwrap();
        drop(f);
        drop(super::safe_resume_part(&p).await.unwrap());
        if let Some(m) = crate::platform::file_mode(&p) {
            assert_eq!(m & 0o777, 0o600, "a resumed .part must be 0600, got {m:o}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The inbox deleted under a running daemon: the next offer recreates it
    /// (status and doctor say it is missing until then); one that cannot be
    /// recreated is a typed refusal naming the inbox, not a bare ENOENT.
    #[test]
    fn a_deleted_inbox_is_recreated_or_refused_by_name() {
        let base = std::env::temp_dir().join(format!("tunlion-inbox-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let inbox = base.join("Tunlion");
        assert!(super::inbox_problem(&inbox).unwrap().contains("is missing"));
        assert!(filament_peerloop::recv::files::ensure_inbox(&crate::host_impl::CliHost, &inbox).unwrap(), "recreated");
        assert!(inbox.is_dir());
        assert_eq!(super::inbox_problem(&inbox), None);
        assert!(!filament_peerloop::recv::files::ensure_inbox(&crate::host_impl::CliHost, &inbox).unwrap(), "already there: nothing to do");
        // A file where the inbox should be cannot be turned into one.
        let blocked = base.join("blocked");
        std::fs::write(&blocked, b"x").unwrap();
        assert!(super::inbox_problem(&blocked).unwrap().contains("not a directory"));
        let e = filament_peerloop::recv::files::ensure_inbox(&crate::host_impl::CliHost, &blocked).unwrap_err();
        let (token, msg) = super::inbox_refusal(&blocked, "notes.txt", &e);
        assert_eq!(token, "inbox_missing");
        assert!(msg.contains(&blocked.display().to_string()) && msg.contains("notes.txt"), "{msg}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `status` renders the library's partial listing: the TTL header, each
    /// interrupted transfer by name, its size, and an age word. This restores
    /// the CLI-rendering assertions that travelled out of the old partial test
    /// when its data half moved to peerloop::recv.
    #[test]
    fn partial_status_lines_render_the_library_listing() {
        let d = mode_dir("partial-lines");
        assert!(
            super::partial_status_lines(&d).is_empty(),
            "no partials, no lines"
        );

        let old = d.join("old.bin.part");
        std::fs::write(&old, vec![0u8; 4096]).unwrap();
        std::fs::write(d.join("old.bin.part.meta"), b"{}").unwrap();
        std::fs::write(d.join("new.bin.part"), vec![0u8; 10]).unwrap();
        std::fs::write(d.join("new.bin.part.meta"), b"{}").unwrap();
        // A received file that merely ends in `.part` has no meta and is not ours.
        std::fs::write(d.join("notes.part"), b"a file the user received").unwrap();

        // Age the old partial past two days so the rendered age word is stable.
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(
                std::time::SystemTime::now()
                    - std::time::Duration::from_secs(2 * 86_400 + 60),
            )
            .unwrap();

        let lines = super::partial_status_lines(&d);
        assert!(lines[0].contains("removed after 7 days"), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("old.bin")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("new.bin")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("notes.part")), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains("4.0 KiB")),
            "size is rendered: {lines:?}"
        );
        let old_line = lines.iter().find(|l| l.contains("old.bin")).unwrap();
        assert!(old_line.contains("2d old"), "{old_line}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The CLI adapter expires through the library and keeps fresh partials:
    /// the side effect startup relies on. The library's expiry rules keep
    /// their own peerloop tests; this one proves the host adapter + its line.
    #[test]
    fn expire_partials_and_say_removes_only_expired_partials() {
        let d = mode_dir("expire-say");
        let old = d.join("old.bin.part");
        std::fs::write(&old, vec![0u8; 64]).unwrap();
        std::fs::write(d.join("old.bin.part.meta"), b"{}").unwrap();
        std::fs::write(d.join("new.bin.part"), vec![0u8; 8]).unwrap();
        std::fs::write(d.join("new.bin.part.meta"), b"{}").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(
                std::time::SystemTime::now()
                    - std::time::Duration::from_secs(PARTIAL_TTL_SECS + 60),
            )
            .unwrap();

        filament_peerloop::recv::files::expire_partials_and_say(&d, &crate::host_impl::CliLog);

        assert!(!old.exists(), "the expired .part is removed");
        assert!(
            !d.join("old.bin.part.meta").exists(),
            "its sidecar is removed"
        );
        assert!(d.join("new.bin.part").exists(), "a fresh .part is kept");
        assert!(
            d.join("new.bin.part.meta").exists(),
            "its sidecar is kept"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `age_words` moved to the library; this proves the CLI re-export resolves
    /// and still renders the boundaries the partial table uses.
    #[test]
    fn age_words_renders_through_the_cli_re_export() {
        assert_eq!(super::age_words(59), "0m");
        assert_eq!(super::age_words(60), "1m");
        assert_eq!(super::age_words(3_599), "59m");
        assert_eq!(super::age_words(3_600), "1h");
        assert_eq!(super::age_words(86_399), "23h");
        assert_eq!(super::age_words(86_400), "1d");
    }
}
