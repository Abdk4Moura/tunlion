//! No blocking file IO on a runtime worker in the daemon's crates.
//!
//! A disk whose journal is behind (a CI runner's, a laptop's, a Raspberry
//! Pi's SD card) makes every file call wait, for hundreds of ms. A file call
//! in an `async fn` waits on a tokio worker, and every task that worker owes
//! waits with it: on a CI runner a spawn held a worker for 323 ms and a warm
//! exec took 471 ms. File work belongs on a blocking thread
//! (`spawn_blocking`, the store lane, the log writer) or in a module named
//! `blocking`.
//!
//! This scan finds the direct file calls (`std::fs`, `File::open`/`create`,
//! `OpenOptions`, `sync_all`/`sync_data`) in the body of every `async fn` of
//! the daemon's crates, outside a `spawn_blocking` closure, a module named
//! `blocking` and the tests. The files that held some when it was written
//! are listed with their count: the list only shrinks (a count that grows,
//! or a file that is not listed, fails; a count that fell must be lowered
//! here in the same change).

const SCOPES: &[&str] = &[
    "crates/filament-peerloop/src",
    "crates/filament-transport/src",
    "crates/tunlion-core/src",
    "cli/src",
];

/// Direct file calls that are still in an `async fn`, by file. Only shrinks.
const STILL_IN_ASYNC: &[(&str, usize)] = &[
    ("cli/src/mount.rs", 1),
    ("cli/src/mount_cmd.rs", 1),
    ("cli/src/platform/names_facts.rs", 3),
    ("cli/src/send_cmd.rs", 5),
    ("cli/src/status_cmd.rs", 2),
    ("cli/src/sync_cmd.rs", 1),
    ("cli/src/up_logs.rs", 2),
    ("cli/src/update_cmd.rs", 5),
    ("crates/filament-peerloop/src/access.rs", 3),
    ("crates/filament-peerloop/src/download_output.rs", 3),
    ("crates/filament-peerloop/src/mount/daemon.rs", 2),
    ("crates/filament-peerloop/src/recv.rs", 3),
    ("crates/filament-peerloop/src/recv/dispatch/code_stream.rs", 1),
    ("crates/filament-peerloop/src/recv/dispatch/handlers/control_files.rs", 4),
    ("crates/filament-peerloop/src/recv/files.rs", 3),
    ("crates/filament-peerloop/src/sync.rs", 1),
];

const NEEDLES: &[&str] = &[
    "fs::read(",
    "fs::read_to_string(",
    "fs::write(",
    "fs::metadata(",
    "fs::symlink_metadata(",
    "fs::rename(",
    "fs::remove_file(",
    "fs::remove_dir_all(",
    "fs::create_dir_all(",
    "fs::copy(",
    "fs::read_dir(",
    "fs::canonicalize(",
    "fs::File::",
    "fs::OpenOptions",
    "File::open(",
    "File::create(",
    "OpenOptions::new()",
    ".sync_all()",
    ".sync_data()",
];

fn is_test_path(rel: &str) -> bool {
    rel.ends_with("tests.rs") || rel.ends_with("_test.rs") || rel.contains("/tests/") || rel.contains("/test_")
}

fn is_blocking_module(rel: &str) -> bool {
    rel.ends_with("/blocking.rs") || rel.contains("/blocking/")
}

/// The end of the block that opens at `open` (the index of its `{`).
fn block_end(text: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    let mut i = open;
    while i < text.len() {
        match text[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    text.len()
}

/// `body` with every `spawn_blocking(...)` call cut out.
fn without_blocking_closures(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some(at) = rest.find("spawn_blocking(") {
        out.push_str(&rest[..at]);
        let after = &rest[at + "spawn_blocking".len()..];
        // Skip the parenthesised argument.
        let bytes = after.as_bytes();
        let mut depth = 0usize;
        let mut end = bytes.len();
        for (i, b) in bytes.iter().enumerate() {
            match b {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// Direct file calls in `body` (never `tokio::fs`).
fn count_calls(body: &str) -> usize {
    let mut n = 0;
    for needle in NEEDLES {
        let mut from = 0;
        while let Some(at) = body[from..].find(needle) {
            let pos = from + at;
            from = pos + needle.len();
            let before = &body[..pos];
            if before.ends_with("tokio::") || before.ends_with("tokio::fs::") || before.ends_with("std::fs::") && needle.starts_with("File::") {
                continue;
            }
            if needle.starts_with("fs::") {
                let prev = before.chars().last();
                if prev.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
            }
            n += 1;
        }
    }
    n
}

/// Direct file calls in the bodies of the `async fn`s of `text`.
fn calls_in_async_fns(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut n = 0;
    let mut from = 0;
    while let Some(at) = text[from..].find("async fn ") {
        let head = from + at;
        let Some(open_rel) = text[head..].find(['{', ';']) else { break };
        let open = head + open_rel;
        if bytes[open] == b';' {
            from = open + 1;
            continue;
        }
        let end = block_end(bytes, open);
        n += count_calls(&without_blocking_closures(&text[open..end]));
        from = end;
    }
    n
}

fn counts() -> std::collections::BTreeMap<String, usize> {
    tunlion_source_scan::workspace_sources(SCOPES)
        .into_iter()
        .filter(|(rel, _)| rel.ends_with(".rs") && !is_test_path(rel) && !is_blocking_module(rel))
        .map(|(rel, text)| (rel, calls_in_async_fns(&tunlion_source_scan::production(&text))))
        .filter(|(_, n)| *n > 0)
        .collect()
}

#[test]
fn no_new_blocking_file_io_in_an_async_fn_of_the_daemon() {
    let found = counts();
    let mut wrong = Vec::new();
    for (file, n) in &found {
        match STILL_IN_ASYNC.iter().find(|(f, _)| f == file) {
            None => wrong.push(format!("{file}: {n} blocking file call(s) in an async fn (none allowed)")),
            Some((_, allowed)) if n > allowed => {
                wrong.push(format!("{file}: {n} blocking file call(s) in async fns, {allowed} allowed"))
            }
            _ => {}
        }
    }
    for (file, allowed) in STILL_IN_ASYNC {
        let n = found.get(*file).copied().unwrap_or(0);
        if n < *allowed {
            wrong.push(format!("{file}: down to {n} from {allowed}: lower its entry (the list only shrinks)"));
        }
    }
    assert!(wrong.is_empty(), "blocking file IO on a runtime worker:\n{}", wrong.join("\n"));
}

/// The scan sees what it is for, and nothing it is not.
#[test]
fn the_blocking_io_scan_finds_a_file_call_in_an_async_fn_only() {
    let src = "async fn a() { let _ = std::fs::read(\"x\"); }\n\
               fn b() { let _ = std::fs::read(\"x\"); }\n\
               async fn c() { let _ = tokio::fs::read(\"x\").await; }\n\
               async fn d() { tokio::task::spawn_blocking(move || { let f = File::open(\"x\"); f.unwrap().sync_all() }).await; }\n\
               async fn e() { let f = File::create(\"x\").unwrap(); f.sync_data().unwrap(); }\n";
    assert_eq!(calls_in_async_fns(src), 3, "a's read, e's create and sync_data");
}
