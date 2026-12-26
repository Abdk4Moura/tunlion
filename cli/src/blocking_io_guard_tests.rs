//! No blocking file IO on a runtime worker in the daemon.
//!
//! A disk whose journal is behind (a CI runner's, a laptop's, a Raspberry
//! Pi's SD card) makes every file call wait, for hundreds of ms. A file call
//! in an `async fn` waits on a tokio worker, and every task that worker owes
//! waits with it: on a CI runner a spawn held a worker for 323 ms and a warm
//! exec took 471 ms. File work belongs on a blocking thread
//! (`spawn_blocking`, `sim_rt::run_io` and `run_blocking`, the store lane,
//! the log writer), and the daemon's state files are read once and held
//! (`filament_peerloop::state_watch`), never re-read per question.
//!
//! The rules, over every source file of the daemon's crates:
//!
//! 1. No direct file call in the body of an `async fn`, outside a blocking
//!    closure: `std::fs`, `File::open`/`create`, `OpenOptions`, a `sync_all`
//!    or `sync_data` that is not awaited, and `Path::exists`, `is_dir`,
//!    `is_file` (a file type's or metadata's own `is_file`/`is_dir` is not
//!    IO). No exceptions for the daemon.
//! 2. No call from an `async fn` to a helper marked blocking (its name ends
//!    in `_blocking`, or it lives in a module named `blocking`), outside a
//!    blocking closure.
//! 3. A sync fn that makes a direct file call is marked blocking. The files
//!    that held unmarked ones when the rule was written are listed with
//!    their count; the list only shrinks (a count that grows, or a file not
//!    listed, fails; a count that fell is lowered here in the same change).
//!
//! Exempt by rule: the CLI's one-shot commands, which run their own runtime
//! in their own process, where a blocking call stalls only that command. A
//! command is its entry point: the CLI's `async_main`, every async fn whose
//! name ends in `_cmd` except `up_cmd` (that process becomes the daemon),
//! and every async fn called only from those (found by name, to a fixed
//! point). An async fn the daemon calls anywhere is not exempt, whatever
//! its name or module.

const SCOPES: &[&str] = &[
    "crates/filament-peerloop/src",
    "crates/filament-transport/src",
    "crates/tunlion-core/src",
    "cli/src",
];

/// Rule 3: sync fns with a direct file call and no blocking mark, by file.
/// Only shrinks.
const UNMARKED_SYNC_IO: &[(&str, usize)] = &[
    ("cli/src/access_book.rs", 1),
    ("cli/src/access_ui.rs", 1),
    ("cli/src/authkey.rs", 1),
    ("cli/src/codeentry.rs", 1),
    ("cli/src/crypto_atoms.rs", 1),
    ("cli/src/daemon_stop.rs", 4),
    ("cli/src/daemon_version.rs", 7),
    ("cli/src/demo.rs", 1),
    ("cli/src/diag.rs", 3),
    ("cli/src/doctor.rs", 1),
    ("cli/src/enrollment.rs", 1),
    ("cli/src/exec_recv.rs", 4),
    ("cli/src/expose.rs", 2),
    ("cli/src/file_io.rs", 5),
    ("cli/src/first_screen.rs", 2),
    ("cli/src/identity_flow.rs", 4),
    ("cli/src/identity_role.rs", 1),
    ("cli/src/l2_policy.rs", 1),
    ("cli/src/l2/proxy.rs", 1),
    ("cli/src/l3_state.rs", 1),
    ("cli/src/lan_doctor.rs", 1),
    ("cli/src/lan_pair.rs", 2),
    ("cli/src/main.rs", 3),
    ("cli/src/mount.rs", 8),
    ("cli/src/mount_winfsp.rs", 1),
    ("cli/src/owner_proof.rs", 6),
    ("cli/src/phone_ask.rs", 2),
    ("cli/src/platform/control.rs", 2),
    ("cli/src/platform/fido.rs", 5),
    ("cli/src/platform/fs_at.rs", 2),
    ("cli/src/platform/install_service.rs", 2),
    ("cli/src/platform/install_source.rs", 2),
    ("cli/src/platform/interrupts.rs", 1),
    ("cli/src/platform/locks.rs", 5),
    ("cli/src/platform/mod.rs", 21),
    ("cli/src/platform/process.rs", 6),
    ("cli/src/platform/service.rs", 6),
    ("cli/src/platform/touchid.rs", 1),
    ("cli/src/platform/utun_helper.rs", 6),
    ("cli/src/platform/win_pty.rs", 2),
    ("cli/src/proxy_state.rs", 1),
    ("cli/src/recv_files.rs", 2),
    ("cli/src/runtime_support.rs", 1),
    ("cli/src/send_cmd/spool.rs", 3),
    ("cli/src/settings.rs", 6),
    ("cli/src/shell_support.rs", 2),
    ("cli/src/skill.rs", 5),
    ("cli/src/sshkeys.rs", 6),
    ("cli/src/state_files.rs", 3),
    ("cli/src/subnet_forward.rs", 1),
    ("cli/src/touchid.rs", 1),
    ("cli/src/ui.rs", 1),
    ("cli/src/up_logs.rs", 1),
    ("cli/src/wg.rs", 1),
    ("crates/filament-peerloop/src/access_gate.rs", 9),
    ("crates/filament-peerloop/src/access.rs", 1),
    ("crates/filament-peerloop/src/access_store.rs", 19),
    ("crates/filament-peerloop/src/fs_at.rs", 4),
    ("crates/filament-peerloop/src/host.rs", 3),
    ("crates/filament-peerloop/src/l3/mod.rs", 2),
    ("crates/filament-peerloop/src/l3/names_svc.rs", 5),
    ("crates/filament-peerloop/src/l3/tun/label_record.rs", 1),
    ("crates/filament-peerloop/src/l3/tun/linux.rs", 2),
    ("crates/filament-peerloop/src/l3/tun/utun_helper.rs", 2),
    ("crates/filament-peerloop/src/l3/tun/windows.rs", 1),
    ("crates/filament-peerloop/src/mount/mod.rs", 1),
    ("crates/filament-peerloop/src/mount_proto.rs", 9),
    ("crates/filament-peerloop/src/mount/store.rs", 2),
    ("crates/filament-peerloop/src/own_enrol.rs", 2),
    ("crates/filament-peerloop/src/owner_ask/book.rs", 2),
    ("crates/filament-peerloop/src/owner_ask/link.rs", 1),
    ("crates/filament-peerloop/src/owner_authority.rs", 3),
    ("crates/filament-peerloop/src/recv/dispatch/fleet_link.rs", 1),
    ("crates/filament-peerloop/src/recv/files.rs", 1),
    ("crates/filament-peerloop/src/recv/loop_budget.rs", 1),
    ("crates/filament-peerloop/src/recv.rs", 10),
    ("crates/filament-peerloop/src/recv/store/invitations.rs", 3),
    ("crates/filament-peerloop/src/recv/store/loop_facts.rs", 3),
    ("crates/filament-peerloop/src/recv/store/records.rs", 1),
    ("crates/filament-peerloop/src/recv/store.rs", 18),
    ("crates/filament-peerloop/src/recv/transfer_truth.rs", 2),
    ("crates/filament-peerloop/src/removal.rs", 1),
    ("crates/filament-peerloop/src/secret.rs", 1),
    ("crates/filament-peerloop/src/send/engine.rs", 1),
    ("crates/filament-peerloop/src/send/source.rs", 2),
    ("crates/filament-peerloop/src/served_procs/linux.rs", 2),
    ("crates/filament-peerloop/src/shell/exec_server.rs", 2),
    ("crates/filament-peerloop/src/shell/user_env.rs", 2),
    ("crates/filament-peerloop/src/sim/corpus.rs", 4),
    ("crates/filament-peerloop/src/sim/world.rs", 4),
    ("crates/filament-peerloop/src/state_watch.rs", 1),
    ("crates/filament-peerloop/src/sync.rs", 4),
    ("crates/filament-transport/src/direct.rs", 1),
    ("crates/filament-transport/src/lan.rs", 5),
    ("crates/filament-transport/src/live.rs", 1),
    ("crates/filament-transport/src/net/resolve.rs", 2),
    ("crates/tunlion-core/src/access_rules.rs", 1),
    ("crates/tunlion-core/src/bin/join-invitation.rs", 1),
    ("crates/tunlion-core/src/bin/join-key.rs", 1),
    ("crates/tunlion-core/src/bin/send-code.rs", 1),
    ("crates/tunlion-core/src/engine_log.rs", 2),
    ("crates/tunlion-core/src/host.rs", 3),
    ("crates/tunlion-core/src/join_codes.rs", 2),
    ("crates/tunlion-core/src/lib.rs", 1),
    ("crates/tunlion-core/src/owner_key.rs", 1),
];

const CALL_NEEDLES: &[&str] = &[
    "fs::read(",
    "fs::read_to_string(",
    "fs::write(",
    "fs::metadata(",
    "fs::symlink_metadata(",
    "fs::rename(",
    "fs::remove_file(",
    "fs::remove_dir(",
    "fs::remove_dir_all(",
    "fs::create_dir(",
    "fs::create_dir_all(",
    "fs::copy(",
    "fs::read_dir(",
    "fs::read_link(",
    "fs::canonicalize(",
    "fs::File::",
    "fs::OpenOptions",
    "File::open(",
    "File::create(",
    "OpenOptions::new()",
];

const SYNC_NEEDLES: &[&str] = &[".sync_all()", ".sync_data()"];
const PATH_NEEDLES: &[&str] = &[".exists()", ".try_exists()", ".is_dir()", ".is_file()", ".is_symlink()"];

/// Calls whose closure runs on a blocking thread.
const BLOCKING_CALLS: &[&str] = &["spawn_blocking(", "run_blocking(", "run_io(", "block_in_place("];

fn is_test_path(rel: &str) -> bool {
    rel.ends_with("tests.rs") || rel.ends_with("_test.rs") || rel.contains("/tests/") || rel.contains("/test_")
}

fn is_blocking_module(rel: &str) -> bool {
    rel.ends_with("/blocking.rs") || rel.contains("/blocking/")
}

fn is_cli_command(rel: &str) -> bool {
    rel.starts_with("cli/src/") && rel.ends_with("_cmd.rs") && !rel["cli/src/".len()..].contains('/')
}

/// The end of the block that opens at `open` (the index of its `{`).
fn block_end(text: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    for (i, b) in text.iter().enumerate().skip(open) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    text.len()
}

/// `body` with the argument of every blocking call cut out.
fn without_blocking_closures(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let next = BLOCKING_CALLS.iter().filter_map(|c| rest.find(c).map(|at| (at, c.len()))).min();
        let Some((at, len)) = next else { break };
        out.push_str(&rest[..at]);
        let after = &rest[at + len - 1..];
        let mut depth = 0usize;
        let mut end = after.len();
        for (i, b) in after.bytes().enumerate() {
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

fn ident_before(before: &str) -> &str {
    let start = before.rfind(|c: char| !(c.is_alphanumeric() || c == '_' || c == '(' || c == ')')).map_or(0, |i| i + 1);
    &before[start..]
}

/// Direct file calls in `body` (never `tokio::fs`, never an awaited sync).
fn count_calls(body: &str) -> usize {
    let mut n = 0;
    let each = |needle: &str, f: &mut dyn FnMut(&str, &str)| {
        let mut from = 0;
        while let Some(at) = body[from..].find(needle) {
            let pos = from + at;
            from = pos + needle.len();
            f(&body[..pos], &body[pos + needle.len()..]);
        }
    };
    for needle in CALL_NEEDLES {
        each(needle, &mut |before, _| {
            if before.ends_with("tokio::") || before.ends_with("tokio::fs::") || before.ends_with("async_fs::") {
                return;
            }
            if needle.starts_with("fs::") && before.chars().last().is_some_and(|c| c.is_alphanumeric() || c == '_') {
                return;
            }
            // `unix::fs::OpenOptionsExt` and the like: a path, not `std::fs`.
            if needle.starts_with("fs::") && before.ends_with("::") && !before.ends_with("std::") {
                return;
            }
            if needle.starts_with("File::") && (before.ends_with("tokio::fs::") || before.ends_with("std::fs::")) {
                return; // counted as fs::File:: already, or async
            }
            n += 1;
        });
    }
    for needle in SYNC_NEEDLES {
        each(needle, &mut |_, after| {
            if !after.trim_start().starts_with(".await") {
                n += 1;
            }
        });
    }
    for needle in PATH_NEEDLES {
        each(needle, &mut |before, _| {
            // A file type's or metadata's own answer reads nothing.
            let recv = ident_before(before);
            if recv.ends_with("file_type()") || recv.contains("meta") || recv == "ft" || recv.ends_with("metadata()") {
                return;
            }
            n += 1;
        });
    }
    n
}

/// Calls to a marked blocking helper in `body`.
fn blocking_helper_calls(body: &str) -> usize {
    let mut n = 0;
    let mut from = 0;
    while let Some(at) = body[from..].find("_blocking(") {
        let pos = from + at;
        from = pos + 1;
        let name = ident_before(&body[..pos]);
        let name = name.trim_start_matches(|c: char| c == '(' || c == ')');
        if !name.is_empty() && !BLOCKING_CALLS.iter().any(|c| c.starts_with(&format!("{name}_blocking"))) && !["spawn", "run"].contains(&name) {
            n += 1;
        }
    }
    n
}

struct FnBody<'a> {
    is_async: bool,
    name: &'a str,
    body: &'a str,
}

fn fns(text: &str) -> Vec<FnBody<'_>> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find("fn ") {
        let head = from + at;
        from = head + 3;
        if head > 0 && (bytes[head - 1].is_ascii_alphanumeric() || bytes[head - 1] == b'_') {
            continue;
        }
        let name_end = text[head + 3..].find(|c: char| !(c.is_alphanumeric() || c == '_')).map_or(text.len(), |i| head + 3 + i);
        let name = &text[head + 3..name_end];
        if name.is_empty() {
            continue;
        }
        let Some(open_rel) = text[name_end..].find(['{', ';']) else { break };
        let open = name_end + open_rel;
        if bytes[open] == b';' {
            continue;
        }
        let end = block_end(bytes, open);
        let line_start = text[..head].rfind('\n').map_or(0, |i| i + 1);
        let is_async = text[line_start..head].contains("async ");
        out.push(FnBody { is_async, name, body: &text[open..end] });
        // Nested fns are scanned as part of their parent's body only.
        from = end;
    }
    out
}

/// The names `body` calls: every identifier followed by `(`.
fn called_names(body: &str) -> std::collections::HashSet<&str> {
    let bytes = body.as_bytes();
    let mut out = std::collections::HashSet::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if bytes.get(i) == Some(&b'(') && !body[..start].ends_with("fn ") {
                out.insert(&body[start..i]);
            }
        } else {
            i += 1;
        }
    }
    out
}

/// The CLI's command entry points and the async fns only they call, by name.
/// A fn any non-command fn calls is not a command fn, whatever its name.
fn command_fns(all: &[(String, bool, String, String)]) -> std::collections::BTreeSet<String> {
    use std::collections::{BTreeSet, HashMap};
    let mut defined: HashMap<&str, usize> = HashMap::new();
    for (_, _, name, _) in all {
        *defined.entry(name.as_str()).or_default() += 1;
    }
    // callee -> the fns that call it
    let mut callers: HashMap<&str, Vec<&str>> = HashMap::new();
    for (_, _, name, body) in all {
        for callee in called_names(body) {
            if callee != name.as_str() {
                callers.entry(callee).or_default().push(name.as_str());
            }
        }
    }
    let cli_async = |n: &str| all.iter().any(|(rel, a, name, _)| *a && name == n && rel.starts_with("cli/src/"));
    let entry = |n: &str| n == "async_main" || (n.ends_with("_cmd") && n != "up_cmd");
    // The process entry (`main`, `main_inner`) runs `async_main` in a
    // command process; it is where every command fn is called from.
    let mut exempt: BTreeSet<String> = all
        .iter()
        .filter(|(rel, a, name, _)| *a && rel.starts_with("cli/src/") && entry(name))
        .map(|(_, _, n, _)| n.clone())
        .chain(["main".to_string(), "main_inner".to_string()])
        .collect();
    // Grow: an async CLI fn defined once and called only by command fns.
    loop {
        let mut grew = false;
        for (rel, a, name, _) in all {
            if !*a || !rel.starts_with("cli/src/") || exempt.contains(name) || name == "up_cmd" || defined[name.as_str()] != 1 {
                continue;
            }
            let by = callers.get(name.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            if !by.is_empty() && by.iter().all(|c| exempt.contains(*c)) {
                exempt.insert(name.clone());
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    // Shrink: a command fn some daemon fn calls runs in the daemon.
    loop {
        let before = exempt.len();
        let keep: BTreeSet<String> = exempt
            .iter()
            .filter(|n| {
                // The process entry is where a command starts, whatever else
                // shares its name.
                if n.as_str() == "main" || n.as_str() == "main_inner" {
                    return true;
                }
                let by = callers.get(n.as_str()).map(Vec::as_slice).unwrap_or(&[]);
                let outside: Vec<&&str> = by.iter().filter(|c| !exempt.contains(**c)).collect();
                if !outside.is_empty() && std::env::var_os("TUNLION_GUARD_DEBUG").is_some() {
                    eprintln!("not a command fn: {n}, called by {outside:?}");
                }
                outside.is_empty()
            })
            .cloned()
            .collect();
        exempt = keep;
        if exempt.len() == before {
            return exempt.into_iter().filter(|n| cli_async(n)).collect();
        }
    }
}

#[derive(Default)]
struct Found {
    async_io: std::collections::BTreeMap<String, usize>,
    async_blocking_calls: std::collections::BTreeMap<String, usize>,
    unmarked_sync_io: std::collections::BTreeMap<String, usize>,
}

fn scan() -> Found {
    let mut found = Found::default();
    let mut all: Vec<(String, bool, String, String)> = Vec::new();
    let test_only = test_only_modules();
    for (rel, text) in tunlion_source_scan::workspace_sources(SCOPES) {
        if !rel.ends_with(".rs") || is_test_path(&rel) || test_only.contains(&rel) {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        for f in fns(&prod) {
            all.push((rel.clone(), f.is_async, f.name.to_string(), f.body.to_string()));
        }
    }
    let commands = command_fns(&all);
    for (rel, is_async, name, body) in &all {
        if is_blocking_module(rel) || is_cli_command(rel) {
            continue;
        }
        let f = FnBody { is_async: *is_async, name, body };
        {
            let cut = without_blocking_closures(f.body);
            if f.is_async && commands.contains(f.name) {
                // A one-shot command's own process (rule above).
            } else if f.is_async {
                let io = count_calls(&cut);
                if io > 0 {
                    *found.async_io.entry(rel.clone()).or_default() += io;
                }
                let calls = blocking_helper_calls(&cut);
                if calls > 0 {
                    *found.async_blocking_calls.entry(rel.clone()).or_default() += calls;
                }
            } else if !f.name.ends_with("_blocking") && count_calls(f.body) > 0 {
                *found.unmarked_sync_io.entry(rel.clone()).or_default() += 1;
            }
        }
    }
    found
}

/// Files a `#[cfg(test)]` module brings in by `#[path]`: tests, wherever
/// they are named.
fn test_only_modules() -> Vec<String> {
    let mut out = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(SCOPES) {
        let dir = rel.rsplit_once('/').map_or("", |(d, _)| d).to_string();
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let Some(rest) = line.trim().strip_prefix("#[path = \"") else { continue };
            let Some(file) = rest.split('"').next() else { continue };
            let near = lines[i.saturating_sub(3)..i].iter().any(|l| l.contains("#[cfg(test)]") || l.contains("#[cfg(all(test"));
            if near {
                out.push(format!("{dir}/{file}"));
            }
        }
    }
    out
}

#[test]
fn no_blocking_file_io_on_a_runtime_worker_of_the_daemon() {
    let found = scan();
    let mut wrong = Vec::new();
    for (file, n) in &found.async_io {
        wrong.push(format!("{file}: {n} direct file call(s) in an async fn"));
    }
    for (file, n) in &found.async_blocking_calls {
        wrong.push(format!("{file}: {n} call(s) of a blocking helper from an async fn"));
    }
    for (file, n) in &found.unmarked_sync_io {
        match UNMARKED_SYNC_IO.iter().find(|(f, _)| f == file) {
            None => wrong.push(format!("{file}: {n} sync fn(s) with file IO not marked blocking (none allowed)")),
            Some((_, allowed)) if n > allowed => {
                wrong.push(format!("{file}: {n} sync fn(s) with file IO not marked blocking, {allowed} allowed"))
            }
            _ => {}
        }
    }
    for (file, allowed) in UNMARKED_SYNC_IO {
        let n = found.unmarked_sync_io.get(*file).copied().unwrap_or(0);
        if n < *allowed {
            wrong.push(format!("{file}: unmarked sync IO fns down to {n} from {allowed}: lower its entry (the list only shrinks)"));
        }
    }
    assert!(wrong.is_empty(), "blocking file IO on a runtime worker:\n{}", wrong.join("\n"));
}

/// The scan sees what it is for, and nothing it is not.
#[test]
fn the_blocking_io_scan_finds_file_calls_and_blocking_helpers_in_async_fns_only() {
    let src = "async fn a() { let _ = std::fs::read(\"x\"); }\n\
               fn b() { let _ = std::fs::read(\"x\"); }\n\
               fn c_blocking() { let _ = std::fs::read(\"x\"); }\n\
               async fn d() { let _ = tokio::fs::read(\"x\").await; f.sync_all().await; }\n\
               async fn e() { crate::sim_rt::run_io(move || std::fs::read(\"x\")).await; tokio::task::spawn_blocking(move || c_blocking()).await; }\n\
               async fn g() { if path.exists() && meta.is_file() && entry.file_type().is_dir() { c_blocking(); } }\n";
    let parsed = fns(src);
    let io: Vec<usize> = parsed.iter().map(|f| count_calls(&without_blocking_closures(f.body))).collect();
    let helpers: Vec<usize> = parsed.iter().map(|f| blocking_helper_calls(&without_blocking_closures(f.body))).collect();
    assert_eq!(io, vec![1, 1, 1, 0, 0, 1], "a's read; b and c are sync; d awaits; e is in blocking closures; g's exists");
    assert_eq!(helpers, vec![0, 0, 0, 0, 0, 1], "g calls a blocking helper from an async fn");
}
