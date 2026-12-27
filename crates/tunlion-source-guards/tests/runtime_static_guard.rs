//! A process-wide static that holds a runtime's objects (a channel end, a
//! `Notify`, a task handle, or a registry of them) keeps that runtime alive
//! for as long as it holds them: a channel keeps the wakers of the tasks
//! waiting on it, and a waker keeps its runtime's driver. The control writer
//! registry kept every simulated world's epoll and eventfd open (two files a
//! world, "Too many open files" after about 500). Each such static is listed
//! here with what ends its entries with the runtime they belong to; a new one
//! must say the same, and the control writer registry's entries stay owned by
//! their writer task (`WriterEntry`).

const SCOPES: &[&str] = &[
    "crates/filament-peerloop/src",
    "crates/filament-transport/src",
    "crates/filament-signal/src",
];
const RUNTIME_TYPES: &[&str] = &["tokio::sync", "Sender<", "Receiver<", "JoinHandle", "AbortHandle", "Notify", "Waiters", "ControlWriter", "Session>"];
/// (file, static, what ends what it holds).
const ALLOWED: &[(&str, &str, &str)] = &[
    ("crates/filament-peerloop/src/recv.rs", "CONTROL_WRITERS", "each entry is owned by its writer task (WriterEntry): removed when the task ends or its runtime drops it"),
    ("crates/filament-peerloop/src/l2/warm_send.rs", "S", "a warm send's route (Route::drop removes it); thread-local in a sim build"),
    ("crates/filament-peerloop/src/access_gate.rs", "W", "one watch sender for the process, no entries; receivers are held by the sessions"),
    ("crates/filament-peerloop/src/access_gate.rs", "WATCH_T", "per test thread"),
    ("crates/filament-peerloop/src/lockdown_remote.rs", "W", "a pending answer's sender, removed when answered, timed out or its link ends"),
    ("crates/filament-peerloop/src/daemon_ctl.rs", "WARM_PTY_BRIDGES", "a warm PTY bridge's end receiver, removed when the bridge records its end; it holds no task's waker once the tasks waiting on it are gone"),
    ("crates/filament-transport/src/live.rs", "CHANGED", "test and test-hooks builds only, one Notify, no entries"),
    ("crates/filament-peerloop/src/handoff.rs", "GATE_DROPPED", "test builds only, one Notify, no entries"),
    ("crates/filament-peerloop/src/access_store.rs", "BATCH_WRITER", "a std channel to the history-sync thread, no entries; it holds no runtime's waker"),
];

/// Each `static NAME: TYPE =` in `text`, the type joined across lines.
fn statics(text: &str) -> Vec<(usize, String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        let Some(at) = code.find("static ") else { continue };
        let rest = &code[at + 7..];
        let Some(colon) = rest.find(':') else { continue };
        let name = rest[..colon].trim().trim_start_matches("mut ").to_string();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
            continue;
        }
        let mut ty = rest[colon + 1..].to_string();
        let mut j = i;
        while !ty.contains('=') && j + 1 < lines.len() {
            j += 1;
            ty.push(' ');
            ty.push_str(lines[j].trim());
        }
        let ty = ty.split('=').next().unwrap_or_default().to_string();
        out.push((i + 1, name, ty));
    }
    out
}

fn hits_in(rel: &str, text: &str) -> Vec<String> {
    statics(text)
        .into_iter()
        .filter(|(_, _, ty)| RUNTIME_TYPES.iter().any(|t| ty.contains(t)))
        .filter(|(_, name, _)| !ALLOWED.iter().any(|(f, n, _)| *f == rel && n == name))
        .map(|(line, name, ty)| format!("{rel}:{line}: static {name}: {}", ty.trim()))
        .collect()
}

#[test]
fn a_static_holding_runtime_objects_says_how_its_entries_end() {
    let sources = tunlion_source_scan::workspace_sources(SCOPES);
    assert!(sources.len() > 100, "guard scanned only {} files", sources.len());
    let hits: Vec<String> = sources.iter().flat_map(|(rel, text)| hits_in(rel, text)).collect();
    assert!(hits.is_empty(), "a static holds a runtime's objects; list it with what ends them: {hits:#?}");
}

#[test]
fn the_control_writer_entries_belong_to_their_task() {
    let sources = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]);
    let recv = &sources.iter().find(|(rel, _)| rel.ends_with("filament-peerloop/src/recv.rs")).expect("recv.rs").1;
    let send = tunlion_source_scan::body_of(recv, "pub(crate) fn spawn_control_send(", "}");
    assert!(
        send.contains("WriterEntry { key, id }") && send.contains("let _entry = entry;"),
        "the writer task owns its registry entry:\n{send}"
    );
    assert!(recv.contains("impl Drop for WriterEntry"), "a writer's entry is removed when its task ends");
}

#[test]
fn the_guard_sees_a_registry_of_senders() {
    let src = "static PENDING: std::sync::OnceLock<\n    Mutex<HashMap<u64, tokio::sync::oneshot::Sender<u8>>>,\n> = std::sync::OnceLock::new();\n";
    assert_eq!(hits_in("crates/filament-peerloop/src/x.rs", src).len(), 1);
    let plain = "static COUNT: AtomicU64 = AtomicU64::new(0);\n";
    assert!(hits_in("crates/filament-peerloop/src/x.rs", plain).is_empty());
}
