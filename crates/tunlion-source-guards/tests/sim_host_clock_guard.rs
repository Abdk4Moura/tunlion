//! The loop budget judges a simulated daemon in sim time only. The one read
//! of a thread's CPU time that may reach a report is `loop_thread_cpu`, which
//! reads none on a simulated loop: a host's CPU time in a sim report (it put
//! `cpu_ms=7` in a run and `cpu_ms=8` in its replay) makes every loop-budget
//! finding fail bit-exact replay on a loaded host. Any other production call
//! of `thread_cpu()` would bring the host back into a sim trace.

const SCOPES: &[&str] = &["crates/filament-peerloop/src", "cli/src"];
const ALLOWED_FNS: &[&str] = &["fn loop_thread_cpu(", "fn thread_cpu("];

/// A call of `thread_cpu()` itself (not of `loop_thread_cpu()`, nor its
/// definition).
fn calls_thread_cpu(code: &str) -> bool {
    code.match_indices("thread_cpu()").any(|(at, _)| {
        let before = code[..at].chars().next_back();
        !before.is_some_and(|c| c == '_' || c.is_alphanumeric()) && !code[..at].ends_with("fn ")
    })
}

fn hits_in(rel: &str, text: &str) -> Vec<String> {
    let body = tunlion_source_scan::production_keeping_lines(text);
    let mut current_fn = "";
    let mut hits = Vec::new();
    for (i, line) in body.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        if code.contains("fn ") && code.contains('(') {
            current_fn = code;
        }
        if calls_thread_cpu(code) && !ALLOWED_FNS.iter().any(|f| current_fn.contains(f)) {
            hits.push(format!("{rel}:{}: {code}", i + 1));
        }
    }
    hits
}

#[test]
fn the_loop_budget_reads_thread_cpu_only_through_loop_thread_cpu() {
    let sources = tunlion_source_scan::workspace_sources(SCOPES);
    assert!(sources.len() > 100, "guard scanned only {} files", sources.len());
    let hits: Vec<String> = sources.iter().flat_map(|(rel, text)| hits_in(rel, text)).collect();
    assert!(hits.is_empty(), "read the loop thread's CPU time through loop_thread_cpu: {hits:#?}");
}

#[test]
fn the_guard_sees_a_direct_read() {
    let direct = "    pub fn enter(&mut self) {\n        self.open_cpu = thread_cpu().map(|c| c);\n    }\n";
    assert_eq!(hits_in("x.rs", direct).len(), 1);
    let through = "fn loop_thread_cpu() -> Option<Duration> {\n    thread_cpu()\n}\n";
    assert!(hits_in("x.rs", through).is_empty());
    let caller = "    pub fn enter(&mut self) {\n        self.open_cpu = loop_thread_cpu().map(|c| c);\n    }\n";
    assert!(hits_in("x.rs", caller).is_empty());
}
