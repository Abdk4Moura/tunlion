//! The process table from `/proc` (Linux), with each process's start time and
//! the served-session marker it started with.

use super::{environ_marked_by, parse_stat, Proc};

/// `marker`: the served-session marker value to look for in each
/// process's start environment; `None` reads no environment.
pub(super) fn table(marker: Option<&str>) -> Vec<Proc> {
    let Ok(dir) = std::fs::read_dir("/proc") else { return Vec::new() };
    let mut out = Vec::new();
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
        let Some((ppid, pgrp, session, start)) = parse_stat(&stat) else { continue };
        let marked = marker.is_some_and(|m| std::fs::read(format!("/proc/{pid}/environ")).is_ok_and(|env| environ_marked_by(&env, m)));
        out.push(Proc { pid, ppid, pgrp, session, start, marked });
    }
    out
}

/// The process's start time (clock ticks since boot).
pub(super) fn start_time(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_stat(&stat).map(|(_, _, _, start)| start)
}
