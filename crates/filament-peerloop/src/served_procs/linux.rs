//! The process table from `/proc` (Linux), with the served-session marker
//! each process started with.

use super::{environ_marked, parse_stat, Proc};

pub(super) fn table() -> Vec<Proc> {
    let Ok(dir) = std::fs::read_dir("/proc") else { return Vec::new() };
    let mut out = Vec::new();
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
        let Some((ppid, pgrp, session)) = parse_stat(&stat) else { continue };
        let marked = std::fs::read(format!("/proc/{pid}/environ")).is_ok_and(|env| environ_marked(&env));
        out.push(Proc { pid, ppid, pgrp, session, marked });
    }
    out
}
