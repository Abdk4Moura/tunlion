//! The process table from libproc (macOS): every pid, its parent and process
//! group (`proc_pidinfo` with `PROC_PIDTBSDINFO`) and its session
//! (`getsid`). No environment is read; the recorded roots decide.

use super::Proc;

/// A process's BSD info, or `None` when it cannot be read.
fn bsdinfo(pid: libc::c_int) -> Option<libc::proc_bsdinfo> {
    // SAFETY: proc_bsdinfo is plain old data; all zeroes is a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` is a proc_bsdinfo of `size` bytes.
    let r = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size)
    };
    (r == size).then_some(info)
}

fn started(info: &libc::proc_bsdinfo) -> u64 {
    info.pbi_start_tvsec.saturating_mul(1_000_000).saturating_add(info.pbi_start_tvusec)
}

/// The process's start time (microseconds since the epoch).
pub(super) fn start_time(pid: i32) -> Option<u64> {
    bsdinfo(pid).map(|i| started(&i))
}

pub(super) fn table() -> Vec<Proc> {
    // SAFETY: a null buffer asks only for the count.
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if n <= 0 {
        return Vec::new();
    }
    // Room for processes started since the count.
    let mut pids: Vec<libc::c_int> = vec![0; n as usize + 64];
    let bytes = (pids.len() * std::mem::size_of::<libc::c_int>()) as libc::c_int;
    // SAFETY: the buffer holds `bytes` bytes of c_int.
    let got = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
    if got <= 0 {
        return Vec::new();
    }
    pids.truncate(got as usize);
    let mut out = Vec::new();
    for pid in pids.into_iter().filter(|&p| p > 0) {
        let Some(info) = bsdinfo(pid) else { continue };
        // SAFETY: getsid(2) only reads the process table.
        let session = unsafe { libc::getsid(pid) };
        out.push(Proc {
            pid,
            ppid: info.pbi_ppid as i32,
            pgrp: info.pbi_pgid as i32,
            session,
            start: started(&info),
            marked: false,
        });
    }
    out
}
