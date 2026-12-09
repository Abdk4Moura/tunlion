//! The process table from libproc (macOS): every pid, its parent and process
//! group (`proc_pidinfo` with `PROC_PIDTBSDINFO`) and its session
//! (`getsid`). No environment is read; the recorded roots decide.

use super::Proc;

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
        // SAFETY: proc_bsdinfo is plain old data; all zeroes is a valid value.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: `info` is a proc_bsdinfo of `size` bytes.
        let r = unsafe {
            libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size)
        };
        if r != size {
            continue;
        }
        // SAFETY: getsid(2) only reads the process table.
        let session = unsafe { libc::getsid(pid) };
        out.push(Proc {
            pid,
            ppid: info.pbi_ppid as i32,
            pgrp: info.pbi_pgid as i32,
            session,
            marked: false,
        });
    }
    out
}
