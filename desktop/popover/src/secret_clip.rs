//! Copying a secret (a join key just made) to the clipboard, so that it is
//! not kept: marked for clipboard managers and the OS's history to skip, and
//! cleared after a minute if the clipboard still holds it.
//!
//! - macOS: NSPasteboard with the string plus `org.nspasteboard.ConcealedType`
//!   and `org.nspasteboard.TransientType` (the nspasteboard.org markers
//!   clipboard managers honour).
//! - Windows: CF_UNICODETEXT plus `ExcludeClipboardContentFromMonitorProcessing`,
//!   `CanIncludeInClipboardHistory` = 0 and `CanUploadToCloudClipboard` = 0.
//! - Linux: `wl-copy` or `xclip`/`xsel` (no marker exists for every manager);
//!   the clear reads the clipboard back and empties it only if it still
//!   holds the key.
//!
//! Residual, stated: the OS and the pasteboard keep their own copies until
//! cleared; on macOS the NSString made for the pasteboard is freed by the
//! autorelease pool, not zeroed; a clipboard manager that ignores the
//! markers may record it.

/// What a later clear compares against: the clipboard has not changed since.
pub enum Stamp {
    #[cfg(target_os = "macos")]
    Mac(isize),
    #[cfg(windows)]
    Win(u32),
    #[cfg(not(any(target_os = "macos", windows)))]
    Linux(String),
}

/// Copy `text`, marked as a secret. None when nothing was copied.
pub fn copy_secret(text: &str) -> Option<Stamp> {
    imp::copy(text)
}

/// Empty the clipboard if it still holds what `stamp` copied.
pub fn clear_if_unchanged(stamp: &Stamp) {
    imp::clear(stamp)
}

#[cfg(target_os = "macos")]
mod imp {
    use super::Stamp;
    use objc2::runtime::{AnyObject, Bool};
    use objc2::{class, msg_send};

    fn ns(s: &str) -> Option<*mut AnyObject> {
        let c = std::ffi::CString::new(s).ok()?;
        let o: *mut AnyObject = unsafe { msg_send![class!(NSString), stringWithUTF8String: c.as_ptr()] };
        let mut c = c.into_bytes();
        c.fill(0);
        (!o.is_null()).then_some(o)
    }

    pub fn copy(text: &str) -> Option<Stamp> {
        unsafe {
            let pb: *mut AnyObject = msg_send![class!(NSPasteboard), generalPasteboard];
            if pb.is_null() {
                return None;
            }
            let _: isize = msg_send![pb, clearContents];
            // The concealed and transient markers go on FIRST: a clipboard
            // manager that reads the pasteboard the moment it changes must
            // already see that this item is not to be kept or shown. Without
            // them nothing is written.
            for marker in ["org.nspasteboard.ConcealedType", "org.nspasteboard.TransientType"] {
                let marked: Bool = msg_send![pb, setString: ns("")?, forType: ns(marker)?];
                if !marked.as_bool() {
                    let _: isize = msg_send![pb, clearContents];
                    return None;
                }
            }
            let value = ns(text)?;
            let ok: Bool = msg_send![pb, setString: value, forType: ns("public.utf8-plain-text")?];
            if !ok.as_bool() {
                let _: isize = msg_send![pb, clearContents];
                return None;
            }
            let n: isize = msg_send![pb, changeCount];
            Some(Stamp::Mac(n))
        }
    }

    pub fn clear(stamp: &Stamp) {
        let Stamp::Mac(n) = stamp;
        unsafe {
            let pb: *mut AnyObject = msg_send![class!(NSPasteboard), generalPasteboard];
            if pb.is_null() {
                return;
            }
            let now: isize = msg_send![pb, changeCount];
            if now == *n {
                let _: isize = msg_send![pb, clearContents];
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::Stamp;
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW, SetClipboardData};
    use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

    const CF_UNICODETEXT: u32 = 13;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Put `bytes` on the open clipboard under `format`.
    unsafe fn put(format: u32, bytes: &[u8]) -> bool {
        unsafe {
            let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1));
            if h.is_null() {
                return false;
            }
            let p = GlobalLock(h) as *mut u8;
            if p.is_null() {
                return false;
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
            GlobalUnlock(h);
            !SetClipboardData(format, h as _).is_null()
        }
    }

    pub fn copy(text: &str) -> Option<Stamp> {
        let mut w = wide(text);
        let ok = unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return None;
            }
            EmptyClipboard();
            let bytes = std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 2);
            let ok = put(CF_UNICODETEXT, bytes);
            if ok {
                let zero = 0u32.to_le_bytes();
                for (name, data) in [("ExcludeClipboardContentFromMonitorProcessing", &zero[..]), ("CanIncludeInClipboardHistory", &zero[..]), ("CanUploadToCloudClipboard", &zero[..])] {
                    let f = RegisterClipboardFormatW(wide(name).as_ptr());
                    if f != 0 {
                        put(f, data);
                    }
                }
            }
            CloseClipboard();
            ok
        };
        w.fill(0);
        ok.then(|| Stamp::Win(unsafe { GetClipboardSequenceNumber() }))
    }

    pub fn clear(stamp: &Stamp) {
        let Stamp::Win(n) = stamp;
        unsafe {
            if GetClipboardSequenceNumber() == *n && OpenClipboard(std::ptr::null_mut()) != 0 {
                EmptyClipboard();
                CloseClipboard();
            }
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    use super::Stamp;
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    fn wayland() -> bool {
        std::env::var_os("WAYLAND_DISPLAY").is_some()
    }

    fn write(text: &str) -> bool {
        let cmds: &[(&str, &[&str])] = if wayland() { &[("wl-copy", &[])] } else { &[("xclip", &["-selection", "clipboard"]), ("xsel", &["--clipboard", "--input"])] };
        cmds.iter().any(|(p, a)| {
            let Ok(mut c) = Command::new(p).args(*a).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() else { return false };
            if let Some(mut i) = c.stdin.take() {
                let _ = i.write_all(text.as_bytes());
            }
            c.wait().is_ok_and(|s| s.success())
        })
    }

    fn read() -> Option<String> {
        let cmds: &[(&str, &[&str])] = if wayland() { &[("wl-paste", &["-n"])] } else { &[("xclip", &["-selection", "clipboard", "-o"]), ("xsel", &["--clipboard", "--output"])] };
        cmds.iter().find_map(|(p, a)| {
            let mut c = Command::new(p).args(*a).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
            let mut s = String::new();
            c.stdout.take()?.read_to_string(&mut s).ok()?;
            c.wait().ok()?.success().then_some(s)
        })
    }

    pub fn copy(text: &str) -> Option<Stamp> {
        write(text).then(|| Stamp::Linux(text.to_string()))
    }

    pub fn clear(stamp: &Stamp) {
        let Stamp::Linux(t) = stamp;
        if let Some(mut now) = read() {
            if now == *t {
                write("");
            }
            // SAFETY: zero bytes are valid UTF-8.
            unsafe { now.as_mut_vec().fill(0) };
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
impl Drop for Stamp {
    fn drop(&mut self) {
        let Stamp::Linux(t) = self;
        // SAFETY: zero bytes are valid UTF-8.
        unsafe { t.as_mut_vec().fill(0) };
    }
}
