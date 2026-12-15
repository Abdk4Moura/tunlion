//! The bytes of the Touch ID helper that its pinned digest covers.
//!
//! The helper ships beside the CLI and is signed ad hoc; the desktop bundler
//! signs it again, which rewrites its code signature. The pin therefore
//! covers the Mach-O up to its code signature, with the three fields a
//! re-signing rewrites set to zero: the signature's size in
//! LC_CODE_SIGNATURE and the __LINKEDIT segment's vmsize and filesize.
//! Everything that is executed or loaded (header, load commands, every
//! segment before the signature) is covered as it is.
//!
//! Fails closed: only a thin, little-endian, 64-bit Mach-O with exactly one
//! LC_CODE_SIGNATURE and exactly one __LINKEDIT segment, whose signature
//! starts after the load commands, inside __LINKEDIT and inside the file, is
//! accepted. Fat binaries and anything else are refused.
//!
//! std only: build.rs includes this file to compute the pin, and CI compiles
//! it alone with `rustc --test` against real helper binaries.

const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const HEADER_LEN: usize = 32;
const LINKEDIT: &[u8; 16] = b"__LINKEDIT\0\0\0\0\0\0";

/// Domain separation for the pinned SHA-256 (hashed by the caller).
pub const DIGEST_DOMAIN: &[u8] = b"tunlion/touchid-helper/v1\0";

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// The covered bytes, or why the file is refused.
pub fn covered_bytes(file: &[u8]) -> Result<Vec<u8>, &'static str> {
    if u32_at(file, 0) != Some(MH_MAGIC_64) {
        return Err("not a thin little-endian 64-bit Mach-O");
    }
    let ncmds = u32_at(file, 16).ok_or("truncated header")? as usize;
    let sizeofcmds = u32_at(file, 20).ok_or("truncated header")? as usize;
    let cmds_end = HEADER_LEN.checked_add(sizeofcmds).ok_or("load commands overflow")?;
    if cmds_end > file.len() {
        return Err("load commands run past the end of the file");
    }

    let mut sig: Option<(usize, u64, u64)> = None; // (command offset, dataoff, datasize)
    let mut linkedit: Option<(usize, u64, u64)> = None; // (command offset, fileoff, filesize)
    let mut at = HEADER_LEN;
    for _ in 0..ncmds {
        let cmd = u32_at(file, at).ok_or("truncated load command")?;
        let size = u32_at(file, at + 4).ok_or("truncated load command")? as usize;
        if size < 8 || !size.is_multiple_of(8) || at.checked_add(size).is_none_or(|e| e > cmds_end) {
            return Err("malformed load command size");
        }
        match cmd {
            LC_CODE_SIGNATURE => {
                if size != 16 {
                    return Err("malformed LC_CODE_SIGNATURE");
                }
                if sig.is_some() {
                    return Err("more than one LC_CODE_SIGNATURE");
                }
                let off = u32_at(file, at + 8).ok_or("truncated LC_CODE_SIGNATURE")?;
                let len = u32_at(file, at + 12).ok_or("truncated LC_CODE_SIGNATURE")?;
                sig = Some((at, off as u64, len as u64));
            }
            LC_SEGMENT_64 if file.get(at + 8..at + 24) == Some(&LINKEDIT[..]) => {
                if size < 72 {
                    return Err("malformed __LINKEDIT segment");
                }
                if linkedit.is_some() {
                    return Err("more than one __LINKEDIT segment");
                }
                let fileoff = u64_at(file, at + 40).ok_or("truncated __LINKEDIT")?;
                let filesize = u64_at(file, at + 48).ok_or("truncated __LINKEDIT")?;
                linkedit = Some((at, fileoff, filesize));
            }
            _ => {}
        }
        at += size;
    }
    if at != cmds_end {
        return Err("load commands do not fill sizeofcmds");
    }
    let (sig_cmd, dataoff, datasize) = sig.ok_or("no LC_CODE_SIGNATURE")?;
    let (le_cmd, le_off, le_size) = linkedit.ok_or("no __LINKEDIT segment")?;
    let len = file.len() as u64;
    let sig_end = dataoff.checked_add(datasize).ok_or("code signature overflows")?;
    let le_end = le_off.checked_add(le_size).ok_or("__LINKEDIT overflows")?;
    if dataoff < cmds_end as u64
        || dataoff < le_off
        || sig_end > le_end
        || sig_end > len
        || datasize == 0
    {
        return Err("code signature out of range");
    }

    let mut out = file[..dataoff as usize].to_vec();
    out[sig_cmd + 12..sig_cmd + 16].fill(0); // datasize
    out[le_cmd + 32..le_cmd + 40].fill(0); // vmsize
    out[le_cmd + 48..le_cmd + 56].fill(0); // filesize
    Ok(out)
}

#[cfg(test)]
/// A minimal well-formed image: header, __TEXT segment, __LINKEDIT
/// segment, LC_CODE_SIGNATURE, then code, link-edit data and signature.
pub fn test_image_signed(sig_len: usize) -> Vec<u8> {
    let mut cmds = Vec::new();
    let seg = |name: &[u8], fileoff: u64, filesize: u64| {
        let mut c = Vec::new();
        c.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        c.extend_from_slice(&72u32.to_le_bytes());
        let mut n = [0u8; 16];
        n[..name.len()].copy_from_slice(name);
        c.extend_from_slice(&n);
        c.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
        c.extend_from_slice(&filesize.to_le_bytes()); // vmsize
        c.extend_from_slice(&fileoff.to_le_bytes());
        c.extend_from_slice(&filesize.to_le_bytes());
        c.extend_from_slice(&[0u8; 16]); // maxprot, initprot, nsects, flags
        c
    };
    let cmds_len = 72 + 72 + 16;
    let text_off = (HEADER_LEN + cmds_len) as u64;
    let le_off = text_off + 64;
    let dataoff = le_off + 32;
    cmds.extend(seg(b"__TEXT", 0, le_off));
    cmds.extend(seg(b"__LINKEDIT", le_off, 32 + sig_len as u64));
    cmds.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    cmds.extend_from_slice(&16u32.to_le_bytes());
    cmds.extend_from_slice(&(dataoff as u32).to_le_bytes());
    cmds.extend_from_slice(&(sig_len as u32).to_le_bytes());
    assert_eq!(cmds.len(), cmds_len);
    let mut f = Vec::new();
    f.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    f.extend_from_slice(&[0x0c, 0, 0, 1]); // cputype arm64
    f.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
    f.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    f.extend_from_slice(&3u32.to_le_bytes()); // ncmds
    f.extend_from_slice(&(cmds_len as u32).to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes()); // flags
    f.extend_from_slice(&0u32.to_le_bytes()); // reserved
    f.extend(cmds);
    f.extend(std::iter::repeat_n(0xc3u8, 64)); // code
    f.extend(std::iter::repeat_n(0x11u8, 32)); // link-edit data
    f.extend(std::iter::repeat_n(0xfau8, sig_len)); // signature
    f
}

/// The image the CLI's helper tests check.
#[cfg(test)]
pub fn test_image() -> Vec<u8> {
    test_image_signed(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(sig_len: usize) -> Vec<u8> {
        test_image_signed(sig_len)
    }

    const SIG_CMD: usize = HEADER_LEN + 144;
    const LE_CMD: usize = HEADER_LEN + 72;

    #[test]
    fn resigning_keeps_the_covered_bytes_and_code_changes_them() {
        let a = image(100);
        let mut b = image(180);
        // A different signature body of a different size.
        let n = b.len();
        b[n - 180..].fill(0x5a);
        assert_ne!(a, b);
        assert_eq!(covered_bytes(&a).unwrap(), covered_bytes(&b).unwrap());

        let mut code = a.clone();
        code[HEADER_LEN + 160 + 3] ^= 1;
        assert_ne!(covered_bytes(&a).unwrap(), covered_bytes(&code).unwrap());
        let mut linkedit = a.clone();
        linkedit[HEADER_LEN + 160 + 64 + 1] ^= 1;
        assert_ne!(covered_bytes(&a).unwrap(), covered_bytes(&linkedit).unwrap());
        let mut header = a.clone();
        header[24] ^= 1; // flags
        assert_ne!(covered_bytes(&a).unwrap(), covered_bytes(&header).unwrap());
    }

    #[test]
    fn moving_the_signature_start_changes_the_covered_bytes() {
        let a = image(100);
        let mut b = a.clone();
        let off = u32_at(&b, SIG_CMD + 8).unwrap();
        b[SIG_CMD + 8..SIG_CMD + 12].copy_from_slice(&(off - 16).to_le_bytes());
        b[SIG_CMD + 12..SIG_CMD + 16].copy_from_slice(&116u32.to_le_bytes());
        assert_ne!(covered_bytes(&a).unwrap(), covered_bytes(&b).unwrap());
    }

    #[test]
    fn refuses_what_it_does_not_fully_understand() {
        let good = image(100);
        assert!(covered_bytes(&good).is_ok());

        let mut fat = good.clone();
        fat[..4].copy_from_slice(&0xcafe_babe_u32.to_be_bytes());
        assert!(covered_bytes(&fat).is_err());
        let mut be = good.clone();
        be[..4].copy_from_slice(&MH_MAGIC_64.to_be_bytes());
        assert!(covered_bytes(&be).is_err());
        let mut thin32 = good.clone();
        thin32[..4].copy_from_slice(&0xfeed_face_u32.to_le_bytes());
        assert!(covered_bytes(&thin32).is_err());
        assert!(covered_bytes(&good[..20]).is_err());
        assert!(covered_bytes(&[]).is_err());

        // No LC_CODE_SIGNATURE: the command renamed to an unrelated one.
        let mut nosig = good.clone();
        nosig[SIG_CMD..SIG_CMD + 4].copy_from_slice(&0x2u32.to_le_bytes());
        assert_eq!(covered_bytes(&nosig), Err("no LC_CODE_SIGNATURE"));

        // Two LC_CODE_SIGNATUREs: the __TEXT segment command rewritten.
        let mut dup = good.clone();
        dup[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        assert!(covered_bytes(&dup).is_err());
        // Replace __TEXT (72 bytes) with a copy of the signature command and
        // a 56-byte filler command: well-formed except for the duplicate.
        let mut dup2 = good.clone();
        let sig = dup2[SIG_CMD..SIG_CMD + 16].to_vec();
        dup2[HEADER_LEN..HEADER_LEN + 16].copy_from_slice(&sig);
        dup2[HEADER_LEN + 16..HEADER_LEN + 20].copy_from_slice(&0x26u32.to_le_bytes());
        dup2[HEADER_LEN + 20..HEADER_LEN + 24].copy_from_slice(&56u32.to_le_bytes());
        dup2[16..20].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(covered_bytes(&dup2), Err("more than one LC_CODE_SIGNATURE"));

        // No __LINKEDIT, and two of them.
        let mut nole = good.clone();
        nole[LE_CMD + 8..LE_CMD + 10].copy_from_slice(b"XX");
        assert_eq!(covered_bytes(&nole), Err("no __LINKEDIT segment"));
        let mut dup_le = good.clone();
        dup_le[HEADER_LEN + 8..HEADER_LEN + 24].copy_from_slice(LINKEDIT);
        assert_eq!(covered_bytes(&dup_le), Err("more than one __LINKEDIT segment"));

        // dataoff out of range: past the end, inside the load commands,
        // before __LINKEDIT, and a signature running past the file.
        let set_off = |v: u32| {
            let mut b = good.clone();
            b[SIG_CMD + 8..SIG_CMD + 12].copy_from_slice(&v.to_le_bytes());
            b
        };
        assert!(covered_bytes(&set_off(good.len() as u32 + 8)).is_err());
        assert!(covered_bytes(&set_off(40)).is_err());
        assert!(covered_bytes(&set_off((HEADER_LEN + 160 + 8) as u32)).is_err());
        assert!(covered_bytes(&set_off(u32::MAX)).is_err());
        let mut long = good.clone();
        long[SIG_CMD + 12..SIG_CMD + 16].copy_from_slice(&101u32.to_le_bytes());
        assert!(covered_bytes(&long).is_err());
        let mut empty = good.clone();
        empty[SIG_CMD + 12..SIG_CMD + 16].copy_from_slice(&0u32.to_le_bytes());
        assert!(covered_bytes(&empty).is_err());

        // Load commands that lie about their sizes.
        let mut ncmds = good.clone();
        ncmds[16..20].copy_from_slice(&4u32.to_le_bytes());
        assert!(covered_bytes(&ncmds).is_err());
        let mut fewer = good.clone();
        fewer[16..20].copy_from_slice(&2u32.to_le_bytes());
        assert!(covered_bytes(&fewer).is_err());
        let mut sizeofcmds = good.clone();
        sizeofcmds[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(covered_bytes(&sizeofcmds).is_err());
        let mut odd = good.clone();
        odd[HEADER_LEN + 4..HEADER_LEN + 8].copy_from_slice(&70u32.to_le_bytes());
        assert!(covered_bytes(&odd).is_err());
        let mut zero = good.clone();
        zero[HEADER_LEN + 4..HEADER_LEN + 8].copy_from_slice(&0u32.to_le_bytes());
        assert!(covered_bytes(&zero).is_err());
        let mut bad_sig_size = good.clone();
        bad_sig_size[SIG_CMD + 4..SIG_CMD + 8].copy_from_slice(&24u32.to_le_bytes());
        assert!(covered_bytes(&bad_sig_size).is_err());
    }

    /// Run by the macOS helper workflow, compiled alone with
    /// `rustc --test --cfg touchid_ci`, on the helper it just built: the copy
    /// re-signed with another identifier and options covers the same bytes,
    /// and one changed byte before the signature does not.
    #[cfg(touchid_ci)]
    #[test]
    fn real_helper_resigned_and_mutated() {
        let read = |var: &str| {
            let p = std::env::var(var).unwrap_or_else(|_| panic!("{var} must name a file"));
            std::fs::read(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))
        };
        let built = read("TOUCHID_HELPER_BUILT");
        let resigned = read("TOUCHID_HELPER_RESIGNED");
        assert_ne!(built, resigned, "re-signing must change the file");
        let a = covered_bytes(&built).expect("built helper accepted");
        assert_eq!(a, covered_bytes(&resigned).expect("re-signed helper accepted"));
        let dataoff = a.len();
        let mut code = built.clone();
        code[dataoff / 2] ^= 0x40;
        assert_ne!(a, covered_bytes(&code).unwrap());
        let mut sig = built.clone();
        sig[dataoff + 8] ^= 0x40;
        assert_eq!(a, covered_bytes(&sig).unwrap());
        let fat = read("TOUCHID_HELPER_FAT");
        assert!(covered_bytes(&fat).is_err(), "a fat binary is refused");
    }
}
