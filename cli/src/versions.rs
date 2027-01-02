//! What a build speaks and reads, as one stamp in the binary: the state
//! formats it reads (`filament_peerloop::access_store::STATE_FORMAT` and the
//! oldest it still reads) and the direct link protocol it speaks
//! (`filament_transport::direct::LINK_PROTOCOL`). `--version` prints it, and
//! `update` reads it from the bytes of the build it is about to install,
//! without running that build, to compare versions before the swap.

/// The stamp, as a literal: `tunlion-versions: state <oldest>-<newest> link <n>;`.
#[macro_export]
macro_rules! versions_stamp {
    () => {
        concat!(
            "tunlion-versions: state ",
            filament_peerloop::oldest_state_format!(),
            "-",
            filament_peerloop::state_format!(),
            " link ",
            filament_transport::link_protocol!(),
            ";"
        )
    };
}

/// This build's stamp (in the binary through `--version`, `cli_def`).
#[cfg(test)]
pub(crate) const STAMP: &str = versions_stamp!();

/// What a build's stamp says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Versions {
    pub state_oldest: u32,
    pub state_newest: u32,
    pub link: u32,
}

/// The stamp's prefix, searched for in a build's bytes.
const MARK: &[u8] = b"tunlion-versions: state ";

/// The versions a stamp states, from the text after [`MARK`]. Pure.
fn parse_after_mark(rest: &[u8]) -> Option<Versions> {
    let end = rest.iter().take(48).position(|b| *b == b';')?;
    let text = std::str::from_utf8(&rest[..end]).ok()?;
    let (state, link) = text.split_once(" link ")?;
    let (oldest, newest) = state.split_once('-')?;
    Some(Versions { state_oldest: oldest.parse().ok()?, state_newest: newest.parse().ok()?, link: link.parse().ok()? })
}

/// The versions stamped in a build, from its bytes (the binary itself, or
/// its `--version` line): the first stamp that parses. None when it carries
/// none (a build from before the stamp). Pure.
pub(crate) fn of_bytes(bytes: &[u8]) -> Option<Versions> {
    let mut from = 0;
    while let Some(at) = bytes[from..].windows(MARK.len()).position(|w| w == MARK) {
        let start = from + at + MARK.len();
        if let Some(v) = parse_after_mark(&bytes[start..]) {
            return Some(v);
        }
        from = start;
    }
    None
}

/// THE update pre-check: the sentence that refuses installing build
/// `new_ver`, whose bytes stamp `new`, on a device whose state is of format
/// `format`; None when the new build reads it. A build whose stamp cannot be
/// read is refused too, by name: nothing is installed on a guess. Pure.
pub(crate) fn update_refusal(format: u32, new: Option<Versions>, new_ver: &str) -> Option<String> {
    let keep = "Keep this build, or set the device up again first (`tunlion down`, `tunlion reset`, then \
                `tunlion setup` or `tunlion join <code>`) and update after.";
    match new {
        None => Some(format!(
            "not updating: tunlion {new_ver} does not say which state it reads (no version stamp in the download), \
             so it is not installed on this device's state (format {format}). {keep}"
        )),
        Some(v) if !filament_peerloop::access_store::reads_state_format(format, v.state_oldest, v.state_newest) => {
            Some(format!(
                "not updating: tunlion {new_ver} reads state formats {}-{}, and the state on this device is format \
                 {format}, so its daemon would not start. {keep}",
                v.state_oldest, v.state_newest
            ))
        }
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stamp_names_this_builds_versions() {
        let v = of_bytes(STAMP.as_bytes()).expect("the stamp parses");
        assert_eq!(v.state_newest, filament_peerloop::access_store::STATE_FORMAT);
        assert_eq!(v.state_oldest, filament_peerloop::access_store::OLDEST_STATE_FORMAT);
        assert_eq!(v.link, filament_transport::direct::LINK_PROTOCOL);
        // `--version` carries it.
        assert_eq!(of_bytes(crate::cli_def::version_line().as_bytes()), Some(v));
    }

    #[test]
    fn a_stamp_is_found_in_a_builds_bytes() {
        let mut bin = vec![0u8; 1000];
        bin.extend(b"tunlion-versions: state \x00garbage");
        bin.extend(b"...tunlion-versions: state 2-4 link 9;...");
        assert_eq!(of_bytes(&bin), Some(Versions { state_oldest: 2, state_newest: 4, link: 9 }));
        assert_eq!(of_bytes(b"no stamp here"), None);
        assert_eq!(of_bytes(b"tunlion-versions: state 1-x link 5;"), None);
    }

    /// The update rule: refused when the new build does not read this
    /// device's format, or does not say which it reads; not otherwise.
    #[test]
    fn an_update_is_refused_by_comparing_versions() {
        let reads = |o, n| Some(Versions { state_oldest: o, state_newest: n, link: 5 });
        assert_eq!(update_refusal(1, reads(0, 1), "9.9.9"), None);
        assert_eq!(update_refusal(0, reads(0, 2), "9.9.9"), None);
        let newer_only = update_refusal(0, reads(1, 2), "9.9.9").expect("a build that no longer reads format 0");
        assert!(newer_only.contains("formats 1-2") && newer_only.contains("format 0"), "{newer_only}");
        let older = update_refusal(3, reads(0, 2), "9.9.9").expect("a build older than the state");
        assert!(older.contains("format 3"), "{older}");
        let unsaid = update_refusal(1, None, "9.9.9").expect("a build that carries no stamp");
        assert!(unsaid.contains("does not say which state it reads"), "{unsaid}");
        for s in [newer_only, older, unsaid] {
            assert!(!s.contains('\u{2014}'), "{s}");
        }
    }
}
