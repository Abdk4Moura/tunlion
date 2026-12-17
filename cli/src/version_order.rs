//! The one place a version string is read and ordered. `tunlion update` asks
//! it whether a release is newer; the desktop includes this same file (by path,
//! like `api_types`) to compare the app's bundled CLI with the installed one.
//! A guard (`tests/cli_integration/one_version_order.rs`) fails when a second
//! parser appears.
//!
//! Order: `major.minor.patch`, then a release before any pre-release of the
//! same number (`0.9.4-beta.2` < `0.9.4`), then the pre-release NUMBER
//! (`beta.2` > `beta.1`; found live when `--beta` kept offering beta.1 to
//! beta.2). A `+build` suffix never counts.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// major, minor, patch.
    pub core: (u64, u64, u64),
    /// Release (`true`) sorts after every pre-release of its number.
    release: bool,
    /// The trailing number of the pre-release tag (`beta.2` is 2), 0 when none.
    pre_num: u64,
}

impl Version {
    /// A strict read: exactly `major.minor.patch`, an optional leading `v`, an
    /// optional `-pre` and an optional `+build`. `None` for anything else.
    pub fn parse(s: &str) -> Option<Version> {
        let s = s.trim().trim_start_matches('v');
        let s = s.split_once('+').map_or(s, |(v, _)| v);
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p)),
            Some(_) => return None,
            None => (s, None),
        };
        let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
        let core = (it.next()??, it.next()??, it.next()??);
        if it.next().is_some() {
            return None;
        }
        Some(Version { core, release: pre.is_none(), pre_num: pre_number(pre) })
    }

    /// A tag from a release list: what is not a version reads as `0.0.0`, so a
    /// stray tag is never "newer" than a real one.
    pub fn lenient(s: &str) -> Version {
        Version::parse(s).unwrap_or(Version { core: (0, 0, 0), release: false, pre_num: 0 })
    }

    pub fn is_pre(&self) -> bool {
        !self.release
    }

    /// `0.9.4`, or `0.9.4-pre`, for logs.
    pub fn short(&self) -> String {
        let (a, b, c) = self.core;
        format!("{a}.{b}.{c}{}", if self.is_pre() { "-pre" } else { "" })
    }
}

fn pre_number(pre: Option<&str>) -> u64 {
    pre.and_then(|p| p.rsplit('.').next()).and_then(|n| n.parse().ok()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn a_release_follows_its_prereleases_and_the_number_counts() {
        assert!(v("0.9.4-beta.1") < v("0.9.4-beta.2"));
        assert!(v("0.9.4-beta.2") < v("0.9.4"));
        assert!(v("0.9.4") < v("0.9.5-beta.1"), "a beta of the next version outranks the previous release");
        assert!(v("0.9.9") < v("0.10.0"), "numbers, not text");
        assert_eq!(v("v0.9.4+abc"), v("0.9.4"));
    }

    #[test]
    fn only_the_three_part_shape_is_a_version() {
        for bad in ["", "1.2", "1.2.3.4", "x.y.z", "1.2.3-", "tunlion"] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
        assert_eq!(Version::lenient("nightly"), Version { core: (0, 0, 0), release: false, pre_num: 0 });
        assert!(Version::lenient("nightly") < v("0.0.1-beta.1"));
    }
}
