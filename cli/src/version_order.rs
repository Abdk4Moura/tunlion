//! The one place a version string is read and ordered. `tunlion update` asks
//! it whether a release is newer; the desktop reads the same type through `api_types`
//! (the one file it shares with the CLI) to compare the app's bundled CLI with the installed one.
//! A guard (`tests/cli_integration/one_version_order.rs`) fails when a second
//! parser appears.
//!
//! Order: `major.minor.patch`, then a release before any pre-release of the
//! same number (`0.9.4-beta.2` < `0.9.4`), then the pre-release NUMBER
//! (`beta.2` > `beta.1`; found live when `--beta` kept offering beta.1 to
//! beta.2). A `+build` suffix never counts.

pub use crate::api_types::Version;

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
        assert_eq!(Version::lenient("nightly").core, (0, 0, 0));
        assert!(Version::lenient("nightly").is_pre());
        assert!(Version::lenient("nightly") < v("0.0.1-beta.1"));
    }
}
