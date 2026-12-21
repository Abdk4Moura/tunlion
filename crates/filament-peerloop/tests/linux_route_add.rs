#![cfg(all(target_os = "linux", feature = "l3"))]

use filament_peerloop::l3::tun::add_route;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;

const V4: &str = "198.18.0.0/15";
const V6: &str = "fdf1:1af7:c30d::/48";
const DEV: &str = "tunlion0";

struct FakeIp {
    dir: TempDir,
    old_path: OsString,
}

impl FakeIp {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let script = dir.path().join("ip.sh");
        fs::write(
            &script,
            r#"#!/bin/sh
D=$(dirname "$0")/..
printf '%s\n' "$*" >> "$D/log"
case "$*" in
*" route add "*)
  if [ -s "$D/add.err" ]; then cat "$D/add.err" >&2; exit 2; fi; exit 0;;
*" route show exact "*)
  if [ -s "$D/show.err" ]; then cat "$D/show.err" >&2; exit 2; fi; cat "$D/show";;
*) exit 64;; esac
"#,
        )
        .unwrap();
        // cp copies in its own process, so the script's executable inode is
        // never open for writing in this test process when it forks to run ip.
        let staged = bin.join("ip.new");
        let copied = std::process::Command::new("cp").arg(&script).arg(&staged).status().unwrap();
        assert!(copied.success(), "copy fake ip: {copied}");
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(&staged, bin.join("ip")).unwrap();
        let old_path = std::env::var_os("PATH").unwrap();
        let paths = std::iter::once(bin).chain(std::env::split_paths(&old_path));
        std::env::set_var("PATH", std::env::join_paths(paths).unwrap());
        let fake = Self { dir, old_path };
        fake.fresh("", "");
        fake
    }

    fn fresh(&self, add_err: &str, show: &str) {
        fs::write(self.dir.path().join("log"), "").unwrap();
        fs::write(self.dir.path().join("add.err"), add_err).unwrap();
        fs::write(self.dir.path().join("show.err"), "").unwrap();
        fs::write(self.dir.path().join("show"), show).unwrap();
    }

    fn exists(&self, show: &str) {
        self.fresh("RTNETLINK answers: File exists", show);
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.dir.path().join("log")).unwrap()
    }
}

impl Drop for FakeIp {
    fn drop(&mut self) {
        std::env::set_var("PATH", &self.old_path);
    }
}

#[test]
fn add_route_is_exclusive_and_idempotent_only_for_the_identical_route() {
    let fake = FakeIp::new();

    for (cidr, fam) in [(V4, "-4"), (V6, "-6")] {
        fake.fresh("", "");
        assert!(add_route(cidr, DEV).is_ok());
        assert_eq!(fake.calls(), format!("{fam} route add {cidr} dev {DEV}\n"));
    }

    for (cidr, shown) in [
        (V4, format!("{V4} dev {DEV} scope link \n")),
        (V4, format!("{V4} dev {DEV} proto boot scope link\n")),
        (V6, format!("{V6} dev {DEV} metric 1024 pref medium\n")),
        (
            V6,
            format!("{V6} dev {DEV} proto boot metric 1024 pref medium\n"),
        ),
    ] {
        fake.exists(&shown);
        assert!(
            add_route(cidr, DEV).is_ok(),
            "identical route rejected: {shown:?}"
        );
        let fam = if cidr == V6 { "-6" } else { "-4" };
        assert_eq!(
            fake.calls(),
            format!("{fam} route add {cidr} dev {DEV}\n{fam} route show exact {cidr}\n")
        );
    }

    for (cidr, shown) in [
        (V4, format!("{V4} dev wg0 scope link\n")),
        (V4, format!("{V4} dev {DEV} proto static scope link\n")),
        (V4, format!("{V4} via 192.0.2.1 dev {DEV} scope link\n")),
        (V4, format!("{V4} dev {DEV} metric 1024 scope link\n")),
        (V4, format!("{V4} dev {DEV} scope link src 192.0.2.1\n")),
        (V6, format!("{V6} dev wg0 metric 1024 pref medium\n")),
        (V6, format!("{V6} dev {DEV} metric 512 pref medium\n")),
        (V6, format!("{V6} dev {DEV} metric 1024 pref high\n")),
        (
            V6,
            format!("{V6} dev {DEV} metric 1024 pref medium expires 30sec\n"),
        ),
        (V6, format!("{V6} dev {DEV}\n")),
        (
            V4,
            format!("{V4} dev {DEV} scope link\n{V4} dev wg0 metric 10\n"),
        ),
        (
            V4,
            format!("{V4} dev {DEV}\n198.18.0.0/16 dev {DEV} scope link\n"),
        ),
        (V4, String::new()),
    ] {
        fake.exists(&shown);
        assert!(
            add_route(cidr, DEV).is_err(),
            "non-identical route accepted: {shown:?}"
        );
        assert!(!fake.calls().contains(" replace "));
    }

    fake.fresh("RTNETLINK answers: Operation not permitted", "");
    assert!(add_route(V4, DEV).is_err());
    assert_eq!(fake.calls(), format!("-4 route add {V4} dev {DEV}\n"));

    fake.exists("");
    fs::write(
        fake.dir.path().join("show.err"),
        "RTNETLINK answers: Invalid argument",
    )
    .unwrap();
    assert!(add_route(V4, DEV).is_err());
    assert_eq!(
        fake.calls(),
        format!("-4 route add {V4} dev {DEV}\n-4 route show exact {V4}\n")
    );
}
