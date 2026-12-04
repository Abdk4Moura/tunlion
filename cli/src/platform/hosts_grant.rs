//! The `/etc/hosts` write grant earlier versions added (a `setfacl` entry for
//! the daemon user on Linux) so the daemon could publish device names there.
//! Names no longer live in the hosts file, so `tunlion update` takes it back.
//! Other systems never had one.

/// Remove the old grant if it is still there: at a terminal with one sudo
/// prompt, otherwise by naming the command. Returns the line to show, if any.
#[cfg(target_os = "linux")]
pub(crate) fn remove_old_hosts_grant() -> Option<String> {
    use std::io::IsTerminal as _;
    let user = std::env::var("USER").ok().filter(|u| u != "root")?;
    let out = super::command("getfacl").args(["-cp", "/etc/hosts"]).output().ok()?;
    if !old_hosts_grant(&String::from_utf8_lossy(&out.stdout), &user) {
        return None;
    }
    let removed = std::io::stdin().is_terminal()
        && super::command("sudo")
            .args(["setfacl", "-x", &format!("u:{user}"), "/etc/hosts"])
            .status()
            .is_ok_and(|s| s.success());
    Some(if removed {
        format!("removed the old /etc/hosts write grant for {user} (device names no longer use the hosts file)")
    } else {
        format!("note: device names no longer use /etc/hosts; remove the old write grant:\n    sudo setfacl -x u:{user} /etc/hosts")
    })
}

/// No other system ever had the grant.
#[cfg(not(target_os = "linux"))]
pub(crate) fn remove_old_hosts_grant() -> Option<String> {
    None
}

/// Does `getfacl -cp` output hold a named-user entry for `user`? Pure.
pub(crate) fn old_hosts_grant(getfacl: &str, user: &str) -> bool {
    getfacl.lines().any(|l| l.trim().starts_with(&format!("user:{user}:")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_old_hosts_grant_is_recognised() {
        let acl = "user::rw-\nuser:kabir:rw-\ngroup::r--\nmask::rw-\nother::r--\n";
        assert!(super::old_hosts_grant(acl, "kabir"));
        assert!(!super::old_hosts_grant(acl, "kab"));
        assert!(!super::old_hosts_grant("user::rw-\ngroup::r--\n", "kabir"));
    }
}
