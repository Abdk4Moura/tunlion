//! Which local account a shell opens as: the ONE decision.
//!
//! Two locks, both must say yes:
//!
//! 1. The machine's say: the device lends a set of local accounts (its
//!    `shell-user` setting, a list; by default exactly the daemon's own
//!    account). Only a root daemon can switch accounts, so a daemon that is
//!    not root lends only the account it runs as.
//! 2. The owner's say: the live shell grants that cover the caller each name
//!    accounts (a grant that names none covers the device's default account
//!    only; a wildcard covers any lent account but root, and only for the
//!    owner's own devices).
//!
//! The caller's account is the lend set intersected with what the grants
//! cover. exec, PTY, ssh and the web shell all resolve the account here.
//! Pure: no file, no setting, no process.

use tunlion_access::{Accounts, ShellCover};

/// What this machine says: the daemon's own account and the set it lends.
pub struct Lend<'a> {
    /// The account the daemon runs as.
    pub daemon: &'a str,
    /// Whether the daemon is root (the only kind that can switch accounts).
    pub daemon_is_root: bool,
    /// The accounts lent, in the order the owner of the machine wrote them.
    pub accounts: &'a [String],
}

/// The account a shell opens as.
#[derive(Debug, PartialEq, Eq)]
pub struct Login {
    pub account: String,
    /// Whether the daemon must switch to it (`runuser`): false when it is the
    /// account the daemon already runs as.
    pub switch: bool,
}

impl Login {
    /// The account to switch to, or `None` when the daemon already runs as it:
    /// what the spawn path calls its user drop.
    pub fn drop_to(&self) -> Option<String> {
        self.switch.then(|| self.account.clone())
    }
}

/// Which lock refused, in words that name it.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not a possible account name (an option, a path, empty).
    NotAName,
    /// Lock 1: this machine does not lend it.
    NotLent { account: String, lent: Vec<String> },
    /// Lock 2: the grants do not cover it.
    NotCovered { account: String, covered: Vec<String> },
    /// Nothing is lent that can be the default.
    NothingLent,
}

/// The sentence for a refusal, naming the lock that refused. `device` is the
/// machine's own name. Pure.
pub fn refusal_text(r: &Refused, device: &str) -> String {
    let list = |v: &[String]| match v {
        [] => "no account".to_string(),
        [one] => one.clone(),
        _ => v.join(", "),
    };
    match r {
        Refused::NotAName => "that is not a possible account name".to_string(),
        Refused::NotLent { account, lent } => {
            format!("{device} does not lend {account}: it lends only {}", list(lent))
        }
        Refused::NotCovered { account, covered } => {
            format!("your grant does not cover {account}: it covers {}", list(covered))
        }
        Refused::NothingLent => format!("{device} lends no account"),
    }
}

/// The accounts the machine lends: the setting's names that this daemon can
/// actually give. A daemon that is not root lends only its own account.
pub fn lent(l: &Lend) -> Vec<String> {
    if !l.daemon_is_root {
        return vec![l.daemon.to_string()];
    }
    if l.accounts.is_empty() {
        return vec![l.daemon.to_string()];
    }
    l.accounts.to_vec()
}

/// The account a caller lands in when it names none: the account the daemon
/// runs as, or on a root daemon the first lent account. Never root, unless
/// root is the only account lent.
pub fn default_account(l: &Lend) -> Option<String> {
    if !l.daemon_is_root {
        return Some(l.daemon.to_string());
    }
    let lent = lent(l);
    lent.iter().find(|a| a.as_str() != "root").or(lent.first()).cloned()
}

/// What an ssh login name asks for. An ssh client always sends a name; when
/// the person typed none (`ssh mac`) it is their account on the machine they
/// type on, which usually does not exist here. So (owner decision,
/// 2027-01-01): a name that is an account on this machine (`exists`, the
/// platform's answer) or one it lends is a request for that account, judged
/// by both locks: not lent, or not covered, it is refused with the sentence
/// naming what is lent or covered. A name that is no account here asks for
/// nothing: the default account, which the caller would get from `tunlion
/// shell` with no name, and the server says so once. Pure.
pub fn ssh_request<'a>(l: &Lend, user: &'a str, exists: impl Fn(&str) -> bool) -> Option<&'a str> {
    (lent(l).iter().any(|a| a == user) || exists(user)).then_some(user)
}

/// Decide the account for a caller. `requested` is what it named (`None` =
/// the default).
pub fn resolve(l: &Lend, cover: &ShellCover, requested: Option<&str>) -> Result<Login, Refused> {
    let lent = lent(l);
    let default = default_account(l);
    let account = match requested {
        Some(name) => {
            if !tunlion_objects::account_name_ok(name) {
                return Err(Refused::NotAName);
            }
            name.to_string()
        }
        None => default.clone().ok_or(Refused::NothingLent)?,
    };
    // Lock 1: an exact match on what this machine lends.
    if !lent.iter().any(|a| *a == account) {
        return Err(Refused::NotLent { account, lent });
    }
    // Lock 2: the live grants. One that names no accounts covers the default
    // only; a wildcard counts for the owner's own devices, root excluded.
    let covers = |a: &Option<Accounts>| match a {
        None => default.as_deref() == Some(account.as_str()),
        Some(Accounts::Named(v)) => v.iter().any(|n| *n == account),
        Some(Accounts::Any) => cover.owner_device && account != "root",
    };
    let granted = if cover.accounts.is_empty() { covers(&None) } else { cover.accounts.iter().any(covers) };
    if !granted {
        let mut covered: Vec<String> = Vec::new();
        let mut add = |a: &Option<Accounts>| match a {
            None => covered.extend(default.clone()),
            Some(Accounts::Named(v)) => covered.extend(v.iter().cloned()),
            Some(Accounts::Any) if cover.owner_device => {
                covered.extend(lent.iter().filter(|n| n.as_str() != "root").cloned())
            }
            Some(Accounts::Any) => {}
        };
        if cover.accounts.is_empty() {
            add(&None);
        }
        cover.accounts.iter().for_each(&mut add);
        covered.sort();
        covered.dedup();
        return Err(Refused::NotCovered { account, covered });
    }
    let switch = l.daemon_is_root && account != l.daemon;
    Ok(Login { account, switch })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lend<'a>(daemon: &'a str, root: bool, accounts: &'a [String]) -> Lend<'a> {
        Lend { daemon, daemon_is_root: root, accounts }
    }
    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    fn cover(accounts: Vec<Option<Accounts>>, owner_device: bool) -> ShellCover {
        ShellCover { accounts, owner_device }
    }
    fn named(v: &[&str]) -> Option<Accounts> {
        Some(Accounts::Named(names(v)))
    }
    fn ok(account: &str, switch: bool) -> Result<Login, Refused> {
        Ok(Login { account: account.into(), switch })
    }

    #[test]
    fn with_nothing_named_the_default_account_and_never_implicit_root() {
        let a = names(&["root", "builder"]);
        let l = lend("root", true, &a);
        let c = cover(vec![None], false);
        assert_eq!(default_account(&l).as_deref(), Some("builder"), "first lent that is not root");
        assert_eq!(resolve(&l, &c, None), ok("builder", true));
        // Root is the default only when it is the only one lent, by name.
        let only = names(&["root"]);
        let l = lend("root", true, &only);
        assert_eq!(resolve(&l, &c, None), ok("root", false));
        // A daemon that is not root lends its own account, whatever is set.
        let a = names(&["builder", "root"]);
        let l = lend("builder", false, &a);
        assert_eq!(lent(&l), names(&["builder"]));
        assert_eq!(resolve(&l, &c, None), ok("builder", false));
    }

    #[test]
    fn the_machines_lock_is_an_exact_match_on_what_it_lends() {
        let a = names(&["builder"]);
        let l = lend("root", true, &a);
        let c = cover(vec![Some(Accounts::Any)], true);
        assert_eq!(
            resolve(&l, &c, Some("alice")),
            Err(Refused::NotLent { account: "alice".into(), lent: names(&["builder"]) })
        );
        assert_eq!(resolve(&l, &c, Some("builder")), ok("builder", true));
        // Case and prefix are not matches.
        for near in ["Builder", "builde", "builder ", "build*"] {
            assert!(resolve(&l, &c, Some(near)).is_err(), "{near}");
        }
    }

    #[test]
    fn the_owners_lock_is_the_grants_named_accounts() {
        let a = names(&["builder", "alice", "root"]);
        let l = lend("root", true, &a);
        // A grant that names none covers the default only.
        let c = cover(vec![None], false);
        assert_eq!(resolve(&l, &c, Some("builder")), ok("builder", true));
        assert_eq!(
            resolve(&l, &c, Some("alice")),
            Err(Refused::NotCovered { account: "alice".into(), covered: names(&["builder"]) })
        );
        // Named accounts, root by name.
        let c = cover(vec![named(&["alice", "root"])], false);
        assert_eq!(resolve(&l, &c, Some("root")), ok("root", false));
        assert_eq!(resolve(&l, &c, Some("alice")), ok("alice", true));
        assert!(resolve(&l, &c, Some("builder")).is_err());
        // Several grants add up.
        let c = cover(vec![named(&["alice"]), None], false);
        assert_eq!(resolve(&l, &c, Some("alice")), ok("alice", true));
        assert_eq!(resolve(&l, &c, Some("builder")), ok("builder", true));
        // No live grant names accounts (an owner allowance): the default only.
        let c = cover(vec![], false);
        assert_eq!(resolve(&l, &c, None), ok("builder", true));
        assert!(resolve(&l, &c, Some("alice")).is_err());
    }

    #[test]
    fn a_wildcard_is_for_the_owners_own_devices_and_never_matches_root() {
        let a = names(&["builder", "alice", "root"]);
        let l = lend("root", true, &a);
        let own = cover(vec![Some(Accounts::Any)], true);
        assert_eq!(resolve(&l, &own, Some("alice")), ok("alice", true));
        assert!(matches!(resolve(&l, &own, Some("root")), Err(Refused::NotCovered { .. })), "root must be named");
        // A granted person's device holds no wildcard, whatever was signed.
        let guest = cover(vec![Some(Accounts::Any)], false);
        assert!(matches!(resolve(&l, &guest, Some("alice")), Err(Refused::NotCovered { .. })));
        assert_eq!(resolve(&l, &guest, None), Err(Refused::NotCovered { account: "builder".into(), covered: vec![] }));
    }

    #[test]
    fn a_name_an_option_parser_or_a_path_could_read_never_reaches_a_lookup() {
        let a = names(&["builder"]);
        let l = lend("root", true, &a);
        let c = cover(vec![Some(Accounts::Any)], true);
        for bad in ["", "-u", "--help", "-l", "a/b", "../root", "a b", "x\0y"] {
            assert_eq!(resolve(&l, &c, Some(bad)), Err(Refused::NotAName), "{bad:?}");
        }
    }

    /// The ssh login name, every combination against the oracle (owner
    /// decision 2027-01-01): a name the machine lends or that is an account
    /// on it is a request judged by both locks (so a real account that is
    /// not lent is refused, naming what is lent); a name that is no account
    /// here asks for the default. So an ssh login is never wider than the
    /// same caller's `tunlion shell`, and a real account is never silently
    /// replaced by another. The machines differ in which accounts exist.
    #[test]
    fn an_ssh_login_name_is_a_request_unless_it_is_no_account_here() {
        let daemons: &[(&str, bool)] = &[("root", true), ("builder", false), ("alice", false)];
        let lends: Vec<Vec<String>> = vec![
            vec![],
            names(&["builder"]),
            names(&["root"]),
            names(&["builder", "root"]),
            names(&["alice", "builder", "root"]),
        ];
        let covers: Vec<ShellCover> = vec![
            cover(vec![], false),
            cover(vec![None], false),
            cover(vec![named(&["alice"])], false),
            cover(vec![named(&["root"])], false),
            cover(vec![named(&["alice", "root"]), None], false),
            cover(vec![Some(Accounts::Any)], false),
            cover(vec![Some(Accounts::Any)], true),
            cover(vec![Some(Accounts::Any), named(&["root"])], true),
        ];
        // Which accounts exist on the machine (a Linux box with builder, a
        // Mac with only alice, a Windows box with only the daemon's).
        let machines: &[&[&str]] = &[&["root", "builder", "alice", "nobody"], &["root", "alice"], &[]];
        let users = ["root", "builder", "alice", "nobody", "abdulkabir", "Alice", "-oProxyCommand=x", ""];
        let mut cases = 0;
        for machine in machines {
            for &(daemon, is_root) in daemons {
                let exists = |u: &str| machine.contains(&u) || u == daemon;
                for a in &lends {
                    let l = lend(daemon, is_root, a);
                    let lent_now = lent(&l);
                    for c in &covers {
                        for user in users {
                            cases += 1;
                            let got = resolve(&l, c, ssh_request(&l, user, exists));
                            let real = lent_now.iter().any(|x| x == user) || exists(user);
                            let want = if real { resolve(&l, c, Some(user)) } else { resolve(&l, c, None) };
                            assert_eq!(got, want, "machine {machine:?} daemon {daemon} lends {a:?} cover {c:?} user {user:?}");
                            if let Ok(login) = &got {
                                assert!(lent_now.contains(&login.account), "only a lent account");
                                if real {
                                    assert_eq!(login.account, user, "a real name is never replaced");
                                } else {
                                    assert_eq!(resolve(&l, c, None).as_ref().ok(), Some(login), "no account here: the default");
                                }
                                if login.account == "root" && lent_now.len() > 1 {
                                    assert_eq!(user, "root", "root only by name");
                                }
                            }
                            if real && !lent_now.iter().any(|x| x == user) && tunlion_objects::account_name_ok(user) {
                                assert!(matches!(got, Err(Refused::NotLent { .. })), "a real account not lent is refused naming the lend set");
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 3 * 3 * 5 * 8 * 8);
    }

    #[test]
    fn nothing_lent_has_no_default() {
        // A root daemon whose list was cleared falls back to its own account.
        let none: Vec<String> = vec![];
        let l = lend("root", true, &none);
        assert_eq!(lent(&l), names(&["root"]));
    }
}
