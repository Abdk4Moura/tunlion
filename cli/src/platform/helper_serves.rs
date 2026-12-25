//! Whether the network helper an install just loaded serves.
//!
//! `launchctl bootstrap` returns before launchd has created the helper's
//! socket, so a read of the socket file right after it failed installs whose
//! helper served seconds later. The helper says when it serves: it posts
//! [`SERVING_NOTE`] once it holds launchd's listening socket. The install
//! listens for that note before it loads the job, connects on each post, and
//! the helper answering on that connection is the decision, made only by
//! [`installed_helper_serves`].

use std::time::Instant;

use filament_peerloop::l3::tun::utun_helper::{SERVING_NOTE, SOCKET};

/// The helper launchd just loaded, as the install sees it. The system one is
/// `utun_helper::Loaded` (macOS); the tests script one.
pub(crate) trait LoadedHelper {
    /// Block until the next [`SERVING_NOTE`] post, no later than `deadline`.
    /// False when the deadline came first.
    fn posted(&mut self, deadline: Instant) -> bool;
    /// Connect to [`SOCKET`] and read the helper's one-line reply, no later
    /// than `deadline`: the reply, or why there was none. The helper refuses
    /// root with `err not permitted`, which is an answer.
    fn answer(&mut self, deadline: Instant) -> Result<String, String>;
    /// The last line the helper wrote to its log since the install loaded it.
    fn last_words(&mut self) -> Option<String>;
}

/// Does the helper just loaded serve? It does once it answers on [`SOCKET`],
/// which is tried each time it says it serves; anyone may post the note, so a
/// post without an answer waits for the next. Without an answer by
/// `deadline`, the error carries the helper's own last words.
pub(crate) fn installed_helper_serves(
    h: &mut dyn LoadedHelper,
    deadline: Instant,
) -> Result<(), String> {
    let mut why = format!("it never posted {SERVING_NOTE}");
    while h.posted(deadline) {
        match h.answer(deadline) {
            Ok(_) => return Ok(()),
            Err(e) => why = e,
        }
    }
    Err(match h.last_words() {
        Some(said) => {
            format!("the network helper did not answer on {SOCKET} ({why}); it said: {said}")
        }
        None => format!("the network helper did not answer on {SOCKET} ({why}) and wrote nothing"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::time::Duration;

    /// What happens after the bootstrap, in order.
    #[derive(Clone, Copy)]
    enum Then {
        /// launchd creates the socket (the file exists, nobody accepts yet).
        Socket,
        /// The helper holds the socket and posts the note.
        Serves,
        /// Somebody else posts the note.
        StrayPost,
    }

    /// A loaded helper whose events come from a script; `posted` returns
    /// false once the script is spent (the bound passed).
    struct Scripted {
        then: VecDeque<Then>,
        socket: bool,
        serving: bool,
        connections: usize,
        log: Option<&'static str>,
    }

    impl Scripted {
        fn new(then: &[Then], log: Option<&'static str>) -> Self {
            Self {
                then: then.iter().copied().collect(),
                socket: false,
                serving: false,
                connections: 0,
                log,
            }
        }
        fn happen(&mut self, e: Then) {
            match e {
                Then::Socket => self.socket = true,
                Then::Serves => (self.socket, self.serving) = (true, true),
                Then::StrayPost => {}
            }
        }
    }

    impl LoadedHelper for Scripted {
        fn posted(&mut self, _: Instant) -> bool {
            while let Some(e) = self.then.pop_front() {
                self.happen(e);
                if matches!(e, Then::Serves | Then::StrayPost) {
                    return true;
                }
            }
            false
        }
        fn answer(&mut self, _: Instant) -> Result<String, String> {
            self.connections += 1;
            match (self.socket, self.serving) {
                (false, _) => Err("connect: No such file or directory (os error 2)".into()),
                // launchd queues the connection; with no helper to accept it
                // the read runs to the bound.
                (true, false) => Err("no reply: Resource temporarily unavailable".into()),
                (true, true) => Ok("err not permitted".into()),
            }
        }
        fn last_words(&mut self) -> Option<String> {
            self.log.map(str::to_string)
        }
    }

    fn bound() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    /// The defect: install read the socket file right after `bootstrap`,
    /// before launchd had created it, and failed an install whose helper
    /// served moments later. The socket appearing late is still a helper
    /// that serves.
    #[test]
    fn a_socket_created_after_the_bootstrap_is_still_a_helper_that_serves() {
        let mut h = Scripted::new(&[Then::Socket, Then::Serves], None);
        assert_eq!(installed_helper_serves(&mut h, bound()), Ok(()));
        assert_eq!(
            h.connections, 1,
            "one connection, made once the helper said it serves"
        );
    }

    /// Anyone may post the note: a post with nothing answering waits for the
    /// helper's own.
    #[test]
    fn a_post_without_an_answer_waits_for_the_helper() {
        let mut h = Scripted::new(
            &[Then::StrayPost, Then::Socket, Then::StrayPost, Then::Serves],
            None,
        );
        assert_eq!(installed_helper_serves(&mut h, bound()), Ok(()));
        assert_eq!(h.connections, 3);
    }

    /// A helper that never serves fails the install with its own reason.
    #[test]
    fn a_helper_that_never_serves_fails_with_its_own_words() {
        let said = "launchd holds no Listener socket for this job: No such process (os error 3)";
        let mut h = Scripted::new(&[Then::Socket], Some(said));
        let err = installed_helper_serves(&mut h, bound()).unwrap_err();
        assert!(err.contains(said) && err.contains(SOCKET), "{err}");
        let mut h = Scripted::new(&[Then::StrayPost], None);
        let err = installed_helper_serves(&mut h, bound()).unwrap_err();
        assert!(
            err.contains("No such file or directory") && err.contains("wrote nothing"),
            "{err}"
        );
    }

    /// Guard: the install decides "the installed helper serves" here and
    /// nowhere else. It listens for the note before it loads the job (a post
    /// made before that would be lost), asks this function after, and reads
    /// no socket file.
    #[test]
    fn the_install_decides_only_through_installed_helper_serves() {
        let code = tunlion_source_scan::production(&tunlion_source_scan::source!("utun_helper.rs"));
        let install = &code[code.find("fn install(").expect("install")..];
        let install = &install[..install.find("\n}\n").expect("end of install")];
        let listen = install
            .find("Loaded::expect()")
            .expect("the install does not listen for the helper's word");
        let load = install
            .find("launchd::replace(")
            .expect("the install does not load the job");
        let decide = install
            .find("installed_helper_serves(")
            .expect("the install does not ask whether the helper serves");
        assert!(listen < load && load < decide, "listen, load, then decide");
        assert_eq!(
            code.matches("installed_helper_serves(").count(),
            1,
            "one decision site"
        );
        assert!(
            !code.contains(concat!("SOCKET).", "exists()")),
            "a read of the socket file decides again"
        );
        let ours =
            tunlion_source_scan::production(&tunlion_source_scan::source!("helper_serves.rs"));
        assert!(
            !ours.contains(concat!("sle", "ep(")),
            "the decision waits on events, not time"
        );
    }
}
