//! MASQUE CONNECT-IP (RFC 9484) for enrolled clients: a standard client joins this device's overlay
//! over HTTP/3 datagrams. Behind the `connect-ip` feature, so a build that does not serve it carries
//! no HTTP/3 stack. Design: docs/design/masque-connect-ip.md.
//!
//! Every access decision is the engine's (`tunlion_access`): what a client may reach is
//! [`view::reachable`], and each packet goes through the same filter as an overlay peer's. This
//! module holds no rule store; `tests/connect_ip_boundary.rs` fails if it grows one.

pub mod capsule;
pub mod credential;
pub mod host;
pub mod listener;
pub mod server;
pub mod tls;
pub mod view;

#[cfg(test)]
mod boundary {
    use tunlion_source_scan::{production, source};

    /// Every file of this module, as production text (its test modules cut).
    fn files() -> Vec<(&'static str, String)> {
        [
            ("credential.rs", source!("credential.rs")),
            ("listener.rs", source!("listener.rs")),
            ("tls.rs", source!("tls.rs")),
            ("host.rs", source!("host.rs")),
            ("server.rs", source!("server.rs")),
            ("mod.rs", source!("mod.rs")),
            ("capsule.rs", source!("capsule.rs")),
            ("view.rs", source!("view.rs")),
        ]
        .into_iter()
        .map(|(n, s)| (n, production(&s)))
        .collect()
    }

    /// The module decides nothing about access itself: no rule table of grants, routes or ports, no
    /// copy of the filter. It asks the engine. A second store of "what may this client reach" would
    /// be the prototype's `ClientRules` again, so its shape is refused here.
    #[test]
    fn this_module_holds_no_rule_store() {
        let banned = ["struct ClientRules", "struct Rules", "BTreeSet<Prefix>", "HashSet<Prefix>", "BTreeSet<u16>", "fn port_ok", "fn route_ok"];
        for (name, code) in files() {
            for b in banned {
                assert!(!code.contains(b), "{name} holds `{b}`: connect-ip keeps no rule store; ask the engine");
            }
        }
    }

    /// What a client may reach is asked of the engine in exactly one place.
    #[test]
    fn what_a_client_may_reach_is_asked_in_one_place() {
        let files = files();
        let asks = files.iter().filter(|(n, code)| *n != "view.rs" && code.contains("route_prefix_rank")).count();
        assert_eq!(asks, 0, "route_prefix_rank is asked only in view.rs");
        assert!(files.iter().find(|(n, _)| *n == "view.rs").unwrap().1.contains("route_prefix_rank"));
    }
}
