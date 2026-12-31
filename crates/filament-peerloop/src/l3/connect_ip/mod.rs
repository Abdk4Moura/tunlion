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
    const FILES: [(&str, &str); 8] = [
        ("credential.rs", include_str!("credential.rs")),
        ("listener.rs", include_str!("listener.rs")),
        ("tls.rs", include_str!("tls.rs")),
        ("host.rs", include_str!("host.rs")),
        ("server.rs", include_str!("server.rs")),
        ("mod.rs", include_str!("mod.rs")),
        ("capsule.rs", include_str!("capsule.rs")),
        ("view.rs", include_str!("view.rs")),
    ];

    /// The module decides nothing about access itself: no rule table of grants, routes or ports, no
    /// copy of the filter. It asks the engine. A second store of "what may this client reach" would
    /// be the prototype's `ClientRules` again, so its shape is refused here.
    #[test]
    fn this_module_holds_no_rule_store() {
        let banned = ["struct ClientRules", "struct Rules", "BTreeSet<Prefix>", "HashSet<Prefix>", "BTreeSet<u16>", "fn port_ok", "fn route_ok"];
        for (name, src) in FILES {
            // The test module itself names the banned words.
            let code = src.split("#[cfg(test)]").next().unwrap();
            for b in banned {
                assert!(!code.contains(b), "{name} holds `{b}`: connect-ip keeps no rule store; ask the engine");
            }
        }
    }

    /// What a client may reach is asked of the engine in exactly one place.
    #[test]
    fn what_a_client_may_reach_is_asked_in_one_place() {
        let asks = FILES.iter().filter(|(n, s)| *n != "view.rs" && s.split("#[cfg(test)]").next().unwrap().contains("route_prefix_allowed")).count();
        assert_eq!(asks, 0, "route_prefix_allowed is asked only in view.rs");
        assert!(FILES.iter().find(|(n, _)| *n == "view.rs").unwrap().1.contains("route_prefix_allowed"));
    }
}
