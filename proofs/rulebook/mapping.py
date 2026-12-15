"""Decisions of the rule book and where the code takes them.

`dns_register`: one adapter per OS puts the mesh domain and the bare search
domain in front of the system resolver. On Linux it is systemd-resolved over
D-Bus (org.freedesktop.resolve1 Manager), never a subprocess:

  SetLinkDefaultRoute(link, false)    first: never a default DNS route
  SetLinkDNS(link, [(AF_INET6, responder)])
  SetLinkDomains(link, [(~mesh, routing)..., (b.mesh, search)])
  RevertLink(link)                    on withdraw, and when a step fails

A non-root caller is allowed by the polkit rule the system install writes,
before it restarts the unit. `no_code_spawns_the_resolver_cli` guards that
nothing shells out to the resolver's command-line tool.
"""
MAPPING = {
    "dns_register": {
        "linux": "crates/filament-peerloop/src/l3/resolve1.rs",
        "plan": "resolve1::plan",
        "caller": "crates/filament-peerloop/src/l3/names_svc.rs: register",
        "polkit": "cli/src/platform/service.rs: polkit_resolved_rule",
        "install": "cli/src/install_service.rs: SYSTEM_ACTIVATE (ends in restart)",
        "guard": "resolve1::tests::no_code_spawns_the_resolver_cli",
    },
}
