//! `tunlion set mesh-name <name>`: an optional local mesh name for the mesh, so a device
//! answers as `<device>.<name>` as well as `<device>.<mesh label>` and its bare
//! name. The label (from the mesh root) always resolves; the local mesh name never
//! replaces it. One owner-signed object for the whole mesh, queued like every
//! owner change and signed by `tunlion pending confirm`. Local: never
//! published anywhere.

use anyhow::Result;
use filament_peerloop::l3::dns::{self, Upstream};
use tunlion_objects::Object;

/// Why `name` cannot be the mesh name, given what the upstream DNS said about
/// it as a domain. Pure.
pub(crate) fn refusal(name: &str, upstream: Upstream) -> Option<String> {
    if let Some(why) = dns::mesh_name_problem(name) {
        return Some(why);
    }
    match upstream {
        Upstream::Absent => None,
        Upstream::Resolves => Some(format!(
            "'{}' is a public domain: every name under it belongs to the internet, so it cannot name this mesh",
            dns::canonical(name)
        )),
        Upstream::Unknown => Some(format!(
            "could not check whether '{n}' is a public domain: neither this network's resolver nor the public resolvers ({}) answered, so it is refused. Try again when this device is online",
            filament_peerloop::l3::PUBLIC_RESOLVERS.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", "),
            n = dns::canonical(name)
        )),
    }
}

/// Every check a new mesh name passes, cheapest first: the pure rules, this
/// host's own domains, then the upstream DNS.
pub(crate) fn check(name: &str) -> std::result::Result<String, String> {
    let name = dns::canonical(name);
    // The pure rules first, so a bad label never costs a lookup.
    if let Some(why) = dns::mesh_name_problem(&name) {
        return Err(why);
    }
    if let Some(d) = dns::domain_taken(&name, &filament_peerloop::l3::host_domains_now()) {
        return Err(format!("this device already resolves {d} on its own network; '{name}' would capture those names. Choose another mesh name"));
    }
    let upstream = filament_peerloop::l3::public_domain_check(&name);
    match refusal(&name, upstream) {
        Some(why) => Err(why),
        None => Ok(name),
    }
}

pub(crate) fn set_cmd(name: &str, json: bool) -> Result<()> {
    let name = match check(name) {
        Ok(n) => n,
        Err(why) => crate::bail_usage!("{why}"),
    };
    let config_dir = crate::settings::config_dir();
    let obj = Object::MeshName { name: name.clone(), at: crate::identity::now_secs() };
    crate::owner_proof::queue_pending(&config_dir, &obj, json)?;
    if !json {
        crate::ui::say(&format!(
            "  Run `tunlion pending confirm` to sign it. Then every device answers as <device>.{name}, and by its bare name."
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mesh_name_is_a_private_label() {
        assert_eq!(refusal("home-lab", Upstream::Absent), None);
        assert_eq!(refusal("Home-Lab.", Upstream::Absent), None);
        assert!(refusal("dev", Upstream::Resolves).unwrap().contains("public domain"));
        let why = refusal("lab", Upstream::Unknown).unwrap();
        assert!(why.contains("could not check") && why.contains("1.1.1.1, 9.9.9.9"), "{why}");
        assert!(why.contains("so it is refused") && !why.contains("--"), "{why}");
        for bad in ["local", "a.b", "localhost", "-x", "123"] {
            assert!(refusal(bad, Upstream::Absent).is_some(), "{bad}");
        }
    }
}
