//! `tunlion set mesh-name <name>`: the mesh's own name for its devices, so a
//! device answers as `<device>.<name>` as well as by its bare name. One
//! owner-signed object for the whole mesh, queued like every owner change and
//! signed by `tunlion pending confirm`. Local: never published anywhere.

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
            "could not check whether '{}' is a public domain (no DNS answer); try again when this device is online",
            dns::canonical(name)
        )),
    }
}

pub(crate) fn set_cmd(name: &str, json: bool) -> Result<()> {
    let name = dns::canonical(name);
    // The pure rules first, so a bad label never costs a lookup.
    if let Some(why) = dns::mesh_name_problem(&name) {
        crate::bail_usage!("{why}");
    }
    if let Some(d) = dns::domain_taken(&name, &filament_peerloop::l3::host_domains_now()) {
        crate::bail_usage!("this device already resolves {d} on its own network; '{name}' would capture those names. Choose another mesh name");
    }
    if let Some(why) = refusal(&name, filament_peerloop::l3::public_domain_check(&name)) {
        crate::bail_usage!("{why}");
    }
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
        assert!(refusal("lab", Upstream::Unknown).unwrap().contains("could not check"));
        for bad in ["local", "a.b", "localhost", "-x", "123"] {
            assert!(refusal(bad, Upstream::Absent).is_some(), "{bad}");
        }
    }
}
