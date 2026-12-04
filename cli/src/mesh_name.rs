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
            "could not check whether '{n}' is a public domain: neither this network's resolver nor the public resolvers ({}) answered. Try again online, or, if you are sure it is not a public domain: tunlion set mesh-name {n} --unchecked",
            filament_peerloop::l3::PUBLIC_RESOLVERS.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", "),
            n = dns::canonical(name)
        )),
    }
}

/// Every check a new mesh name passes, cheapest first: the pure rules, this
/// host's own domains, then the upstream DNS. `Err((why, offline))`, where
/// `offline` means the upstream could not be asked.
pub(crate) fn check(name: &str, unchecked: bool) -> std::result::Result<String, (String, bool)> {
    let name = dns::canonical(name);
    // The pure rules first, so a bad label never costs a lookup.
    if let Some(why) = dns::mesh_name_problem(&name) {
        return Err((why, false));
    }
    if let Some(d) = dns::domain_taken(&name, &filament_peerloop::l3::host_domains_now()) {
        return Err((format!("this device already resolves {d} on its own network; '{name}' would capture those names. Choose another mesh name"), false));
    }
    let upstream = match filament_peerloop::l3::public_domain_check(&name) {
        // Only an unanswered check is overridden; a positive answer never is.
        Upstream::Unknown if unchecked => Upstream::Absent,
        v => v,
    };
    match refusal(&name, upstream) {
        Some(why) => Err((why, upstream == Upstream::Unknown)),
        None => Ok(name),
    }
}

/// Friendly mesh names `tunlion setup` offers, in order.
const SUGGESTIONS: &[&str] = &["lion", "den", "pride", "savanna", "burrow"];

/// The first suggestion that passes the pure rules and is not one of
/// `refused`. Pure.
pub(crate) fn suggestion(refused: &[String]) -> Option<&'static str> {
    SUGGESTIONS.iter().copied().find(|s| dns::mesh_name_problem(s).is_none() && !refused.iter().any(|r| r == s))
}

/// `tunlion setup`: the mesh name to sign with the mesh. `--mesh-name` is
/// checked and refused outright; interactively, a friendly name is offered
/// (Enter takes it) and a refused one is asked again. Without either, or
/// when the names cannot be checked (offline), none is set: bare names
/// still work, and `tunlion set mesh-name` sets one later.
pub(crate) fn choose_at_setup(arg: Option<&str>, interactive: bool) -> Result<Option<String>> {
    if let Some(a) = arg {
        return match check(a, false) {
            Ok(n) => Ok(Some(n)),
            Err((why, _)) => crate::bail_usage!("--mesh-name: {why}"),
        };
    }
    if !interactive {
        return Ok(None);
    }
    crate::ui::say("");
    crate::ui::say("Name this mesh. Devices answer by their own name (`ssh dovm`) and as <device>.<mesh name>.");
    let mut refused: Vec<String> = Vec::new();
    loop {
        let offer = suggestion(&refused);
        let prompt = match offer {
            Some(o) => format!("  Mesh name [{o}]: "),
            None => "  Mesh name: ".to_string(),
        };
        let typed = dns::canonical(&crate::prompt_line(&prompt)?);
        let Some(name) = (if typed.is_empty() { offer.map(str::to_string) } else { Some(typed) }) else { continue };
        match check(&name, false) {
            Ok(n) => return Ok(Some(n)),
            Err((why, true)) => {
                crate::ui::say(&format!("  {why}"));
                crate::ui::say("  No mesh name for now: bare names still work. Set one later with `tunlion set mesh-name <name>`.");
                return Ok(None);
            }
            Err((why, false)) => {
                crate::ui::say(&format!("  {why}"));
                refused.push(name);
            }
        }
    }
}

pub(crate) fn set_cmd(name: &str, unchecked: bool, json: bool) -> Result<()> {
    let name = match check(name, unchecked) {
        Ok(n) => n,
        Err((why, _)) => crate::bail_usage!("{why}"),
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
    fn setup_offers_a_friendly_name_and_moves_past_a_refused_one() {
        assert_eq!(suggestion(&[]), Some("lion"));
        assert_eq!(suggestion(&["lion".into()]), Some("den"));
        let all: Vec<String> = SUGGESTIONS.iter().map(|s| s.to_string()).collect();
        assert_eq!(suggestion(&all), None);
        for s in SUGGESTIONS {
            assert_eq!(dns::mesh_name_problem(s), None, "{s}");
        }
    }

    #[test]
    fn a_mesh_name_is_a_private_label() {
        assert_eq!(refusal("home-lab", Upstream::Absent), None);
        assert_eq!(refusal("Home-Lab.", Upstream::Absent), None);
        assert!(refusal("dev", Upstream::Resolves).unwrap().contains("public domain"));
        let why = refusal("lab", Upstream::Unknown).unwrap();
        assert!(why.contains("could not check") && why.contains("1.1.1.1, 9.9.9.9"), "{why}");
        assert!(why.contains("tunlion set mesh-name lab --unchecked"), "{why}");
        for bad in ["local", "a.b", "localhost", "-x", "123"] {
            assert!(refusal(bad, Upstream::Absent).is_some(), "{bad}");
        }
    }
}
