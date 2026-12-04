//! The command layer (design section 18): one definition per command drives
//! its flags and help (clap), its prompts and `--json` output (the `SPECS`
//! below, which the commands' help epilogues are), `tunlion schema`, and the
//! agent skill (`tunlion skill install` writes the reference generated here).
//!
//! clap's tree is the source for every command, flag and value; `SPECS` adds
//! what clap cannot carry: the examples first, the prompt each flag answers,
//! and the JSON shape. Nothing here is written twice, so nothing drifts.

use clap::CommandFactory;
use serde_json::{Value, json};

/// What clap cannot say about a command.
pub(crate) struct Spec {
    /// The command path after `tunlion`.
    pub(crate) path: &'static str,
    /// Examples, shown first in its help.
    pub(crate) examples: &'static [&'static str],
    /// Each prompt a terminal shows, and the flag that answers it without one.
    pub(crate) prompts: &'static [(&'static str, &'static str)],
    /// The `--json` output: field name and meaning.
    pub(crate) json: &'static [(&'static str, &'static str)],
}

const FLEET_JSON: &[(&str, &str)] = &[
    ("status", "\"signed\" (owner proof given now) or \"queued\" (waits for `tunlion pending confirm`)"),
    ("object_hash", "the signed object, when signed"),
    ("pending", "queue length, when queued"),
];

pub(crate) const SPECS: &[Spec] = &[
    Spec {
        path: "tag",
        examples: &["tunlion tag pop-os servers", "tunlion tag pop-os servers --queue   # an agent: a person confirms"],
        prompts: &[("Confirm with owner proof now? (n queues it)", "--queue, or --assertion-file <path>")],
        json: &[("action", "\"tag\""), ("device", "the device"), ("group", "the group"), ("status", "\"already\", \"signed\" or \"queued\"")],
    },
    Spec {
        path: "allow",
        examples: &[
            "tunlion allow laptops shell servers",
            "tunlion allow everyone files all --until revoked",
            "tunlion allow ana-laptop connect pop-os/jellyfin --until \"2026-12-21 08:27\"",
            "tunlion allow macs-macbook-pro shell pop-os --exception --until 1h   # past pop-os's never switch, passkey",
        ],
        prompts: &[
            ("Allow: <rule>? (a rule on this device, device layer)", "--yes"),
            ("Confirm with owner proof now? (n queues it)", "--queue, or --assertion-file <path>"),
        ],
        json: &[
            ("action", "\"allow\" or \"exception\""),
            ("layer", "\"device\" (signed by this device) or \"fleet\" (owner proof)"),
            ("rule", "the rule as one sentence"),
            ("until", "end time (UTC seconds), null for until revoked"),
            ("stopped_by", "switches that still refuse it on the target device"),
        ],
    },
    Spec {
        path: "block",
        examples: &["tunlion block pop-os shell   # on pop-os: its own switch; elsewhere: owner proof", "tunlion block pop-os shell --queue"],
        prompts: &[("Confirm with owner proof now? (n queues it)", "--queue, or --assertion-file <path>")],
        json: &[("action", "\"block\""), ("device", "the device"), ("verb", "files, folders or shell"), ("layer", "\"device\" or \"fleet\"")],
    },
    Spec {
        path: "unblock",
        examples: &["tunlion unblock pop-os shell   # only on pop-os"],
        prompts: &[],
        json: &[("action", "\"unblock\""), ("still_off", "a never set with owner proof keeps it off")],
    },
    Spec {
        path: "ask",
        examples: &["tunlion ask pop-os shell --for 1h", "tunlion ask pop-os/jellyfin --for 2h --note \"movie night\""],
        prompts: &[],
        json: &[("action", "\"ask\""), ("request_id", "the request's id (hash)"), ("until", "end time asked for")],
    },
    Spec {
        path: "requests approve",
        examples: &["tunlion requests approve 3f9a1c2b --for 1h", "tunlion requests approve 3f9a1c2b --queue   # for another device: a person confirms"],
        prompts: &[
            ("<answer>? (on the target device)", "--yes"),
            ("That is longer than asked. Grant the longer time?", "--widen"),
            ("Confirm with owner proof now? (n queues it)", "--queue, or --assertion-file <path>"),
        ],
        json: &[("action", "\"approve\" or \"deny\""), ("request_id", "the request"), ("layer", "\"device\" or \"fleet\""), ("answer", "the answer as one sentence")],
    },
    Spec {
        path: "devices",
        examples: &["tunlion devices pop-os", "tunlion devices pop-os --json"],
        prompts: &[],
        json: &[
            ("device", "its name"),
            ("groups", "the groups it is in"),
            ("lines", "[{subject, state: on|never|owner-closed, who: [{grantee, until}], exceptions}]"),
            ("ports", "\"explicit\" (only what is shared) or \"lan\""),
            ("recent", "its latest history entries"),
        ],
    },
    Spec {
        path: "setup",
        examples: &["tunlion setup", "tunlion setup --posture files --phrase-out ./phrase.txt --yes"],
        prompts: &[("What should your devices be able to do with each other?", "--posture files|folders|shell")],
        json: &[("posture", "files, folders or shell"), ("grants", "the verbs Everyone was granted")],
    },
    Spec {
        path: "schema",
        examples: &["tunlion schema", "tunlion schema | jq '.commands[].path'"],
        prompts: &[],
        json: &[("commands", "every command: path, about, args, json, prompts, examples"), ("verbs", "rule verbs"), ("targets", "rule target forms"), ("exit_codes", "code, name, meaning")],
    },
];

pub(crate) fn spec(path: &str) -> Option<&'static Spec> {
    SPECS.iter().find(|s| s.path == path)
}

/// A command's help epilogue: its examples, then its prompts and the flags
/// that answer them. clap shows it under the command's own help.
pub(crate) fn epilogue(path: &str) -> String {
    let Some(s) = spec(path) else { return String::new() };
    let mut out = String::from("EXAMPLES\n");
    for e in s.examples {
        out.push_str(&format!("  {e}\n"));
    }
    if !s.prompts.is_empty() {
        out.push_str("\nPROMPTS (each has a flag; without a terminal, a missing flag is refused, never waited on)\n");
        for (p, f) in s.prompts {
            out.push_str(&format!("  {p}\n      {f}\n"));
        }
    }
    out
}

pub(crate) const VERBS: &[(&str, &str)] = &[
    ("files", "send files"),
    ("folders", "open folders"),
    ("shell", "open a shell"),
    ("connect", "connect to a service (target <device>/<service> or a group of services)"),
    ("route:<cidr>", "route a prefix through the target (0.0.0.0/0: an exit node)"),
];

pub(crate) const TARGETS: &[(&str, &str)] = &[
    ("everyone | all", "from: the devices enrolled with owner proof; on: every device"),
    ("<device>", "a device by the name this device knows it by, or its key in hex"),
    ("<device>/<service>", "a service a device published"),
    ("<group> | group:<group>", "a group (of devices; of services for connect)"),
];

pub(crate) const EXIT_CODES: &[(i32, &str, &str)] = &[
    (0, "ok", "done"),
    (1, "other", "anything not classified below"),
    (2, "usage", "bad arguments, or a prompt with no terminal: the message names the flag to pass"),
    (3, "unknown-device", "no such device here"),
    (4, "denied", "refused by a rule, a switch, or the store"),
    (5, "still-relayed", "reach --until-direct timed out on a relay"),
    (6, "unreachable", "the peer did not answer"),
    (7, "network", "the tunlion server cannot be reached"),
    (8, "partial", "some of the work landed"),
    (9, "no-identity", "no identity or access store yet: run `tunlion setup` (or init)"),
    (12, "local-resource", "this machine ran out of disk, files or memory"),
    (13, "tls-certificate", "the server's certificate was not trusted here"),
];

/// The commands whose output `--json` is, read from the global flag's help,
/// which `json_help_lists_exactly_the_supported_commands` pins to dispatch.
fn json_commands(root: &clap::Command) -> Vec<String> {
    let help = root
        .get_arguments()
        .find(|a| a.get_id() == "json")
        .and_then(|a| a.get_long_help().or(a.get_help()))
        .map(|h| h.to_string())
        .unwrap_or_default();
    let Some(list) = help.split("supports it:").nth(1) else { return Vec::new() };
    let list = list.split('.').next().unwrap_or("");
    list.replace(" and ", ", ")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn args_json(c: &clap::Command) -> Vec<Value> {
    c.get_arguments()
        .filter(|a| !a.is_hide_set() && a.get_id() != "help" && a.get_id() != "version")
        .map(|a| {
            let values: Vec<String> = a.get_possible_values().iter().map(|v| v.get_name().to_string()).collect();
            json!({
                "name": a.get_id().as_str(),
                "long": a.get_long().map(|l| format!("--{l}")),
                "short": a.get_short().map(|s| format!("-{s}")),
                "positional": a.is_positional(),
                "required": a.is_required_set(),
                "takes_value": a.get_action().takes_values(),
                "values": values,
                "help": a.get_help().map(|h| h.to_string()),
                "global": a.is_global_set(),
            })
        })
        .collect()
}

fn walk(c: &clap::Command, prefix: &str, json_cmds: &[String], out: &mut Vec<Value>) {
    for sc in c.get_subcommands().filter(|s| !s.is_hide_set()) {
        let path = if prefix.is_empty() { sc.get_name().to_string() } else { format!("{prefix} {}", sc.get_name()) };
        let spec = spec(&path);
        out.push(json!({
            "path": path,
            "about": sc.get_about().map(|a| a.to_string()),
            "args": args_json(sc),
            "json": json_cmds.iter().any(|j| *j == path || path.starts_with(&format!("{j} "))),
            "examples": spec.map(|s| s.examples.to_vec()).unwrap_or_default(),
            "prompts": spec.map(|s| s.prompts.iter().map(|(p, f)| json!({"prompt": p, "flag": f})).collect::<Vec<_>>()).unwrap_or_default(),
            "output": spec.map(|s| s.json.iter().map(|(k, v)| json!({"field": k, "meaning": v})).collect::<Vec<_>>()).unwrap_or_default(),
        }));
        walk(sc, &path, json_cmds, out);
    }
}

/// `tunlion schema` (also `tunlion help --json`): every command, flag, verb,
/// target form, JSON shape and exit code, from the one definition.
pub(crate) fn schema() -> Value {
    let mut root = crate::Cli::command();
    root.build();
    let json_cmds = json_commands(&root);
    let mut commands = Vec::new();
    walk(&root, "", &json_cmds, &mut commands);
    json!({
        "ok": true,
        "schema_version": 1,
        "binary": "tunlion",
        "version": env!("CARGO_PKG_VERSION"),
        "global_args": args_json(&root).into_iter().filter(|a| a["global"] == true).collect::<Vec<_>>(),
        "commands": commands,
        "verbs": VERBS.iter().map(|(v, m)| json!({"verb": v, "meaning": m})).collect::<Vec<_>>(),
        "targets": TARGETS.iter().map(|(t, m)| json!({"form": t, "meaning": m})).collect::<Vec<_>>(),
        "exit_codes": EXIT_CODES.iter().map(|(c, n, m)| json!({"code": c, "name": n, "meaning": m})).collect::<Vec<_>>(),
        "non_interactive": "No prompt ever blocks without a terminal: it fails fast (exit 2) and names the flag to pass. Owner changes from an agent are queued (--queue) and a person confirms them with `tunlion pending confirm`.",
    })
}

/// The skill's command reference, generated from `schema()` so the installed
/// skill never drifts from the binary.
pub(crate) fn skill_reference() -> String {
    let s = schema();
    let mut out = String::from(
        "\n## Command reference (generated by this binary; `tunlion schema` has it as JSON)\n\n",
    );
    out.push_str("Without a terminal no prompt waits: a missing answer is exit 2 naming the flag. \
                  Owner changes from an agent: add `--queue`; a person confirms with `tunlion pending confirm`.\n\n");
    for c in s["commands"].as_array().into_iter().flatten() {
        let path = c["path"].as_str().unwrap_or("");
        let about = c["about"].as_str().unwrap_or("");
        let flags: Vec<String> = c["args"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["global"] != true)
            .map(|a| match a["long"].as_str() {
                Some(l) => l.to_string(),
                None => format!("<{}>", a["name"].as_str().unwrap_or("arg")),
            })
            .collect();
        let json_mark = if c["json"] == true { " · --json" } else { "" };
        out.push_str(&format!("- `tunlion {path}` {}{json_mark}: {about}\n", flags.join(" ")));
        for e in c["examples"].as_array().into_iter().flatten() {
            out.push_str(&format!("  - `{}`\n", e.as_str().unwrap_or("")));
        }
        for p in c["prompts"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "  - prompt \"{}\" is answered by `{}`\n",
                p["prompt"].as_str().unwrap_or(""),
                p["flag"].as_str().unwrap_or("")
            ));
        }
    }
    out.push_str("\nExit codes: ");
    let codes: Vec<String> = EXIT_CODES.iter().map(|(c, n, _)| format!("{c} {n}")).collect();
    out.push_str(&codes.join(", "));
    out.push('\n');
    out
}

/// `tunlion schema`.
pub(crate) fn schema_cmd() -> anyhow::Result<()> {
    crate::ui::json_out(&schema());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spec_names_a_real_command_and_its_flags() {
        let s = schema();
        let paths: Vec<&str> = s["commands"].as_array().unwrap().iter().map(|c| c["path"].as_str().unwrap()).collect();
        for spec in SPECS {
            assert!(paths.contains(&spec.path), "spec for `{}` names no command", spec.path);
            let c = s["commands"].as_array().unwrap().iter().find(|c| c["path"] == spec.path).unwrap();
            let mut flags: Vec<String> = c["args"].as_array().unwrap().iter().filter_map(|a| a["long"].as_str().map(String::from)).collect();
            flags.extend(s["global_args"].as_array().unwrap().iter().filter_map(|a| a["long"].as_str().map(String::from)));
            for (_, f) in spec.prompts {
                for word in f.split_whitespace().filter(|w| w.starts_with("--")) {
                    let w = word.trim_end_matches(',');
                    assert!(flags.iter().any(|x| x == w), "`{}`: prompt flag {w} does not exist", spec.path);
                }
            }
        }
    }

    #[test]
    fn the_schema_covers_every_visible_command_and_the_new_ones() {
        let s = schema();
        let paths: Vec<&str> = s["commands"].as_array().unwrap().iter().map(|c| c["path"].as_str().unwrap()).collect();
        for p in ["tag", "allow", "block", "unblock", "ask", "requests approve", "schema", "setup", "pending confirm"] {
            assert!(paths.contains(&p), "schema misses `{p}`");
        }
        let allow = s["commands"].as_array().unwrap().iter().find(|c| c["path"] == "allow").unwrap();
        assert_eq!(allow["json"], true, "allow takes --json");
        assert!(allow["args"].as_array().unwrap().iter().any(|a| a["long"] == "--queue"));
    }

    #[test]
    fn exit_codes_match_exit_codes_rs() {
        let mut want: Vec<i32> = crate::exit_codes::ExitKind::ALL.iter().map(|k| k.code()).collect();
        want.push(0);
        want.sort();
        let mut got: Vec<i32> = EXIT_CODES.iter().map(|(c, _, _)| *c).collect();
        got.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn the_generated_skill_reference_lists_every_command() {
        let r = skill_reference();
        for c in schema()["commands"].as_array().unwrap() {
            assert!(r.contains(&format!("`tunlion {}", c["path"].as_str().unwrap())), "{c}");
        }
        assert!(r.contains("--queue"));
    }
}
