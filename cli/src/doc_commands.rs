//! The doc gate: every `tunlion ...` command the README, the skills, the
//! temporary-access doc and the website show must be accepted by this build.
//!
//! Each command is parsed by the real argument parser. An `add` command also
//! goes through `add_plan`, the decision `add` itself acts on before any prompt
//! or code, so a flag combination the docs show that `add` would refuse fails
//! here. The README's temporary-access lines must plan temporary access with a
//! shell that ends. Commands that need a network or a peer are not run: what
//! this proves is that nothing shown is refused as usage.
#![cfg(test)]

use clap::{CommandFactory, Parser};

/// Every place a user reads a command, relative to the repository root.
const SOURCES: &[&str] = &[
    "README.md",
    "cli/skills/tunlion/SKILL.md",
    "lab/skill/SKILL.md",
    "cli/docs/temporary-access.md",
    "frontend/public/about.html",
    "frontend/public/faq.html",
    "frontend/public/demos.html",
    "frontend/src/ui/Tunlion.jsx",
    "frontend/src/ui/WebTerminal.jsx",
    "frontend/src/dashboard/Dashboard.jsx",
];

/// The explicit marker for a mention that names a command rather than showing
/// a runnable example ("owner proof, `tunlion pending add grant`").
const NAMES_MD: &str = "<!--names-->";
const NAMES_JSX: &str = "{/*names*/}";
/// Every marked mention, so a new one is a reviewed change, not a quiet skip.
const NAMES: &[(&str, usize)] = &[
    ("cli/skills/tunlion/SKILL.md", 2),
    ("frontend/src/dashboard/Dashboard.jsx", 2),
    ("frontend/public/about.html", 5),
];

/// Lines whose documented meaning is temporary access with a shell.
const TEMPORARY: &[&str] = &[
    "tunlion add --allow shell --expires 10m",
    "tunlion add guest --allow shell --expires 10m",
];

fn root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

/// `tunlion ...` candidates in a text: fenced code lines and inline code in
/// Markdown, `<code>` and string literals in HTML and JSX.
fn candidates(text: &str, markdown: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut fenced = false;
    for line in text.lines() {
        if markdown && line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if markdown && fenced {
            let line = line.trim().trim_start_matches("$ ");
            if line.starts_with("tunlion ") { out.push(line.to_string()); }
            continue;
        }
        // Inline: after a backtick, quote or <code>, up to the closing one.
        let mut rest = line;
        while let Some(at) = rest.find("tunlion ") {
            let pre = &rest[..at];
            let tail = &rest[at..];
            let opener = match pre.chars().last() {
                Some('`') => Some('`'),
                Some('\'') if !markdown => Some('\''),
                Some('"') if !markdown => Some('"'),
                Some('>') if pre.ends_with("<code>") => Some('<'),
                // A terminal hint inside a template literal: "...\r\n  tunlion add ..."
                _ if !markdown && pre.trim_end_matches(' ').ends_with("\\n") => Some('`'),
                _ => None,
            };
            if let Some(close) = opener {
                let end = tail.find(close).unwrap_or(tail.len());
                // A mention marked as naming a command (not showing one to
                // run) is skipped; every use is listed in NAMES below and the
                // test checks that list against the documents.
                let after = tail[end..].trim_start_matches('`').trim_start_matches("</code>");
                if !(after.starts_with(NAMES_MD) || after.starts_with(NAMES_JSX)) {
                    out.push(tail[..end].to_string());
                }
            }
            rest = &tail["tunlion ".len()..];
        }
    }
    out
}

/// A runnable argv for a shown command, or None when it is prose or a
/// template that cannot stand alone.
fn argv(shown: &str) -> Option<Vec<String>> {
    let mut line = shown.replace("\\r\\n", " ");
    for cut in [" #", " &&", " |", " ;", "  ·", " ·", "$("] {
        if let Some(at) = line.find(cut) { line.truncate(at); }
    }
    let line = line.trim().trim_end_matches(['.', ',', ':']);
    if line.contains("...") || line.contains('\u{2026}') || line.contains('[') { return None; }
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => word.push(c),
            (None, '"' | '\'') => quote = Some(c),
            (None, c) if c.is_whitespace() => { if !word.is_empty() { words.push(std::mem::take(&mut word)); } }
            (None, c) => word.push(c),
        }
    }
    if quote.is_some() { return None; }
    if !word.is_empty() { words.push(word); }
    // Each `<placeholder>` inside a word becomes a plausible value of its kind.
    let sample = |name: &str| match name {
        "file" | "path" => "inv.txt",
        "code" => "brave-otter-3141",
        "port" | "n" | "count" | "lport" => "8080",
        _ => "laptop",
    };
    let words = words.into_iter().map(|w| {
        let mut out = String::new();
        let mut rest = w.as_str();
        while let (Some(open), Some(close)) = (rest.find('<'), rest.find('>')) {
            if close < open { break; }
            out.push_str(&rest[..open]);
            out.push_str(sample(&rest[open + 1..close]));
            rest = &rest[close + 1..];
        }
        out.push_str(rest);
        out
    }).collect::<Vec<_>>();
    (words.len() >= 2).then_some(words)
}

#[test]
fn every_shown_command_is_accepted() {
    let verbs: std::collections::BTreeSet<String> = crate::Cli::command()
        .get_subcommands()
        .flat_map(|c| std::iter::once(c.get_name().to_string()).chain(c.get_all_aliases().map(str::to_string)))
        .collect();
    let now = 1_790_000_000;
    let (mut checked, mut failures, mut temporary) = (0, Vec::new(), Vec::new());
    for source in SOURCES {
        let text = std::fs::read_to_string(root().join(source)).unwrap_or_else(|e| panic!("{source}: {e}"));
        for shown in candidates(&text, source.ends_with(".md")) {
            let Some(args) = argv(&shown) else { continue };
            // Prose that starts with the name ("tunlion works", "tunlion isn't")
            // is not a command.
            if !verbs.contains(&args[1]) { continue; }
            checked += 1;
            let cli = match crate::Cli::try_parse_from(&args) {
                Ok(cli) => cli,
                Err(e) => { failures.push(format!("{source}: `{shown}`: {}", e.kind())); continue; }
            };
            if let Some(crate::Cmd::Add { who, allow, expires, for_, name, word, reuse, out, via, nearby, .. }) = cli.cmd {
                let add = crate::add_for::AddArgs {
                    who: who.as_deref(), for_: for_.as_deref(), name: name.as_deref(), word: word.as_deref(),
                    allow: &allow, expires: expires.as_deref(), reuse: reuse.as_deref(), out: out.is_some(),
                    via: via.as_deref(), nearby,
                };
                match crate::add_for::add_plan(add, now) {
                    Err(e) => failures.push(format!("{source}: `{shown}`: {e}")),
                    Ok(crate::add_for::AddPlan::Temporary(spec, lifetime)) => {
                        assert!(spec.shell && matches!(lifetime, filament_peerloop::access::Lifetime::ExpiresAt(at) if at > now), "{shown}");
                        temporary.push(args.join(" "));
                    }
                    Ok(crate::add_for::AddPlan::PairOrInvite) => {}
                }
            }
        }
    }
    assert!(failures.is_empty(), "commands shown to users are refused:\n{}", failures.join("\n"));
    for source in SOURCES {
        let text = std::fs::read_to_string(root().join(source)).unwrap();
        let marked = text.matches(NAMES_MD).count() + text.matches(NAMES_JSX).count();
        let listed = NAMES.iter().find(|(s, _)| s == source).map_or(0, |(_, n)| *n);
        assert_eq!(marked, listed, "{source}: mentions marked as naming a command changed; update NAMES");
    }
    for line in TEMPORARY {
        assert!(temporary.iter().any(|t| t == line), "`{line}` must plan temporary access; planned temporary: {temporary:?}");
    }
    // The gate saw the documents, not an empty set.
    assert!(checked >= 40, "only {checked} commands found");
}

#[test]
fn extraction_finds_fenced_inline_and_markup_commands() {
    let md = "x `tunlion add --for device` y\n```sh\ntunlion add --allow shell --expires 10m   # note\n```\n";
    let got: Vec<_> = candidates(md, true).iter().filter_map(|c| argv(c)).map(|a| a.join(" ")).collect();
    assert_eq!(got, ["tunlion add --for device", "tunlion add --allow shell --expires 10m"]);
    let jsx = "term.write(`pair again:\\r\\n  tunlion add --for person --allow transfer,shell\\r\\n`) <code>tunlion add --for runner</code>";
    let got: Vec<_> = candidates(jsx, false).iter().filter_map(|c| argv(c)).map(|a| a.join(" ")).collect();
    assert_eq!(got, ["tunlion add --for person --allow transfer,shell", "tunlion add --for runner"]);
    assert_eq!(argv("tunlion add <name> --out <file> --json").unwrap().join(" "), "tunlion add laptop --out inv.txt --json");
    assert_eq!(argv("tunlion forward <device>:<port> --lport <n>  # note").unwrap().join(" "), "tunlion forward laptop:8080 --lport 8080");
    let marked = "<code>tunlion forward</code><!--names--> and `tunlion shell`<!--names-->";
    assert!(candidates(marked, false).is_empty() && candidates(marked, true).is_empty());
}
