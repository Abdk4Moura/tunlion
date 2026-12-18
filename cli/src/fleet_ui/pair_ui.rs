// Surface 2: `pair` same-vs-inter-user flows.
//
// Pure render functions for the pairing UX: same-person vs someone-else banners,
// PAKE spoken-words screen, inter-user per-cap/direction/expiry form, non-TTY refusal.

use crate::ui::{self, Tone};
use super::{double_rule, meta};
use filament_pair::words::SpokenSas;

/// The screen shown when the other device turns out to be one of yours.
///
/// Plain words, in the prototype's "you can" shape, and only what the engine
/// actually grants a same-owner device without an explicit grant (see
/// `filament_cap::is_scoped_default_action`: transfer into the inbox and a
/// read-only mount of the share root; shell, writes and routes stay deliberate).
/// It is a statement, not a dialog: the pairing continues on its own, so no
/// button-shaped text that pressing would do nothing about.
pub fn render_same_person_banner(device_name: &crate::device_names::DeviceAddr) -> String {
    let ok = ui::paint(Tone::Ok, ui::glyph_ok());
    format!(
        "\n  {head}\n\n  {you}\n    {ok} Send each other files\n    {ok} Read your shared folder\n    {ok} Reach ports you choose to expose\n\n  {later}",
        head = ui::paint(Tone::Bold, &format!("{device_name} is one of your devices", device_name = device_name.shown())),
        you = "Your devices can",
        later = ui::paint(
            Tone::Dim,
            "Opening a shell or changing files needs your OK on that device first.",
        ),
    )
}

/// The receipt once one of your own devices is connected.
pub fn render_same_person_success(device_name: &crate::device_names::DeviceAddr) -> String {
    format!(
        "  {ok} {name} connected \u{b7} your devices\n\n  {next}\n    tunlion send <file> --to {word}\n    tunlion devices",
        ok = ui::paint(Tone::Ok, ui::glyph_ok()),
        name = ui::paint(Tone::Bold, device_name.address_form()),
        next = ui::paint(Tone::Dim, "Next time, from here:"),
        word = crate::refusal::word(device_name.address_form()),
    )
}

/// Render the someone-else banner.
pub fn render_someone_else_banner() -> String {
    format!(
        "{rule}\n{banner}\n{rule}\n\n{msg}",
        rule = ui::paint(Tone::Warn, double_rule()),
        banner = format!("  {}  SOMEONE ELSE  /  not your identity", ui::paint(Tone::Warn, ui::glyph_extern())),
        msg = ui::paint(Tone::Dim, "  This is not you. Nothing is shared yet; you decide exactly what, and for how long."),
    )
}

/// Render the PAKE spoken-words screen.
///
/// Takes a [`SpokenSas`], never a `&[&str]`, so the pairing code cannot be
/// passed here. That type has no constructor: the only legitimate one derives
/// from the completed transcript and has not been designed. So this function is
/// currently uncallable BY CONSTRUCTION, which is the intent. The screen must
/// not render until there is a real short authentication string behind it.
pub fn render_pake_words(sas: &SpokenSas) -> String {
    let words_str = sas.words().join(" · ");
    format!(
        "{prompt}\n\n     {words}\n\n{confirm}\n{fingerprint}",
        prompt = "  Say these three words out loud. They must hear the SAME three, in this order.",
        words = ui::paint(Tone::Bold, &words_str),
        confirm = format!(
            "   Do they hear exactly these?\n        {}        {}",
            ui::paint(Tone::Bold, "[ Yes, they match ]"),
            ui::paint(Tone::Err, "[ No / stop ]")
        ),
        fingerprint = ui::paint(Tone::Dim, "  Fingerprint 7f3a 9c21 4b...  [compare]  / informational; the words are the trust."),
    )
}

/// Render the PAKE mismatch (No / stop) message.
pub fn render_pake_mismatch() -> String {
    format!(
        "{err} Stopped. If the words didn't match, someone may be in the middle. Don't retry\n  on the same channel. Get a fresh code from them and try again.",
        err = ui::paint(Tone::Err, ui::glyph_err()),
    )
}

/// Render the inter-user per-cap + direction + expiry form (after "Yes, they match").
pub fn render_inter_user_form(peer_name: &crate::device_names::DeviceAddr) -> String {
    format!(
        "{ok} Words matched. What may \"{peer_name}\" do, and for how long?\n\n\
         {send} {port}\n\
         {read} {shell}\n\
         Direction:  {dir_out}    {dir_both}\n\
         Ends in:    [ 1h ]  <---o----->   (max 24h)\n\n\
         {rule}\n\
         {can}\n\
         {cannot}\n\
         {meta}\n\n\
         {grant}   {cancel}",
        ok = ui::paint(Tone::Ok, ui::glyph_ok()),
        send = "   [ ] send me files",
        port = "[ ] reach my port [ 8080 ]",
        read = "   [ ] read-only ~/share",
         shell = format!("[ ] {} {}", filament_peerloop::owner_words::capability_name("shell"), ui::paint(Tone::Warn, ui::glyph_warn())),
        dir_out = ui::paint(Tone::Dim, "(o)"),
        dir_both = format!("{} both ways", ui::paint(Tone::Dim, "( )")),
        rule = super::rule(),
        can = format!("  {} {}: send files", ui::paint(Tone::Ok, ui::glyph_ok()), peer_name.shown()),
        cannot = format!(
            "  {} you -> {}: nothing / {} cannot shell, mount, or reach other ports",
            ui::paint(Tone::Err, ui::glyph_err()),
            peer_name.shown(),
            peer_name.shown()
        ),
        meta = meta(&format!("{} external / one-way / expires 14:41 (in 1h) / no auto-renew", ui::glyph_extern())),
        grant = ui::paint(Tone::Bold, "[ Grant ]"),
        cancel = ui::paint(Tone::Dim, "[ Cancel ]"), peer_name = peer_name.shown())
}

/// Render the inter-user success message.
pub fn render_inter_user_success(peer_name: &crate::device_names::DeviceAddr, cap: &str, expiry: &str) -> String {
    // This used to echo `tunlion grant <peer> <cap> --for <expiry>`. `grant`
    // has no --for (or any expiry) flag, so the echoed "equivalent command"
    // was a usage error, and no grant invocation reproduces a bounded grant.
    // Echoing nothing is honest; echoing a command that does not parse is not.
    let echo = String::new();
    format!(
        "{ok} {peer_name} can {cap_label} until {expiry}. It ends on its own; no cleanup needed.\n{echo}",
        ok = ui::paint(Tone::Ok, ui::glyph_ok()),
        cap_label = if cap == "shell" { "act as you through a shell (OWNER-EQUIVALENT)" } else { cap },
        echo = echo, peer_name = peer_name.shown())
}

/// Non-TTY refusal: add is interactive.
pub fn err_pair_interactive() -> (String, i32) {
    // Built from lines rather than one continued literal: a `\`-continuation
    // carries the source indentation into the output, which is how this message
    // came to be printed with fifteen leading spaces on some lines and two on
    // others. Text the user reads should be laid out where you can see it.
    let lines = [
        format!(
            "{} `add` with no arguments needs a person at both ends: it reads a code out for",
            ui::paint(Tone::Err, ui::glyph_err())
        ),
        "  someone to type. In a script, write an invitation they claim later instead:".to_string(),
        String::new(),
        // EVERY ONE OF THESE RUNS. This used to suggest `tunlion add --for
        // device`, which fails with this very message because --out is required
        // too, so the error told you to run the thing that produced it.
        format!("  {}      a device you own", ui::paint(Tone::Brand, "tunlion add laptop --out laptop.invite")),
        format!("  {}  someone else", ui::paint(Tone::Brand, "tunlion add --for person --out alice.invite")),
        format!("  {}        a CI runner", ui::paint(Tone::Brand, "tunlion add --for runner --out ci.key")),
        String::new(),
        format!(
            "  A bare name means a device you own. They claim it with:  {}",
            ui::paint(Tone::Brand, "tunlion join <file>")
        ),
    ];
    (lines.join("\n"), super::EXIT_BAD_ARG)
}

/// Non-TTY refusal for `add` WITH arguments that still chose a spoken code
/// (`add laptop --via code`). It used to print the message above, which opens
/// "`add` with no arguments" at someone who had just typed three. Same advice,
/// addressed to what they actually ran: keep their name, swap only the
/// transport, or choose the words so a script can hand them over.
pub fn err_add_code_noninteractive(named: Option<&str>) -> (String, i32) {
    let who = named.filter(|n| !n.is_empty()).unwrap_or("laptop");
    let lines = [
        format!(
            "{} `add --via code` reads a code out for someone to type, which needs a person at",
            ui::paint(Tone::Err, ui::glyph_err())
        ),
        "  both ends, and this is not a terminal. Write an invitation they claim later instead:".to_string(),
        String::new(),
        format!("  {}", ui::paint(Tone::Brand, &format!("tunlion add {who} --out {who}.invite"))),
        String::new(),
        format!(
            "  or choose the words yourself and pass them on:  {}",
            ui::paint(Tone::Brand, &format!("tunlion add {who} --via code --word <your-words>"))
        ),
        format!(
            "  They claim a file with:  {}",
            ui::paint(Tone::Brand, "tunlion join <file>")
        ),
    ];
    (lines.join("\n"), super::EXIT_BAD_ARG)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_with_arguments_is_not_told_it_has_none() {
        let (msg, code) = err_add_code_noninteractive(Some("laptop"));
        assert!(!msg.contains("no arguments"), "they passed arguments: {msg}");
        assert!(msg.contains("--via code"), "name what they ran");
        assert!(msg.contains("tunlion add laptop --out laptop.invite"), "keep their device name");
        assert_eq!(code, 2, "bad-arg = exit 2");
    }

    /// Same rule as `every_suggested_command_parses`: what we tell someone to
    /// type must be something clap accepts.
    #[test]
    fn every_command_the_add_code_refusal_suggests_parses() {
        use clap::Parser;
        for named in [Some("laptop"), None] {
            let (msg, _) = err_add_code_noninteractive(named);
            let plain = strip_ansi(&msg);
            let mut seen = 0;
            for line in plain.lines() {
                let Some(i) = line.find("tunlion ") else { continue };
                let cmd = line[i..].trim();
                let argv: Vec<String> = cmd
                    .split_whitespace()
                    .map(|t| if t.starts_with('<') { "x".to_string() } else { t.to_string() })
                    .collect();
                crate::Cli::try_parse_from(&argv)
                    .unwrap_or_else(|e| panic!("suggested `{cmd}` does not parse: {e}"));
                seen += 1;
            }
            assert!(seen >= 3, "expected three suggestions, parsed {seen}");
        }
    }

    #[test]
    fn same_person_banner_is_plain_and_truthful() {
        let s = ui::strip_ansi(&render_same_person_banner(&crate::device_names::DeviceAddr::new("pixel-7")));
        assert!(s.contains("pixel-7 is one of your devices"), "{s}");
        assert!(s.contains("Send each other files"), "{s}");
        // Shell and writes are deliberate-tier: never promised by the banner.
        assert!(!s.contains("Open a shell"), "{s}");
        assert!(s.contains("needs your OK"), "{s}");
        for jargon in ["SAME PERSON", "fleet", "Proven", "[ Add", "share root"] {
            assert!(!s.contains(jargon), "banner leaks {jargon}: {s}");
        }
    }

    #[test]
    fn same_person_receipt_names_the_next_commands() {
        let s = ui::strip_ansi(&render_same_person_success(&crate::device_names::DeviceAddr::new("desk")));
        assert!(s.contains("desk connected"), "{s}");
        assert!(s.contains("tunlion send <file> --to desk"), "{s}");
        assert!(!s.contains("fleet"), "{s}");
    }

    #[test]
    fn someone_else_banner_extern_glyph() {
        let s = render_someone_else_banner();
        assert!(s.contains("SOMEONE ELSE"), "must show SOMEONE ELSE");
        assert!(s.contains("[extern]") || s.contains("○"), "must show extern glyph");
        assert!(s.contains("not your identity"), "must show not-your-identity");
    }

    // The old `pake_words_render` test is deliberately gone rather than adapted.
    //
    // It built its input from a literal &[&str], which is precisely the shape
    // that let a pairing code be passed here. Keeping it would have required
    // either a public SpokenSas constructor, reopening the hole this change
    // closes, or a test-only constructor, which would then be one `pub` away
    // from the same hole.
    //
    // The property that replaced it is enforced by the compiler and asserted in
    // filament-pair: SpokenSas has no constructor, so render_pake_words cannot
    // be called at all. Restore a rendering test when the transcript derivation
    // lands, and build its input from that derivation, never from a literal.

    #[test]
    fn pake_mismatch_honest_copy() {
        let s = render_pake_mismatch();
        assert!(s.contains("someone may be in the middle"), "must explain the risk");
        assert!(s.to_lowercase().contains("don't retry"), "must advise against retry");
    }

    #[test]
    fn inter_user_form_deliberate_glyph() {
        let s = render_inter_user_form(&crate::device_names::DeviceAddr::new("carol"));
        assert!(s.contains("carol"), "must show peer name");
        assert!(s.contains("shell") || s.contains("SHELL"), "must mention shell");
        // The shell row must carry a deliberate glyph
        assert!(s.contains("⚠") || s.contains("!"), "shell row must carry warn glyph");
    }

    #[test]
    fn inter_user_success() {
        let s = render_inter_user_success(&crate::device_names::DeviceAddr::new("carol"), "send files", "14:41 (1h)");
        assert!(s.contains("carol"), "must show peer name");
        assert!(s.contains("send files"), "must show capability");
        assert!(s.contains("14:41"), "must show expiry");
    }

    #[test]
    fn err_pair_interactive_exit_code() {
        let (msg, code) = err_pair_interactive();
        assert!(msg.contains("both ends"), "must explain why a script cannot do this");
        assert!(msg.contains("join"), "must name the claim side, or the advice is half a ceremony");
        assert_eq!(code, 2, "bad-arg = exit 2");
    }

    /// EVERY SUGGESTED COMMAND MUST RUN.
    ///
    /// This message used to suggest `tunlion add --for device`, which fails
    /// with this very message because --out is required too: the error told you
    /// to run the thing that produced it. Nothing caught it, because no test
    /// read error text.
    ///
    /// So the assertion is not "mentions --for" (the old one, which the broken
    /// suggestion satisfied) but "clap accepts what this tells you to type".
    #[test]
    fn every_suggested_command_parses() {
        use clap::Parser;
        let (msg, _) = err_pair_interactive();
        let plain = strip_ansi(&msg);
        let mut checked = 0;
        for line in plain.lines() {
            let Some(start) = line.find("tunlion ") else { continue };
            // the command runs to the double-space that starts its description
            let rest = &line[start..];
            let cmd = rest.split("  ").next().unwrap_or(rest).trim();
            if cmd.contains('<') {
                continue; // a placeholder, not a literal command
            }
            let argv: Vec<&str> = cmd.split_whitespace().collect();
            assert!(
                crate::Cli::try_parse_from(&argv).is_ok(),
                "suggested command does not parse: {cmd}"
            );
            checked += 1;
        }
        assert!(checked >= 3, "expected the three concrete suggestions, saw {checked}");
    }

    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                for c2 in chars.by_ref() {
                    if c2 == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn same_person_success() {
        let s = render_same_person_success(&crate::device_names::DeviceAddr::new("pixel-7"));
        assert!(s.contains("pixel-7"), "must show device name");
        assert!(ui::strip_ansi(&s).contains("pixel-7 connected \u{b7} your devices"), "must confirm it is now one of your devices: {s}");
    }
}
