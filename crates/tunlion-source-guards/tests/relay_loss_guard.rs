//! A relay allocation is declared gone by an unanswered request in one place:
//! `unanswered_is_gone`, which `resend_wait` asks once the resend schedule is
//! spent. Every control transaction of the relay socket (`transact`, the
//! pipelined `transact_all`) paces its copies by `resend_wait`, so none of
//! them reads a request late behind a congested leg as a lost allocation on
//! a timer of its own.

const RELAY: &str = "crates/filament-transport/src/relay/socket.rs";

/// Lines of `text` that contain `needle` outside the functions `allowed`
/// (imports and comments aside).
fn outside(text: &str, needle: &str, allowed: &[&str]) -> Vec<String> {
    let body = tunlion_source_scan::production_keeping_lines(text);
    let spans = tunlion_source_scan::fn_spans(&body);
    body.lines()
        .enumerate()
        .filter(|(_, l)| {
            let t = l.trim_start();
            !t.starts_with("//") && !t.starts_with("use ") && l.contains(needle)
        })
        .filter(|(i, _)| {
            !tunlion_source_scan::enclosing_fn(&spans, *i).is_some_and(|f| allowed.contains(&f.name.as_str()))
        })
        .map(|(i, l)| format!("{RELAY}:{}: {}", i + 1, l.trim()))
        .collect()
}

#[test]
fn only_the_leg_drained_decision_reads_silence_as_a_lost_allocation() {
    let text = tunlion_source_scan::workspace_read(RELAY);
    let mut hits = outside(&text, "unanswered_is_gone(", &["resend_wait", "unanswered_is_gone"]);
    // The resend schedule is read only by the decision's pacing.
    for needle in ["in RTO", "RTO[", "RTO.", "RTO_SUM"] {
        hits.extend(outside(&text, needle, &["resend_wait", "rto_sum", "unanswered_is_gone"]).into_iter().filter(|l| !l.contains("const RTO_SUM")));
    }
    // An unanswered request ends only where its copies are paced by it.
    hits.extend(outside(&text, "TurnError::Timeout", &["transact", "transact_all"]));
    assert!(hits.is_empty(), "silence is read as a lost allocation only by `unanswered_is_gone`, through `resend_wait`: {hits:#?}");
    let body = tunlion_source_scan::production_keeping_lines(&text);
    for f in ["fn transact(", "fn transact_all("] {
        let from = body.find(f).unwrap_or_else(|| panic!("{f} is in {RELAY}"));
        let rest = &body[from..];
        let end = rest[1..].find("\nasync fn ").or_else(|| rest[1..].find("\nfn ")).map_or(rest.len(), |e| e + 1);
        assert!(rest[..end].contains("resend_wait("), "{f} paces its copies by `resend_wait`");
    }
}
