//! How much of a bottleneck's queue a link's own traffic may hold is decided
//! in one place: `queue_verdict` in the transport's `queue_bound`, the bound on
//! CUBIC's window that keeps the link's control from waiting behind its own
//! bulk. Every direct link takes its congestion controller from one transport
//! config (`transport_config_with`), so no link is built without the bound.

const PATH: &str = "crates/filament-transport/src/direct/queue_bound.rs";
const CONFIG: &str = "crates/filament-transport/src/direct/handshake.rs";

/// Lines of `text` that contain `needle` outside the functions `allowed`.
fn outside(rel: &str, text: &str, needle: &str, allowed: &[&str]) -> Vec<String> {
    let body = tunlion_source_scan::production_keeping_lines(text);
    let spans = tunlion_source_scan::fn_spans(&body);
    body.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//") && l.contains(needle))
        .filter(|(i, _)| {
            !tunlion_source_scan::enclosing_fn(&spans, *i).is_some_and(|f| allowed.contains(&f.name.as_str()))
        })
        .map(|(i, l)| format!("{rel}:{}: {}", i + 1, l.trim()))
        .collect()
}

#[test]
fn only_the_verdict_drains_the_window() {
    let text = tunlion_source_scan::workspace_read(PATH);
    let hits = outside(PATH, &text, "Verdict::Drain(", &["queue_verdict", "on_end_acks"]);
    assert!(hits.is_empty(), "a drain is decided only in `queue_verdict` (and applied in `on_end_acks`): {hits:#?}");
    let applied = outside(PATH, &text, "bound = Some(", &["on_end_acks"]);
    assert!(applied.is_empty(), "the bound is set only in `on_end_acks`, from the verdict and the drain it answers: {applied:#?}");
}

#[test]
fn the_queue_decision_is_one_function() {
    let mut at = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        if rel.ends_with("tests.rs") || rel.contains("/tests/") {
            continue;
        }
        let body = tunlion_source_scan::production_keeping_lines(&text);
        for f in tunlion_source_scan::fn_spans(&body) {
            if f.name == "queue_verdict" {
                at.push(rel.clone());
            }
        }
    }
    assert_eq!(at, [PATH.to_string()], "`queue_verdict` is defined once, in queue_bound: {at:?}");
}

#[test]
fn every_link_takes_its_controller_from_one_config() {
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        if rel.ends_with("tests.rs") || rel.contains("/tests/") {
            continue;
        }
        let allowed: &[&str] = if rel == CONFIG { &["transport_config_with"] } else { &[] };
        hits.extend(outside(&rel, &text, "congestion_controller_factory(", allowed));
    }
    assert!(hits.is_empty(), "a link's congestion controller is set only in `transport_config_with`: {hits:#?}");
    let config = tunlion_source_scan::workspace_read(CONFIG);
    let built = outside(CONFIG, &config, "QueueBoundedConfig::default()", &["congestion_controller"]);
    assert!(built.is_empty(), "the bounded controller is chosen in `congestion_controller`: {built:#?}");
    assert!(
        config.contains("Arc::new(super::queue_bound::QueueBoundedConfig::default())"),
        "`congestion_controller` builds the bounded controller"
    );
}

#[test]
fn the_guard_sees_a_drain_decided_elsewhere() {
    let src = "fn queue_verdict() {\n    Verdict::Drain(1)\n}\nfn sneaky() {\n    Verdict::Drain(2)\n}\n";
    let hits = outside("x.rs", src, "Verdict::Drain(", &["queue_verdict"]);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].contains("Drain(2)"), "{hits:?}");
}
