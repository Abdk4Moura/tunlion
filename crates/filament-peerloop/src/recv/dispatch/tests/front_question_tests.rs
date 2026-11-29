use super::*;
use crate::host::{Level, VecLog};
use crate::present::NoScreen;

/// A presentation with no screen must not let a pending question vanish.
/// Unless the caller already printed its permanent copy, the question goes
/// to the sink; the ask path itself is untouched, so it still waits.
#[test]
fn an_unfronted_question_reaches_the_sink_once() {
    let log = VecLog::new();
    front_question(&NoScreen, &log, "keep x? [y/n]", false);
    assert_eq!(
        log.take(),
        vec![(Level::Critical, "keep x? [y/n]".to_string())]
    );

    front_question(&NoScreen, &log, "keep x? [y/n]", true);
    assert!(
        log.take().is_empty(),
        "the caller's permanent line already carried the question"
    );
}
