//! The life of one signed request, engine side: the rows that define
//! `requests::state` (REQ-WITHDRAW, REQ-ONCE, REQ-STALE, REQ-EXPIRY,
//! REQ-CARD, REQ-OWNER), in the order this device first held each object.
//! The expectations are the model's `req_answer` and `req_expiry_cases`;
//! the order-free reading (held_at) is in docs/requests-contract.md.
//!
//! The rows marked ignored are M2's: it is done when they pass with the
//! `#[ignore]` removed. The rest test what this contract already fills in.

use tunlion_access::requests::*;
use tunlion_access::Verb;

const T: i64 = 1_800_000_000;
const H: i64 = 3600;
const D: i64 = 86400;

fn req(id: &str, verb: Verb, at: i64, held_at: i64) -> HeldRequest {
    HeldRequest {
        id: id.into(),
        asker: "asker".into(),
        target: "target".into(),
        verb,
        at,
        until: Some(at + H),
        held_at,
    }
}

fn scope(verb: Verb, until: Option<i64>) -> Scope {
    Scope { from: "asker".into(), target: "target".into(), verb, until }
}

fn accept(id: &str, request: &str, from: AnswerFrom, held_at: i64) -> HeldAnswer {
    HeldAnswer { id: id.into(), request: request.into(), from, scope: Some(scope(Verb::Files, Some(held_at + H))), held_at }
}

fn decline(id: &str, request: &str, from: AnswerFrom, held_at: i64) -> HeldAnswer {
    HeldAnswer { id: id.into(), request: request.into(), from, scope: None, held_at }
}

fn accepted(a: &str) -> RequestState {
    RequestState::Accepted { answer: a.into() }
}

// --- filled in by this contract ----------------------------------------------

#[test]
fn a_request_lives_24_hours_and_a_shell_request_1_hour() {
    assert_eq!(ttl(Verb::Files), 24 * H);
    assert_eq!(ttl(Verb::Folders), 24 * H);
    assert_eq!(ttl(Verb::Shell), H);
    let r = req("r1", Verb::Shell, T, T + 5);
    assert_eq!((r.made(), r.expires(), r.asked()), (T, T + H, Some(H)));
    // A future `at` does not stretch the TTL: made is when it was first held.
    let r = req("r1", Verb::Shell, T + 10 * H, T);
    assert_eq!((r.made(), r.expires()), (T, T + H));
}

#[test]
fn the_card_never_signs_past_its_longest_length() {
    assert_eq!(card_max_end(None, T), T + 30 * D);
    assert_eq!(card_max_end(Some(H), T), T + 30 * D);
    assert_eq!(card_max_end(Some(45 * D), T), T + 45 * D);
    assert_eq!(card_max_end(Some(365 * D), T), T + 365 * D);
    assert_eq!(card_max_end(Some(365 * D + 1), T), T + 30 * D);
}

#[test]
fn the_route_and_state_words_are_the_wire_words() {
    assert_eq!(Route::OneTouch("a".into()).word(), "one_touch");
    assert_eq!(Route::TargetPerson("a".into()).word(), "target_person");
    assert_eq!(Route::Primary("a".into()).device(), Some("a"));
    assert_eq!(Route::Refused(Refusal::Lockdown).word(), "refused");
    assert_eq!(Route::Refused(Refusal::Lockdown).device(), None);
    let words: Vec<&str> = [
        RequestState::Open,
        accepted("a"),
        RequestState::Declined { answer: "a".into() },
        RequestState::Withdrawn,
        RequestState::Expired,
        RequestState::Stale { by: "b".into() },
    ]
    .iter()
    .map(RequestState::word)
    .collect();
    assert_eq!(words, ["open", "accepted", "declined", "withdrawn", "expired", "stale"]);
}

#[test]
fn lockdown_is_off_and_liveness_unknown_until_their_sources_land() {
    assert!(!lockdown(&tunlion_access::Local::default()));
    assert_eq!(target_ui("any"), TargetUi::Unknown);
}

// --- M2 ------------------------------------------------------------------------

#[test]
#[ignore = "enabled by M2"]
fn open_until_answered_and_expired_after_its_ttl() {
    let r = req("r1", Verb::Files, T, T);
    assert_eq!(state(&r, &[r.clone()], &[], T + 10), RequestState::Open);
    assert_eq!(state(&r, &[r.clone()], &[], T + 24 * H - 1), RequestState::Open);
    assert_eq!(state(&r, &[r.clone()], &[], T + 24 * H), RequestState::Expired);
}

#[test]
#[ignore = "enabled by M2"]
fn only_the_target_and_its_owner_answer() {
    let r = req("r1", Verb::Files, T, T);
    let rs = [r.clone()];
    for (from, want) in [
        (AnswerFrom::Target, accepted("a1")),
        (AnswerFrom::TargetOwner, accepted("a1")),
        (AnswerFrom::Asker, RequestState::Open),
        (AnswerFrom::Other, RequestState::Open),
    ] {
        assert_eq!(state(&r, &rs, &[accept("a1", "r1", from, T + 60)], T + 120), want, "{from:?}");
    }
    // A decline from anyone else is no decline either.
    assert_eq!(state(&r, &rs, &[decline("d1", "r1", AnswerFrom::Other, T + 60)], T + 120), RequestState::Open);
    // An answer naming another request is not this request's.
    assert_eq!(state(&r, &rs, &[accept("a1", "r9", AnswerFrom::Target, T + 60)], T + 120), RequestState::Open);
}

#[test]
#[ignore = "enabled by M2"]
fn a_withdrawn_request_is_never_accepted_later() {
    let r = req("r1", Verb::Files, T, T);
    let rs = [r.clone()];
    let withdraw = decline("w1", "r1", AnswerFrom::Asker, T + 30);
    let later = accept("a1", "r1", AnswerFrom::Target, T + 60);
    assert_eq!(state(&r, &rs, &[later.clone(), withdraw.clone()], T + 120), RequestState::Withdrawn);
    // Held at the same moment: the withdraw comes first.
    let same = accept("a1", "r1", AnswerFrom::TargetOwner, T + 30);
    assert_eq!(state(&r, &rs, &[same, withdraw], T + 120), RequestState::Withdrawn);
    // An accept that counted first stands (the model keeps its grant).
    let first = accept("a1", "r1", AnswerFrom::Target, T + 10);
    let after = decline("w1", "r1", AnswerFrom::Asker, T + 30);
    assert_eq!(state(&r, &rs, &[after, first], T + 120), accepted("a1"));
}

#[test]
#[ignore = "enabled by M2"]
fn one_answer_counts_and_a_decline_closes() {
    let r = req("r1", Verb::Files, T, T);
    let rs = [r.clone()];
    let a1 = accept("a1", "r1", AnswerFrom::Target, T + 10);
    let a2 = accept("a2", "r1", AnswerFrom::TargetOwner, T + 20);
    let d1 = decline("d1", "r1", AnswerFrom::Target, T + 15);
    assert_eq!(state(&r, &rs, &[a2.clone(), a1.clone()], T + 60), accepted("a1"));
    assert_eq!(state(&r, &rs, &[a2.clone(), d1.clone(), a1], T + 60), accepted("a1"));
    assert_eq!(state(&r, &rs, &[a2, d1], T + 60), RequestState::Declined { answer: "d1".into() });
}

#[test]
#[ignore = "enabled by M2"]
fn an_answer_to_a_superseded_request_counts_for_nothing() {
    let r1 = req("r1", Verb::Files, T, T);
    let r2 = req("r2", Verb::Files, T + 100, T + 100);
    let rs = [r1.clone(), r2.clone()];
    let late = accept("a1", "r1", AnswerFrom::Target, T + 200);
    assert_eq!(state(&r1, &rs, &[late.clone()], T + 300), RequestState::Stale { by: "r2".into() });
    assert_eq!(state(&r2, &rs, &[late], T + 300), RequestState::Open);
    // Counted before the re-ask: it stands.
    let early = accept("a1", "r1", AnswerFrom::Target, T + 50);
    assert_eq!(state(&r1, &rs, &[early], T + 300), accepted("a1"));
    // Another verb is another thing.
    let shell = req("r3", Verb::Shell, T + 100, T + 100);
    assert_eq!(state(&r1, &[r1.clone(), shell], &[], T + 300), RequestState::Open);
}

#[test]
#[ignore = "enabled by M2"]
fn an_answer_after_the_ttl_counts_for_nothing() {
    let r = req("r1", Verb::Shell, T, T);
    let rs = [r.clone()];
    let shell_accept = |held: i64| HeldAnswer {
        id: "a1".into(),
        request: "r1".into(),
        from: AnswerFrom::Target,
        scope: Some(scope(Verb::Shell, Some(held + H))),
        held_at: held,
    };
    assert_eq!(state(&r, &rs, &[shell_accept(T + H - 1)], T + 2 * H), accepted("a1"));
    assert_eq!(state(&r, &rs, &[shell_accept(T + H)], T + 2 * H), RequestState::Expired);
    let f = req("f1", Verb::Files, T, T);
    assert_eq!(state(&f, &[f.clone()], &[accept("a1", "f1", AnswerFrom::Target, T + 24 * H)], T + 25 * H), RequestState::Expired);
    assert_eq!(state(&f, &[f.clone()], &[accept("a1", "f1", AnswerFrom::Target, T + 23 * H)], T + 25 * H), accepted("a1"));
}

#[test]
#[ignore = "enabled by M2"]
fn an_accept_counts_only_as_the_card() {
    let mut r = req("r1", Verb::Files, T, T);
    r.until = Some(T + 45 * D);
    let held = T + 60;
    let with = |s: Scope| HeldAnswer { id: "a1".into(), request: "r1".into(), from: AnswerFrom::Target, scope: Some(s), held_at: held };
    let rs = [r.clone()];
    assert_eq!(state(&r, &rs, &[with(scope(Verb::Files, Some(held + 45 * D)))], held + 1), accepted("a1"));
    for bad in [
        scope(Verb::Files, None),
        scope(Verb::Files, Some(held + 45 * D + 1)),
        scope(Verb::Files, Some(held)),
        scope(Verb::Shell, Some(held + H)),
        Scope { from: "someone".into(), ..scope(Verb::Files, Some(held + H)) },
        Scope { target: "elsewhere".into(), ..scope(Verb::Files, Some(held + H)) },
    ] {
        assert!(!scope_fits(&r, &bad, held), "{bad:?}");
        assert_eq!(state(&r, &rs, &[with(bad.clone())], held + 1), RequestState::Open, "{bad:?}");
    }
}
