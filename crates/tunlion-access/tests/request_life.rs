//! The life of one signed request, engine side: the rows that define
//! `requests::state` (REQ-WITHDRAW, REQ-ONCE, REQ-STALE, REQ-EXPIRY,
//! REQ-CARD, REQ-OWNER). The state comes from the set of signed objects
//! held, never from the order they arrived in, so every row gives the same
//! answer whatever order its objects are listed in; docs/requests-contract.md
//! section 2 has the rules.
//!
//! Every row runs: the life is M2's proof (docs/requests-contract.md).

use tunlion_access::requests::*;
use tunlion_access::Verb;

const T: i64 = 1_800_000_000;
const H: i64 = 3600;
const D: i64 = 86400;

fn req(id: &str, verb: Verb, at: i64) -> HeldRequest {
    HeldRequest {
        id: id.into(),
        asker: "asker".into(),
        target: "target".into(),
        verb: verb.into(),
        at,
        until: Some(at + H),
        note: None,
    }
}

fn req_noted(id: &str, verb: Verb, at: i64, note: &str) -> HeldRequest {
    let mut r = req(id, verb, at);
    r.note = Some(note.to_string());
    r
}

fn scope(verb: Verb, until: Option<i64>) -> Scope {
    Scope { from: "asker".into(), target: "target".into(), verb: verb.into(), until }
}

fn accept(id: &str, request: &str, from: AnswerFrom, until: i64) -> HeldAnswer {
    HeldAnswer { id: id.into(), request: request.into(), from, rank: 0, scope: Some(scope(Verb::Files, Some(until))) }
}

fn decline(id: &str, request: &str, from: AnswerFrom) -> HeldAnswer {
    HeldAnswer { id: id.into(), request: request.into(), from, rank: 0, scope: None }
}

fn accepted(a: &str, until: i64) -> RequestState {
    RequestState::Accepted { answer: a.into(), until }
}

/// `state` with the objects in the given order and reversed: the order of
/// arrival never matters.
fn both_orders(r: &HeldRequest, rs: &[HeldRequest], answers: &[HeldAnswer], now: i64) -> RequestState {
    let a = state(r, rs, answers, now);
    let mut rev = answers.to_vec();
    rev.reverse();
    let mut rrev = rs.to_vec();
    rrev.reverse();
    assert_eq!(state(r, &rrev, &rev, now), a, "the order of arrival changed the state");
    a
}

// --- filled in by this contract ----------------------------------------------

#[test]
fn a_request_lives_24_hours_and_an_ask_with_a_shell_1_hour() {
    assert_eq!(ttl(Verb::Files), 24 * H);
    assert_eq!(ttl(Verb::Folders), 24 * H);
    assert_eq!(ttl(Verb::Shell), H);
    let f = req("f", Verb::Files, T);
    assert_eq!(expires_at(&f, std::slice::from_ref(&f)), T + 24 * H);
    // One ask for files and a shell (two requests, one signed `at`) lives
    // 1 hour: each request carries the ask's verb set in its note.
    let noted = req_noted("nf", Verb::Files, T, "ask:files,shell");
    assert_eq!(expires_at(&noted, std::slice::from_ref(&noted)), T + H);
    // A sibling in the store changes nothing; the signed note is the carrier.
    let s = req("s", Verb::Shell, T);
    assert_eq!(expires_at(&f, &[f.clone(), s]), T + 24 * H);
    assert_eq!(f.asked(), Some(H));
}

#[test]
fn the_card_bound_allows_the_longest_length_and_clock_skew() {
    let f = req("f", Verb::Files, T);
    assert_eq!(SKEW, 15 * 60);
    assert_eq!(card_max_end(&f, std::slice::from_ref(&f)), T + 24 * H + 30 * D + SKEW);
    let mut long = req("l", Verb::Files, T);
    long.until = Some(T + 45 * D);
    assert_eq!(card_max_end(&long, std::slice::from_ref(&long)), T + 24 * H + 45 * D + SKEW);
    long.until = Some(T + 366 * D);
    assert_eq!(card_max_end(&long, std::slice::from_ref(&long)), T + 24 * H + 30 * D + SKEW);
    let s = req("s", Verb::Shell, T);
    assert_eq!(card_max_end(&s, std::slice::from_ref(&s)), T + H + 30 * D + SKEW);
}

#[test]
fn the_wire_words_are_the_ux_specs() {
    assert_eq!(Route::OneTouch("a".into()).word(), "one_touch");
    assert_eq!(Route::TargetPerson("a".into()).word(), "target_person");
    assert_eq!(Route::Primary("a".into()).word(), "primary");
    assert_eq!(Route::Primary("a".into()).device(), Some("a"));
    assert_eq!(Route::Refused(Refusal::Lockdown).word(), "refused_lockdown");
    assert_eq!(Route::Refused(Refusal::Lockdown).device(), None);
    let words: Vec<&str> = [
        RequestState::Pending,
        accepted("a", T),
        RequestState::Declined { answer: "a".into() },
        RequestState::Withdrawn,
        RequestState::Expired,
        RequestState::Superseded { by: "b".into() },
    ]
    .iter()
    .map(RequestState::word)
    .collect();
    assert_eq!(words, ["pending", "accepted", "declined", "withdrawn", "expired", "superseded"]);
    let kinds: Vec<&str> = [AskerKind::YourDevice, AskerKind::Person, AskerKind::Guest].iter().map(|k| k.word()).collect();
    assert_eq!(kinds, ["your_device", "person", "guest"]);
}

#[test]
fn lockdown_is_the_targets_own_setting_and_liveness_unknown_until_its_source_lands() {
    assert!(!lockdown(&tunlion_access::Local::default()));
    assert!(lockdown(&tunlion_access::Local { lockdown: true, ..Default::default() }));
    assert_eq!(target_ui("any"), TargetUi::Unknown);
}

// --- M2 ------------------------------------------------------------------------

#[test]
fn pending_until_answered_and_expired_after_its_ttl() {
    let r = req("r1", Verb::Files, T);
    let rs = [r.clone()];
    assert_eq!(state(&r, &rs, &[], T + 10), RequestState::Pending);
    assert_eq!(state(&r, &rs, &[], T + 24 * H + SKEW - 1), RequestState::Pending);
    assert_eq!(state(&r, &rs, &[], T + 24 * H + SKEW), RequestState::Expired);
}

/// A store loaded long after the answers (a new device, a bulk sync, a
/// restart) keeps every answered request accepted. Time only closes a
/// request nobody answered.
#[test]
fn an_old_store_keeps_every_grant() {
    let now = T + 200 * D;
    for (i, verb) in [Verb::Files, Verb::Folders, Verb::Shell].into_iter().enumerate() {
        let at = T + i as i64 * 50 * D;
        let mut r = req(&format!("r{i}"), verb, at);
        r.until = Some(at + 30 * D);
        let a = HeldAnswer {
            id: format!("a{i}"),
            request: r.id.clone(),
            from: AnswerFrom::Target,
            rank: 0,
            scope: Some(scope(verb, Some(at + 30 * D))),
        };
        assert_eq!(state(&r, std::slice::from_ref(&r), std::slice::from_ref(&a), now), accepted(&a.id, at + 30 * D), "{verb:?}");
    }
}

#[test]
fn only_the_target_and_its_owner_answer() {
    let r = req("r1", Verb::Files, T);
    let rs = [r.clone()];
    for (from, want) in [
        (AnswerFrom::Target, accepted("a1", T + H)),
        (AnswerFrom::TargetOwner, accepted("a1", T + H)),
        (AnswerFrom::Asker, RequestState::Pending),
        (AnswerFrom::Other, RequestState::Pending),
    ] {
        assert_eq!(state(&r, &rs, &[accept("a1", "r1", from, T + H)], T + 120), want, "{from:?}");
    }
    assert_eq!(state(&r, &rs, &[decline("d1", "r1", AnswerFrom::Other)], T + 120), RequestState::Pending);
    assert_eq!(state(&r, &rs, &[accept("a1", "r9", AnswerFrom::Target, T + H)], T + 120), RequestState::Pending);
}

#[test]
fn a_withdraw_beats_every_answer_on_every_side() {
    let r = req("r1", Verb::Files, T);
    let rs = [r.clone()];
    let withdraw = decline("w1", "r1", AnswerFrom::Asker);
    let a = accept("a1", "r1", AnswerFrom::Target, T + H);
    let d = decline("d1", "r1", AnswerFrom::TargetOwner);
    assert_eq!(both_orders(&r, &rs, &[a.clone(), withdraw.clone()], T + 60), RequestState::Withdrawn);
    assert_eq!(both_orders(&r, &rs, &[d, withdraw.clone()], T + 60), RequestState::Withdrawn);
    // Long after: still withdrawn, never accepted.
    assert_eq!(both_orders(&r, &rs, &[a, withdraw], T + 100 * D), RequestState::Withdrawn);
}

#[test]
fn a_decline_beats_an_accept_and_the_earliest_end_wins() {
    let r = req("r1", Verb::Files, T);
    let rs = [r.clone()];
    let a1 = accept("a1", "r1", AnswerFrom::Target, T + 7 * D);
    let a2 = accept("a2", "r1", AnswerFrom::TargetOwner, T + H);
    let d1 = decline("d1", "r1", AnswerFrom::Target);
    assert_eq!(both_orders(&r, &rs, &[a1.clone(), a2.clone()], T + 60), accepted("a2", T + H));
    assert_eq!(both_orders(&r, &rs, &[a1, d1.clone(), a2], T + 60), RequestState::Declined { answer: "d1".into() });
    let d0 = decline("d0", "r1", AnswerFrom::TargetOwner);
    assert_eq!(both_orders(&r, &rs, &[d1, d0], T + 60), RequestState::Declined { answer: "d0".into() });
}

#[test]
fn a_newer_request_keeps_an_earlier_accept() {
    let r1 = req("r1", Verb::Files, T);
    let r2 = req("r2", Verb::Files, T + 100);
    let rs = [r1.clone(), r2.clone()];
    assert_eq!(both_orders(&r1, &rs, &[], T + 300), RequestState::Superseded { by: "r2".into() });
    assert_eq!(both_orders(&r2, &rs, &[], T + 300), RequestState::Pending);
    // The model keeps a grant accepted before the re-ask: the older request
    // reads accepted, not superseded.
    let a = accept("a1", "r1", AnswerFrom::Target, T + H);
    assert_eq!(both_orders(&r1, &rs, &[a], T + 300), accepted("a1", T + H));
    // An accept on the newer ask (a request signed after the superseding ask)
    // is not the older request's and does not count for it.
    let a_new = HeldAnswer {
        id: "a2".into(),
        request: "r2".into(),
        from: AnswerFrom::Target,
        rank: 0,
        scope: Some(scope(Verb::Files, Some(T + H))),
    };
    assert_eq!(both_orders(&r1, &rs, &[a_new], T + 300), RequestState::Superseded { by: "r2".into() });
    // The same `at`: the greater id is the newer.
    let r3 = req("r3", Verb::Files, T);
    assert_eq!(both_orders(&r1, &[r1.clone(), r3], &[], T + 1), RequestState::Superseded { by: "r3".into() });
}

/// REQ-EXPIRY with the clock slack: a request only expires after
/// `expires_at + SKEW`, and an accepted one never expires.
#[test]
fn expired_only_after_the_skew() {
    let r = req("r1", Verb::Files, T);
    let rs = [r.clone()];
    assert_eq!(state(&r, &rs, &[], T + 24 * H + SKEW - 1), RequestState::Pending);
    assert_eq!(state(&r, &rs, &[], T + 24 * H + SKEW), RequestState::Expired);
    // Time only closes a request nobody answered: an accept keeps its grant
    // however late the store is read.
    let a = accept("a1", "r1", AnswerFrom::Target, T + H);
    assert_eq!(both_orders(&r, &rs, &[a], T + 200 * D), accepted("a1", T + H));
}

/// One ask for files and a shell is two requests with one signed `at`, each
/// carrying the ask's full verb set in its note: any single one gives the
/// ask's 1 h TTL, whichever arrives first. A request with no valid prefix
/// keeps its own verb's TTL (REQ-TTL).
#[test]
fn a_two_verb_ask_carries_its_ttl_in_the_note() {
    let note = "ask:files,shell\nfor movie night";
    let f = req_noted("f", Verb::Files, T, note);
    let s = req_noted("s", Verb::Shell, T, note);
    // Either one alone, or both in either order: the ask's shortest TTL.
    for rs in [vec![f.clone()], vec![s.clone()], vec![f.clone(), s.clone()], vec![s.clone(), f.clone()]] {
        assert_eq!(expires_at(&f, &rs), T + H);
        assert_eq!(expires_at(&s, &rs), T + H);
    }
    assert_eq!(card_max_end(&f, std::slice::from_ref(&f)), T + H + 30 * D + SKEW);
    // An end only a 24 h ask could sign no longer fits.
    let end = scope(Verb::Files, Some(T + 24 * H + 30 * D));
    assert!(!scope_fits(&f, std::slice::from_ref(&f), &end));
    // A note naming only its own verb is its own single-verb ask.
    let lone = req_noted("l", Verb::Files, T, "ask:files");
    assert_eq!(expires_at(&lone, std::slice::from_ref(&lone)), T + 24 * H);
    // No prefix, or a malformed one: the verb's own TTL.
    for bad in [
        "for movie night",
        "ask:",
        "ask:files,",
        "ask:files,files",
        "ask:files, shell",
        "ask:root",
        " ask:files,shell",
    ] {
        let r = req_noted("b", Verb::Files, T, bad);
        assert_eq!(expires_at(&r, std::slice::from_ref(&r)), T + 24 * H, "{bad}");
    }
    // A prefix that does not name this request's verb is no prefix.
    let wrong = req_noted("w", Verb::Files, T, "ask:shell");
    assert_eq!(expires_at(&wrong, std::slice::from_ref(&wrong)), T + 24 * H);
    // The optional for: token rides the same line and does not disturb the
    // verbs or the TTL.
    let with_token = req_noted("wt", Verb::Shell, T, "ask:files,shell for:3d\nfor movie night");
    assert_eq!(expires_at(&with_token, std::slice::from_ref(&with_token)), T + H);
    let crlf = req_noted("crlf", Verb::Shell, T, "ask:files,shell\r\nfor movie night");
    assert_eq!(expires_at(&crlf, std::slice::from_ref(&crlf)), T + H);
    // The model's TTL is the shortest of the noted verbs.
    assert_eq!(ask_ttl(&f, &[]), H);
    assert_eq!(ask_ttl(&req_noted("x", Verb::Folders, T, "ask:folders,shell"), &[]), H);
    assert_eq!(ask_ttl(&req_noted("y", Verb::Files, T, "ask:files,folders"), &[]), 24 * H);
}

/// The note's machine prefix splits from the person's text; a malformed
/// prefix is no prefix, so the whole note is the person's.
#[test]
fn the_note_splits_into_the_ask_and_the_person_text() {
    assert_eq!(ask_verbs(Some("ask:files,shell")), Some(vec![Verb::Files, Verb::Shell]));
    assert_eq!(ask_verbs(Some("ask:files,shell\nfor movie night")), Some(vec![Verb::Files, Verb::Shell]));
    assert_eq!(ask_verbs(Some("ask:folders")), Some(vec![Verb::Folders]));
    assert_eq!(ask_verbs(Some("ask:files,shell for:today\nx")), Some(vec![Verb::Files, Verb::Shell]));
    assert_eq!(ask_verbs(Some("ask:files,shell\r\nfor movie night")), Some(vec![Verb::Files, Verb::Shell]));
    assert_eq!(asked_token(Some("ask:files for:today\r\nfor movie night")), Some("today".to_string()));
    assert_eq!(ask_verbs(None), None);
    assert_eq!(ask_verbs(Some("")), None);
    assert_eq!(note_text(Some("ask:files,shell\nfor movie night")), Some("for movie night".into()));
    assert_eq!(note_text(Some("ask:files,shell")), None);
    assert_eq!(note_text(Some("for movie night")), Some("for movie night".into()));
    assert_eq!(note_text(Some("")), None);
    assert_eq!(note_text(Some("ask:files,\nhi")), Some("ask:files,\nhi".into()));
}

#[test]
fn an_accept_counts_only_as_the_card_with_skew() {
    let mut r = req("r1", Verb::Files, T);
    r.until = Some(T + 45 * D);
    let rs = [r.clone()];
    let max = T + 24 * H + 45 * D + SKEW;
    let with = |s: Scope| HeldAnswer { id: "a1".into(), request: "r1".into(), from: AnswerFrom::Target, rank: 0, scope: Some(s) };
    for good in [max, T - SKEW + 1, T + H] {
        let s = scope(Verb::Files, Some(good));
        assert!(scope_fits(&r, &rs, &s), "{s:?}");
        assert_eq!(state(&r, &rs, &[with(s)], T + 60), accepted("a1", good));
    }
    for bad in [
        scope(Verb::Files, None),
        scope(Verb::Files, Some(max + 1)),
        scope(Verb::Files, Some(T - SKEW)),
        scope(Verb::Shell, Some(T + H)),
        Scope { from: "someone".into(), ..scope(Verb::Files, Some(T + H)) },
        Scope { target: "elsewhere".into(), ..scope(Verb::Files, Some(T + H)) },
    ] {
        assert!(!scope_fits(&r, &rs, &bad), "{bad:?}");
        assert_eq!(state(&r, &rs, &[with(bad.clone())], T + 60), RequestState::Pending, "{bad:?}");
    }
}

/// REQ-OWNER, engine side: the target's own device key (not cut) and a live
/// owner credential on an owner-enrolled target answer; the asker's own key
/// is the withdraw's signer and answers nothing; anyone else counts for
/// nothing.
#[test]
fn the_target_its_owner_and_the_asker_sign_answers() {
    use std::collections::{BTreeMap, BTreeSet};
    use tunlion_access::{Engine, Freeze, Object, Signer, World};

    let cred = |c: &str| Signer::credential(c);
    let objects = vec![
        Object::Genesis { cred: "phrase".into(), rank: 3, held_on: None },
        Object::Mesh { until: 100, signer: cred("phrase") },
        Object::CredAdd { cred: "owner-passkey".into(), rank: 2, held_on: None, signer: cred("phrase") },
        Object::Enrol { device: "target".into(), until: 100, signer: cred("phrase") },
        Object::Enrol { device: "asker".into(), until: 100, signer: cred("phrase") },
    ];
    let world = World {
        own_mesh: "mesh".into(),
        device_groups: BTreeSet::new(),
        names: Default::default(),
        group_names: Default::default(),
        listening: BTreeMap::new(),
        interfaces: BTreeMap::new(),
        overlays: Vec::new(),
        seen: BTreeMap::new(),
        me: None,
        departure_window: 3,
        first_sight: BTreeMap::new(),
        window: 10,
    };
    let local = BTreeMap::new();
    let engine = Engine::new(&objects, &local, &world, 5);
    let r = req("r1", Verb::Files, T);
    assert_eq!(answer_from(&engine, &r, &Signer::device("target")), AnswerFrom::Target);
    assert_eq!(answer_from(&engine, &r, &cred("owner-passkey")), AnswerFrom::TargetOwner);
    assert_eq!(answer_from(&engine, &r, &cred("phrase")), AnswerFrom::TargetOwner);
    assert_eq!(answer_from(&engine, &r, &Signer::device("asker")), AnswerFrom::Asker);
    assert_eq!(answer_from(&engine, &r, &Signer::device("stranger")), AnswerFrom::Other);
    assert_eq!(answer_from(&engine, &r, &cred("stranger")), AnswerFrom::Other);

    // A cut target's own key is no answerer.
    let mut cut = objects;
    cut.push(Object::Freeze(Freeze { device: "target".into(), signer: cred("phrase") }));
    let cut_engine = Engine::new(&cut, &local, &world, 5);
    assert_eq!(answer_from(&cut_engine, &r, &Signer::device("target")), AnswerFrom::Other);
}

/// REQ-CARD: an accept's end must be one of the lengths the card offers. A 1 h
/// ask can take 1 h, 7 d, 30 d or today, not an arbitrary 14 d.
#[test]
fn a_card_end_is_one_of_the_offered_lengths() {
    let f = req("f", Verb::Files, T); // asked 1 h
    let rs = [f.clone()];
    for end in [T + H, T + 7 * D, T + 30 * D] {
        assert!(scope_fits(&f, &rs, &scope(Verb::Files, Some(end))), "a {} end", end - T);
    }
    // "today" ends at the local midnight after the press, anywhere in a day.
    assert!(scope_fits(&f, &rs, &scope(Verb::Files, Some(T + 14 * H))));
    // 14 days is no offered length and not today.
    assert!(!scope_fits(&f, &rs, &scope(Verb::Files, Some(T + 14 * D))));
    let a = HeldAnswer {
        id: "a1".into(),
        request: "f".into(),
        from: AnswerFrom::Target,
        rank: 0,
        scope: Some(scope(Verb::Files, Some(T + 14 * D))),
    };
    assert_eq!(state(&f, &rs, &[a], T + 60), RequestState::Pending);

    // A raw seconds value that no --for word names is not the asked length:
    // the card offers only its usual lengths, so that exact end is not one.
    let mut odd = req("o", Verb::Files, T);
    odd.until = Some(T + 345601); // four days and a second
    assert_eq!(odd.plain_asked(), None);
    assert_eq!(card_max_end(&odd, std::slice::from_ref(&odd)), T + 24 * H + 30 * D + SKEW);
    assert!(!scope_fits(&odd, std::slice::from_ref(&odd), &scope(Verb::Files, Some(T + 345601))));
}

/// The asked `--for` token rides the note's machine line, so "today" is not
/// rebuilt as a number of hours; the card's today end still fits.
#[test]
fn the_asked_token_survives_the_today_round_trip() {
    let note = "ask:files for:today\nfor movie night";
    assert_eq!(ask_verbs(Some(note)), Some(vec![Verb::Files]));
    assert_eq!(asked_token(Some(note)), Some("today".to_string()));
    assert_eq!(note_text(Some(note)), Some("for movie night".to_string()));
    // A today ask made at 10:00 has an end at midnight, 14 h away.
    let mut r = req_noted("t", Verb::Files, T, note);
    r.until = Some(T + 14 * H);
    let a = HeldAnswer {
        id: "a1".into(),
        request: "t".into(),
        from: AnswerFrom::Target,
        rank: 0,
        scope: Some(scope(Verb::Files, Some(T + 14 * H))),
    };
    assert_eq!(
        state(&r, std::slice::from_ref(&r), &[a], T + H),
        RequestState::Accepted { answer: "a1".into(), until: T + 14 * H }
    );
    // Plain lengths, no end, and the fallbacks.
    assert_eq!(asked_token(Some("ask:files for:3d\nx")), Some("3d".to_string()));
    assert_eq!(asked_token(Some("ask:files for:never")), Some("never".to_string()));
    assert_eq!(asked_token(Some("ask:files")), None);
    assert_eq!(asked_token(Some("ask:files for:90s")), None);
    assert_eq!(asked_token(Some("ask:files for:400d")), None);
    assert_eq!(asked_token(Some("for:today")), None);
}

/// A re-ask of another verb to the same target supersedes the earlier ask
/// (the model's ask supersedes the one before); the two requests of one
/// multi-verb ask do not supersede each other.
#[test]
fn a_re_ask_for_another_verb_supersedes() {
    let files = req("f", Verb::Files, T);
    let shell = req("s", Verb::Shell, T + 100);
    // An unanswered files request is superseded by the shell ask.
    assert_eq!(
        both_orders(&files, &[files.clone(), shell.clone()], &[], T + 200),
        RequestState::Superseded { by: "s".into() }
    );
    // An accept on it held before the re-ask keeps its grant.
    let a = accept("a1", "f", AnswerFrom::Target, T + H);
    assert_eq!(
        both_orders(&files, &[files.clone(), shell.clone()], &[a], T + 200),
        accepted("a1", T + H)
    );
    assert_eq!(both_orders(&shell, &[files.clone(), shell.clone()], &[], T + 200), RequestState::Pending);
    // One ask, two verbs: the sibling is not a newer ask.
    let note = "ask:files,shell\n";
    let f2 = req_noted("f2", Verb::Files, T, note);
    let s2 = req_noted("s2", Verb::Shell, T, note);
    let a2 = accept("a2", "f2", AnswerFrom::Target, T + H);
    assert_eq!(both_orders(&f2, &[f2.clone(), s2.clone()], &[a2], T + 60), accepted("a2", T + H));
}

// --- route asks (REQ-ROUTER, REQ-EXIT) ----------------------------------------

fn prefix(s: &str) -> tunlion_access::Prefix {
    s.parse().unwrap()
}

/// A request to use the target's network: a route grant from the asker on the
/// target (the router) with this prefix.
fn route_req(id: &str, cidr: &str, at: i64) -> HeldRequest {
    HeldRequest { verb: Asked::Route(prefix(cidr)), ..req(id, Verb::Files, at) }
}

fn route_answer(id: &str, request: &str, from: AnswerFrom, rank: u8, cidr: &str, until: i64) -> HeldAnswer {
    let scope = Scope { verb: Asked::Route(prefix(cidr)), ..scope(Verb::Files, Some(until)) };
    HeldAnswer { id: id.into(), request: request.into(), from, rank, scope: Some(scope) }
}

/// REQ-ROUTER: only the router's owner approves the use of its network. The
/// router's own device key proves nothing about what it reaches, so its
/// accept counts for nothing; it may still decline. A subnet counts at any
/// owner rank.
#[test]
fn a_route_ask_is_approved_by_the_owner_only() {
    let r = route_req("r1", "192.168.1.0/24", T);
    let rs = [r.clone()];
    let by = |from, rank| route_answer("a1", "r1", from, rank, "192.168.1.0/24", T + H);
    assert_eq!(both_orders(&r, &rs, &[by(AnswerFrom::Target, 0)], T + 120), RequestState::Pending);
    assert_eq!(both_orders(&r, &rs, &[by(AnswerFrom::TargetOwner, 1)], T + 120), accepted("a1", T + H));
    assert_eq!(both_orders(&r, &rs, &[by(AnswerFrom::TargetOwner, 2)], T + 120), accepted("a1", T + H));
    assert_eq!(both_orders(&r, &rs, &[by(AnswerFrom::Asker, 0)], T + 120), RequestState::Pending);
    // The router's person may say no.
    let d = decline("d1", "r1", AnswerFrom::Target);
    assert_eq!(both_orders(&r, &rs, &[by(AnswerFrom::TargetOwner, 2), d], T + 120), RequestState::Declined { answer: "d1".into() });
}

/// REQ-EXIT: an exit ask (0.0.0.0/0 or ::/0) counts only at rank 2 or more
/// (a passkey, Touch ID, the phrase). The rank-1 owner key held in a file
/// approves a subnet, never the exit: its accept leaves the request pending,
/// in either order with any other answer.
#[test]
fn an_exit_ask_needs_a_rank_2_signer() {
    for cidr in ["0.0.0.0/0", "::/0"] {
        let r = route_req("r1", cidr, T);
        let rs = [r.clone()];
        let rank1 = route_answer("a1", "r1", AnswerFrom::TargetOwner, 1, cidr, T + H);
        let rank2 = route_answer("a2", "r1", AnswerFrom::TargetOwner, 2, cidr, T + 7 * D);
        let phrase = route_answer("a3", "r1", AnswerFrom::TargetOwner, 3, cidr, T + 7 * D);
        assert_eq!(both_orders(&r, &rs, std::slice::from_ref(&rank1), T + 120), RequestState::Pending, "{cidr}");
        // The rank-1 accept has the earlier end, yet only the rank-2 one counts.
        assert_eq!(both_orders(&r, &rs, &[rank1.clone(), rank2.clone()], T + 120), accepted("a2", T + 7 * D), "{cidr}");
        assert_eq!(both_orders(&r, &rs, &[rank1, phrase], T + 120), accepted("a3", T + 7 * D), "{cidr}");
        assert!(r.verb.is_exit());
        assert_eq!(r.verb.word(), "exit");
    }
    assert!(!Asked::Route(prefix("0.0.0.0/1")).is_exit());
    assert_eq!(Asked::Route(prefix("10.0.0.0/8")).word(), "route");
}

/// REQ-CARD for a route: the answer's prefix is the asked one exactly; a
/// wider or narrower one, or a device verb, is not the card.
#[test]
fn a_route_answer_is_the_asked_prefix_exactly() {
    let r = route_req("r1", "192.168.1.0/24", T);
    let rs = [r.clone()];
    for cidr in ["192.168.0.0/16", "192.168.1.0/25", "0.0.0.0/0"] {
        let a = route_answer("a1", "r1", AnswerFrom::TargetOwner, 2, cidr, T + H);
        assert_eq!(state(&r, &rs, &[a], T + 120), RequestState::Pending, "{cidr}");
    }
    let files = HeldAnswer { rank: 2, ..accept("a1", "r1", AnswerFrom::TargetOwner, T + H) };
    assert_eq!(state(&r, &rs, &[files], T + 120), RequestState::Pending);
}

/// A route ask lives 24 hours (REQ-TTL) and carries its asked length and the
/// person's text in its note like any ask (`ask:route for:3d\n...`); it is
/// never a sibling of a device-verb ask, and a re-ask supersedes it.
#[test]
fn a_route_ask_lives_a_day_and_its_note_reads_as_any_asks() {
    let r = HeldRequest { note: Some("ask:exit for:1h\nfrom the airport".into()), ..route_req("r1", "::/0", T) };
    assert_eq!(expires_at(&r, std::slice::from_ref(&r)), T + 24 * H);
    assert_eq!(asked_token(r.note.as_deref()).as_deref(), Some("1h"));
    assert_eq!(note_text(r.note.as_deref()).as_deref(), Some("from the airport"));
    assert_eq!(note_text(Some("ask:route for:3d")), None);
    assert_eq!(ask_verbs(Some("ask:route")), None);
    // A shell ask at the same `at` noting a route is not its sibling.
    let s = req_noted("s1", Verb::Shell, T, "ask:shell,route");
    assert!(!r.siblings(&s));
    let newer = route_req("r2", "192.168.1.0/24", T + 60);
    assert_eq!(state(&r, &[r.clone(), newer], &[], T + 120), RequestState::Superseded { by: "r2".into() });
}

// --- approved runs (the model's RUN-*) ----------------------------------------

fn run_req(root: bool) -> HeldRequest {
    let mut r = req("run", Verb::Shell, T);
    r.verb = Asked::Run { digest: [7; 32], root };
    r.note = Some("ask:run".into());
    r
}

fn run_answer(r: &HeldRequest, from: AnswerFrom, rank: u8, verb: Asked, until: i64) -> HeldAnswer {
    let scope = Scope { from: "asker".into(), target: "target".into(), verb, until: Some(until) };
    HeldAnswer { id: "a".into(), request: r.id.clone(), from, rank, scope: Some(scope) }
}

fn run_counts(r: &HeldRequest, a: HeldAnswer) -> bool {
    matches!(state(r, std::slice::from_ref(r), &[a], T), RequestState::Accepted { .. })
}

#[test]
fn only_an_owner_approves_a_run_and_root_needs_rank_2() {
    for root in [false, true] {
        let r = run_req(root);
        let end = r.until.unwrap();
        // RUN-OWNER: no device key, the target's own included.
        assert!(!run_counts(&r, run_answer(&r, AnswerFrom::Target, 0, r.verb, end)));
        assert!(!run_counts(&r, run_answer(&r, AnswerFrom::Asker, 0, r.verb, end)));
        assert!(run_counts(&r, run_answer(&r, AnswerFrom::TargetOwner, 2, r.verb, end)));
        // RUN-RANK.
        assert_eq!(run_counts(&r, run_answer(&r, AnswerFrom::TargetOwner, 1, r.verb, end)), !root);
    }
}

#[test]
fn a_run_approval_is_exactly_the_ask() {
    let r = run_req(false);
    let end = r.until.unwrap();
    let owner = |verb, until| run_answer(&r, AnswerFrom::TargetOwner, 2, verb, until);
    assert!(run_counts(&r, owner(r.verb, end)));
    // Another script or account is another digest (RUN-HASH, RUN-ACCOUNT).
    assert!(!run_counts(&r, owner(Asked::Run { digest: [8; 32], root: false }, end)));
    // RUN-EXPIRY: no length is picked, the end is the asked one.
    assert!(!run_counts(&r, owner(r.verb, end - 1)));
    assert!(!run_counts(&r, owner(r.verb, end + 1)));
    // An ask that wants more than the hour a run ask lives is never approved.
    let mut long = run_req(false);
    long.until = Some(T + 2 * H);
    assert!(!run_counts(&long, run_answer(&long, AnswerFrom::TargetOwner, 2, long.verb, T + 2 * H)));
    assert_eq!(expires_at(&r, std::slice::from_ref(&r)), T + H);
    assert_eq!(state(&r, std::slice::from_ref(&r), &[], T + H + SKEW), RequestState::Expired);
}

#[test]
fn a_run_ask_is_never_one_touched() {
    let at_hand = [
        AtHand { person: "me".into(), kind: CredKind::Primary },
        AtHand { person: "me".into(), kind: CredKind::Passkey },
    ];
    let q = RouteQuery {
        at_hand: &at_hand,
        asker: "mac",
        target: "server",
        target_owner: "me",
        owner_primary: Some("mac"),
        target_ui: TargetUi::Unknown,
        lockdown: false,
        verb: run_req(false).verb,
    };
    assert_eq!(route(&q), Route::Primary("mac".into()));
    assert!(one_touch_order(&q).is_empty());
    assert_eq!(route(&RouteQuery { lockdown: true, ..q }), Route::Refused(Refusal::Lockdown));
}
