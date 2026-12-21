//! The signer rule, held at the call sites themselves (CONTRACT.md, "Link
//! channel binding": the signer uses the PEER's nonce, the verifier its own).
//! A hello or announce signed over OUR nonce verifies here and fails at the
//! peer, whose Err arm then drops the link. This reads the module's source, so
//! it fails if any signing site, including the answering hello in the verified
//! arm and the re-announce after it, takes its binding from anywhere but
//! `signing_binding` over the peer's nonce map. The needles are built with
//! `concat!` so this module never matches itself.

/// The dispatch module's production source (the loop and its helpers), and
/// no test file, so the scans below cannot match their own needles, test
/// names or messages.
fn src() -> &'static str {
    super::source::production()
}
const HELLO: &str = concat!("make_fleet", "_hello(");
const ANNOUNCE: &str = concat!("make", "_announce(");
const SIGN_VAR: &str = concat!("&sign", "_cb");
const BOUND: &str = concat!("Some(sign", "_cb)");
const SIGNING_CALL: &str = concat!("signing", "_binding(");
const SIGNING_FN: &str = concat!("fn signing", "_binding(");
const THEIRS: &str = concat!("&bind", "_theirs");
const OURS: &str = concat!("bind", "_ours");
const NONCE_ARM: &str = concat!("Some(\"l3", "-nonce\") =>");
const ACCEPT: &str = concat!("accept_peer", "_nonce(");
const STORE_THEIRS: &str = concat!("bind_theirs", ".insert(");
const NONCE_CALL: &str = concat!("self.on_l3", "_nonce(pid, v)");
const NONCE_FN: &str = concat!("fn on_l3", "_nonce(");
const HELLO_ARM: &str = concat!("Some(fleet::", "HELLO) =>");
const HELLO_CALL: &str = concat!("self.on_fleet", "_hello(pid, v, event_source)");
const HELLO_FN: &str = concat!("fn on_fleet", "_hello(");
const HELLO_BODY_FN: &str = concat!("fn fleet", "_hello(");
const HELLO_DELEGATE: &str = concat!("self.fleet", "_hello(pid, v, event_source, &mut duplicates)");

/// The text of the arm's method, from its `fn` to its closing brace.
fn method(fn_needle: &str) -> (usize, &'static str) {
    let at = src().find(fn_needle).expect("the arm's method");
    assert_eq!(src().matches(fn_needle).count(), 1, "one method {fn_needle}");
    let body = &src()[at..];
    (at, &body[..body.find("\n    }\n").expect("method end")])
}

/// The dispatch arm `arm` calls `call`, and nothing else does.
fn routes(arm: &str, call: &str) {
    let at = src().find(arm).expect("the dispatch arm");
    assert_eq!(src().matches(arm).count(), 1, "one dispatch arm {arm}");
    let next = src()[at..].find(call).expect("the arm calls its method");
    assert!(next < 120, "the arm {arm} does not call {call} first");
    assert_eq!(src().matches(call).count(), 1, "{call} is called once");
}
const OWN_GUARD: &str = concat!("is_own", "_device(");
// The fleet-hello arm's own-key guard also checks this device's certificate key.
const HELLO_OWN_GUARD: &str = concat!("is_own", "_hello(");
// Admission in the hello arm goes through `admit_verified_fleet_hello`,
// which is the only caller of `admit_fleet` in this module.
const ADMIT: &str = concat!("admit_verified", "_fleet_hello(");
const ADMIT_FLEET: &str = concat!("admit", "_fleet(");
const ADMIT_FN: &str = concat!("fn admit_verified", "_fleet_hello(");
const ANN_VERIFIES: [&str; 2] = [concat!("pending.verify", "(&cb)"), concat!("ann.verify", "(&cb)")];
const ACCEPT_SEQ: &str = concat!("accept", "_seq(");
const FRESH_SEQ: &str = concat!("seq_is", "_fresh(");

fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// The argument list of the call whose `(` ends at `open`.
fn call_args(src: &str, open: usize) -> &str {
    let mut depth = 0usize;
    for (i, c) in src[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open + 1..open + i];
                }
            }
            _ => {}
        }
    }
    &src[open..]
}

#[test]
fn every_signing_site_signs_over_the_peer_binding() {
    let mut sites = 0;
    for needle in [HELLO, ANNOUNCE] {
        for (at, _) in src().match_indices(needle) {
            let args = squash(call_args(src(), at + needle.len() - 1));
            assert!(
                args.starts_with(SIGN_VAR),
                "a signing call signs over `{args}`, not the peer-nonce binding (`sign_cb`)"
            );
            sites += 1;
        }
    }
    // Non-vacuous: the known sites are the ChannelReady hello and announce,
    // the l3-nonce answer's hello and announce, the verified arm's
    // answering hello and its re-announce.
    assert!(sites >= 6, "found only {sites} signing sites");
}

#[test]
fn every_sign_cb_comes_from_signing_binding_over_the_peer_nonce_map() {
    let flat = squash(src());
    let mut bound = 0;
    for (at, _) in flat.match_indices(BOUND) {
        let rest = &flat[at + BOUND.len()..];
        let rest = rest.strip_prefix('=').unwrap_or("");
        assert!(
            rest.starts_with(SIGNING_CALL),
            "a `sign_cb` is bound from something other than signing_binding: {}",
            rest.chars().take(80).collect::<String>()
        );
        bound += 1;
    }
    assert!(bound >= 5, "found only {bound} sign_cb bindings");
    for (at, _) in src().match_indices(SIGNING_CALL) {
        if src()[..at].ends_with("fn ") {
            continue;
        }
        let args = call_args(src(), at + SIGNING_CALL.len() - 1);
        assert!(args.contains(THEIRS), "signing_binding called without the peer-nonce map: {args}");
        assert!(!args.contains(OURS), "signing_binding called with OUR nonce map: {args}");
    }
}

/// The l3-nonce arm refuses a challenge we issued BEFORE it can store it
/// as the peer's, and logs the stable reason.
#[test]
fn a_reflected_challenge_is_refused_before_it_is_stored() {
    routes(NONCE_ARM, NONCE_CALL);
    let (arm, body) = method(NONCE_FN);
    let guard = arm + body.find(ACCEPT).expect("reflection guard in the l3-nonce arm");
    let store = arm + body.find(STORE_THEIRS).expect("peer nonce stored");
    assert!(guard < store, "the reflection guard must run before the nonce is stored");
    let logged = &src()[guard..store];
    assert!(logged.contains("REFLECTED_CHALLENGE"), "the refusal is logged with its stable reason");
}

/// The fleet-hello arm refuses a hello carrying our own key BEFORE any
/// admission.
#[test]
fn our_own_key_is_refused_before_admission() {
    routes(HELLO_ARM, HELLO_CALL);
    let (_, wrapper) = method(HELLO_FN);
    assert_eq!(
        wrapper.matches(HELLO_DELEGATE).count(),
        1,
        "the fleet-hello wrapper delegates once to fleet_hello"
    );
    let (arm, body) = method(HELLO_BODY_FN);
    let guard = arm + body.find(HELLO_OWN_GUARD).expect("own-key guard in the fleet-hello arm");
    let admit = arm + body.find(ADMIT).expect("admission in the fleet-hello arm");
    assert!(guard < admit, "the own-key guard must precede admission");
    // And nothing in this module admits a link any other way: the one
    // `admit_fleet` call is inside the admission function.
    let f = src().find(ADMIT_FN).expect("the admission function");
    let body = &src()[f..];
    let body = &body[..body.find("\n}\n").expect("function end")];
    let calls: Vec<usize> = src().match_indices(ADMIT_FLEET).map(|(i, _)| i).collect();
    assert_eq!(calls.len(), 1, "admission happens outside the admission function");
    assert!(body.contains(ADMIT_FLEET), "the admission function does not admit");
    assert!(calls[0] > f && calls[0] < f + body.len());
}

/// Every verified announce is checked against our own overlay key before
/// its sequence is accepted and a route can be installed.
#[test]
fn an_announce_carrying_our_own_key_is_dropped_before_routing() {
    let mut sites = 0;
    for needle in ANN_VERIFIES {
        for (at, _) in src().match_indices(needle) {
            // The sequence check: the freshness look (handler) or the accept (replay, rebind).
            let rest = &src()[at..];
            let seq = at + [rest.find(ACCEPT_SEQ), rest.find(FRESH_SEQ)].into_iter().flatten().min().expect("sequence check after verify");
            assert!(
                src()[at..seq].contains(OWN_GUARD),
                "an announce verified at byte {at} reaches accept_seq without the own-key refusal"
            );
            sites += 1;
        }
    }
    assert_eq!(sites, 3, "every announce verification site is covered (handler, replay, rebind)");
}

#[test]
fn signing_binding_reads_the_peer_nonce_map() {
    let at = src().find(SIGNING_FN).expect("signing_binding exists");
    let body = &src()[at..];
    let body = &body[..body.find("\n}\n").expect("function end")];
    assert!(body.contains("theirs.get(pid)"));
    assert!(!body.contains("ours"));
}

/// The ready-link hello/nonce exchange is one decision, from what the link
/// needs, not from whether a transport exposes a channel binding.
#[test]
fn channel_ready_uses_the_one_exchange_decision() {
    let channel_ready = tunlion_source_scan::source!("../handlers/channel_ready.rs");
    let old_nonce_gate = concat!("if t.channel_binding()", ".is_none() {");
    assert!(
        !channel_ready.contains(old_nonce_gate),
        "l3-nonce is still gated on channel_binding presence"
    );
    let decision = concat!("let exchange = crate::recv::fleet::fleet_ex", "change(");
    assert_eq!(
        channel_ready.matches(decision).count(),
        1,
        "ChannelReady does not compute the one exchange decision"
    );
    let nonce = concat!("if exchange.", "send_nonce {");
    let hello = concat!("if exchange.", "send_hello {");
    assert!(channel_ready.contains(nonce), "the l3-nonce send does not use the decision");
    assert!(channel_ready.contains(hello), "the fleet-hello send does not use the decision");
}
