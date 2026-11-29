use super::*;

/// The state a sibling reads WHILE a slow start is in flight. It must be
/// `starting`, published before the (here simulated) slow call, not the old
/// `down` and not a premature `ready`.
#[test]
fn starting_is_published_before_a_slow_start_completes() {
    let mut published: Vec<String> = Vec::new();
    let status = l3_start_begin(L3Mode::Auto, &mut |text| published.push(text.to_string()));
    assert_eq!(status.state, "starting");
    assert_eq!(published.len(), 1, "exactly one starting report before the call");
    let v: Value = serde_json::from_str(&published[0]).unwrap();
    assert_eq!(v["state"], "starting");
    assert_eq!(v["mode"], "kernel", "Auto is attempting the kernel plane first");
    assert!(v.get("reason").is_none(), "starting is not a failure");

    // Stand in for a slow host.l3_start: no ready/down has been published,
    // so addr/expose still see `starting`.
    std::thread::sleep(Duration::from_millis(25));
    assert_eq!(published.len(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(&published[0]).unwrap()["state"],
        "starting"
    );

    // The ready transition is a LATER report, and only that one is ready.
    let ready = L3Status::ready("userspace");
    published.push(serde_json::to_string(&ready).unwrap());
    assert_eq!(
        serde_json::from_str::<Value>(published.last().unwrap()).unwrap()["state"],
        "ready"
    );
}
