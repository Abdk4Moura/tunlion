//! View-model contract (docs/design-view-model.md): the daemon-published
//! list-warm envelope every surface renders.

use serde_json::json;

#[test]
fn list_warm_reply_is_the_versioned_view_model_envelope() {
    let links = vec![json!({
        "name": "boxb", "warm": true, "direct": true,
        "state": "up", "rtt_ms": 12, "route": "direct-quic",
        "verified": "boxb", "key": "ab",
    })];
    let reply = filament_peerloop::daemon_ctl::list_warm_reply(
        links.clone(),
        json!([]),
        std::collections::HashMap::new(),
        0,
    );
    assert_eq!(reply["v"], 1);
    assert!(reply.get("asks").is_none(), "list-warm is links only: {reply}");
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["links"], json!(links));
    // Listed links are online only at the Up verdict (handler gate); the
    // envelope adds no second presence rule of its own.
    assert_eq!(reply["links"][0]["state"], "up");
    assert_eq!(reply["links"][0]["rtt_ms"], 12);
}
