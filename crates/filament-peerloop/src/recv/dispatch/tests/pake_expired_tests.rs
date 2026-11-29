use super::recv_pake_expired_message;

#[test]
fn older_version_only_when_no_peer_ran_a_ceremony() {
    assert!(recv_pake_expired_message(false, 60).contains("older version"));
    let m = recv_pake_expired_message(true, 60);
    assert!(!m.contains("older version"), "{m}");
    assert!(m.contains("60s") && m.contains("FRESH code"), "{m}");
}
