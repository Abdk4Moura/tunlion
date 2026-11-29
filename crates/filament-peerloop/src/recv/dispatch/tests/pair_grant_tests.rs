use crate::host::NoLog;
use crate::shell_gate::SiblingFacts;
use crate::shell_gate::pair_fixture::{PID, PairHost, pair_conn};
use std::sync::Arc;

/// Pairwise-first, through the real `file-offer` transfer gate the receive
/// loop calls: under authoritative, a transfer grant this device gave its
/// pair (the pairing default) admits the offer with no owner-signed grant,
/// and with no record grant, or a local transfer deny, it is refused. Pins
/// the `pair_facts(...).apply` line in `file_offer_transfer_gate`.
#[tokio::test]
async fn a_pair_record_transfer_grant_admits_a_file_offer_under_authoritative() {
    let host = Arc::new(PairHost::default());
    let (mut conn, _far) = pair_conn(host.clone()).await;
    let offer = |conn: &mut crate::conn::Conn| {
        super::file_offer_transfer_gate(
            conn,
            PID,
            &SiblingFacts::default(),
            false,
            true,
            true,
            true,
            "phone",
            &NoLog,
        )
        .0
    };
    assert!(!offer(&mut conn), "no record grant: the empty signed store refuses");
    host.grant("transfer");
    assert!(offer(&mut conn), "a pair transfer grant must admit under authoritative");
    host.denies.lock().unwrap().insert("transfer".into());
    assert!(!offer(&mut conn), "a local transfer deny outranks the grant");
}
