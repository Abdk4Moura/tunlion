//! Structured link-lifecycle observations from the daemon under simulation.
//!
//! Product code records only facts it already decides; the model in
//! `dst_link_fuzz.rs` compares those facts with its own expectation. Nothing
//! here changes a decision or a transport.

use std::cell::RefCell;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkEvent {
    Arbiter {
        at_ms: u64,
        uid: String,
        key: [u8; 32],
        keeper: bool,
        primary: Option<Vec<u8>>,
        held: Vec<Vec<u8>>,
    },
    Placement {
        at_ms: u64,
        uid: String,
        peer: String,
        pid: String,
        binding: Option<Vec<u8>>,
        kept: Option<bool>,
        live: bool,
        transport_dead: bool,
    },
    Route {
        at_ms: u64,
        uid: String,
        key: [u8; 32],
        pid: String,
        binding: Option<Vec<u8>>,
        kept: Option<bool>,
        live: bool,
        transport_dead: bool,
    },
    CloseSent {
        at_ms: u64,
        uid: String,
        pid: String,
        nonce: String,
        reason: String,
        candidate: bool,
        transport_dead: bool,
        age_ms: u64,
    },
    CloseReceived {
        at_ms: u64,
        uid: String,
        pid: String,
        nonce: Option<String>,
        reason: String,
        source: Option<String>,
    },
    CloseDone {
        at_ms: u64,
        nonce: String,
        outcome: String,
    },
    UpAfterClosed {
        at_ms: u64,
        uid: String,
        pid: String,
        transport_id: u64,
    },
}

thread_local! {
    static EVENTS: RefCell<Vec<LinkEvent>> = const { RefCell::new(Vec::new()) };
}

pub fn reset() {
    EVENTS.with(|events| events.borrow_mut().clear());
}

pub fn record(event: LinkEvent) {
    EVENTS.with(|events| events.borrow_mut().push(event));
}

pub fn take() -> Vec<LinkEvent> {
    EVENTS.with(|events| std::mem::take(&mut *events.borrow_mut()))
}
