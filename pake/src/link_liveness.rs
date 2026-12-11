use filament_proto::link_liveness::{LinkLiveness, Liveness, Transition};
use wasm_bindgen::prelude::*;

/// A browser link uses exactly the native manager's transition policy.
#[wasm_bindgen]
pub struct LinkHeartbeat(LinkLiveness);

#[wasm_bindgen]
impl LinkHeartbeat {
    #[wasm_bindgen(constructor)]
    pub fn new(now_ms: u64) -> Self {
        let mut state = LinkLiveness::default();
        state.transport_ready(now_ms);
        Self(state)
    }

    #[wasm_bindgen(js_name = heartbeatSupported)]
    pub fn heartbeat_supported(&mut self) {
        self.0.heartbeat_supported();
    }

    #[wasm_bindgen(js_name = tryProbe)]
    pub fn try_probe(&mut self, nonce: u64, now_ms: u64) -> bool {
        self.0.try_probe(nonce, now_ms)
    }

    #[wasm_bindgen(js_name = probeDue)]
    pub fn probe_due(&self, now_ms: u64) -> bool {
        self.0.probe_due(now_ms)
    }

    pub fn acknowledge(&mut self, nonce: u64, received_ms: u64, now_ms: u64) {
        self.0.record_ack(nonce, received_ms, now_ms);
    }

    pub fn advance(&mut self, verified: bool, now_ms: u64) -> bool {
        self.0.identity_changed(verified, now_ms) == Transition::Redial
    }

    pub fn verdict(&self) -> String {
        match self.0.verdict() {
            Liveness::Dialing => "dialing",
            Liveness::Proving => "proving",
            Liveness::Up { .. } => "up",
            Liveness::Suspect => "suspect",
            Liveness::Down => "down",
        }
        .into()
    }

    #[wasm_bindgen(js_name = rttMs)]
    pub fn rtt_ms(&self) -> Option<u64> {
        self.0.verdict().rtt_ms()
    }
}
