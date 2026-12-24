//! Which lane a frame rides on a link, for every transport: control (opens,
//! acks, closes, hellos, the key exchange) is never queued behind bulk data.
//!
//! A direct QUIC link gives data a stream of its own below the control stream
//! (quinn sends a lower-priority stream only when no higher one has bytes),
//! when both of its ends read one (`has_data_lane`).
//! A WebRTC link's channels all share one SCTP association send queue, so
//! there bulk data is held to a share of that queue (`bulk_has_room`) and
//! control and the heartbeat lane always find room in it.

/// The stream or class a frame rides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// Control frames, and every frame of a one-shot worker stream.
    Control,
    /// The data frames of a link with a data lane (`has_data_lane`).
    Bulk,
}

/// Does a link carry a data lane beside its control stream? Only a primary
/// link whose two ends both read one: `peer_reads_lanes` is what the peer
/// agreed to when the link was made (for a direct link, the negotiated ALPN).
/// A build before the data lane reads only the link's first stream, so every
/// frame sent on a second one is lost to it: in the mixed fleet the refusal of
/// an exec from such a build rode the data lane, never arrived, and the exec
/// said the peer was offline while the devices list and `reach` said online.
/// A worker carries data only, on a stream of its own. Pure.
pub fn has_data_lane(primary: bool, peer_reads_lanes: bool) -> bool {
    primary && peer_reads_lanes
}

/// The lane of a frame: data on a link with a data lane (`has_data_lane`) is
/// bulk; everything else is control.
pub fn frame_lane(data: bool, data_lane: bool) -> Lane {
    if data_lane && data {
        Lane::Bulk
    } else {
        Lane::Control
    }
}

/// The lane of a control message: one that ends a stream (its close, an
/// exec's exit, a file's end) follows that stream's data on the bulk lane,
/// because the peer drops a closed stream's pipe and data arriving after its
/// close is lost; every other control message rides the control lane.
pub fn control_lane(msg_type: &str, data_lane: bool) -> Lane {
    frame_lane(ends_a_stream(msg_type), data_lane)
}

/// Does a control message of `msg_type` end a stream whose data it follows?
fn ends_a_stream(msg_type: &str) -> bool {
    matches!(msg_type, "l2-close" | "exec-close" | "pty-close" | "file-end")
}

/// The share of a WebRTC association's send queue bulk data may hold: half of
/// webrtc-sctp's 128 KiB pending queue. A bulk write that does not fit waits
/// for acknowledgements instead of blocking inside the association's queue,
/// where it held the queue's lock and every control and heartbeat write of
/// every channel waited behind it.
pub const BULK_QUEUE_SHARE: usize = 64 * 1024;

/// The largest data frame a link whose lanes share one association queue
/// carries, sealed: a quarter of the bulk share, so four pipeline within it.
/// A frame nearly the size of the share could go only once the previous was
/// almost acknowledged, one frame per round trip.
pub const BULK_FRAME: usize = BULK_QUEUE_SHARE / 4;

/// May a bulk write of `len` bytes go now, with `buffered` bytes of this
/// channel still unacknowledged? Pure.
pub fn bulk_has_room(buffered: usize, len: usize) -> bool {
    buffered.saturating_add(len) <= BULK_QUEUE_SHARE
}

#[cfg(test)]
#[test]
fn only_a_primary_links_data_is_bulk_and_bulk_never_fills_the_shared_queue() {
    assert_eq!(frame_lane(true, true), Lane::Bulk);
    assert_eq!(frame_lane(false, true), Lane::Control);
    assert_eq!(frame_lane(true, false), Lane::Control);
    assert!(bulk_has_room(0, BULK_QUEUE_SHARE));
    assert!(!bulk_has_room(1, BULK_QUEUE_SHARE));
    assert!(!bulk_has_room(BULK_QUEUE_SHARE, 1));
    assert_eq!(control_lane("l2-close", true), Lane::Bulk, "a close follows its data");
    assert_eq!(control_lane("exec-close", true), Lane::Bulk);
    assert_eq!(control_lane("exec-open", true), Lane::Control);
    assert_eq!(control_lane("l2-close", false), Lane::Control);
}

#[cfg(test)]
#[test]
fn a_data_lane_needs_a_primary_link_and_a_peer_that_reads_one() {
    assert!(has_data_lane(true, true));
    assert!(!has_data_lane(true, false), "a peer that reads one stream gets every frame on it");
    assert!(!has_data_lane(false, true), "a worker has one stream");
    assert!(!has_data_lane(false, false));
}
