//! Which lane a frame rides on a link, for every transport: control (opens,
//! acks, closes, hellos, the key exchange) is never queued behind bulk data.
//!
//! A direct QUIC link gives data a stream of its own below the control stream
//! (quinn sends a lower-priority stream only when no higher one has bytes).
//! A WebRTC link's channels all share one SCTP association send queue, so
//! there bulk data is held to a share of that queue (`bulk_has_room`) and
//! control and the heartbeat lane always find room in it.

/// The stream or class a frame rides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// Control frames, and every frame of a one-shot worker stream.
    Control,
    /// A primary link's data frames.
    Bulk,
}

/// The lane of a frame: data on a primary link is bulk; everything else is
/// control. A worker carries data only, on a stream of its own.
pub fn frame_lane(data: bool, primary: bool) -> Lane {
    if primary && data {
        Lane::Bulk
    } else {
        Lane::Control
    }
}

/// The lane of a control message: one that ends a stream (its close, an
/// exec's exit, a file's end) follows that stream's data on the bulk lane,
/// because the peer drops a closed stream's pipe and data arriving after its
/// close is lost; every other control message rides the control lane.
pub fn control_lane(msg_type: &str, primary: bool) -> Lane {
    frame_lane(ends_a_stream(msg_type), primary)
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
