//! Which lane a frame rides on a link, for every transport: control (opens,
//! acks, closes, hellos, the key exchange) is never queued behind bulk data.
//!
//! A direct QUIC link gives data a stream of its own below the control stream
//! (quinn sends a lower-priority stream only when no higher one has bytes):
//! every primary link has one (`has_data_lane`).
//! A WebRTC link's channels all share one SCTP association send queue, so
//! there bulk data is held to a share of that queue (`bulk_has_room`) and
//! control and the heartbeat lane always find room in it.

/// The stream or class a frame rides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// Control frames, and every frame of a one-shot worker stream.
    Control,
    /// The data of one L2 stream (its sid) on a link with a data lane
    /// (`has_data_lane`): a lane of its own, so data never names a lane
    /// without naming its stream.
    Data(u32),
}

/// Does a link carry a data lane beside its control stream? Every primary
/// link does: the direct protocol (`filament-direct/2`) has no one-stream
/// mode, and a build of the one-stream protocol is refused at the handshake
/// (`direct::version_refusal`), never linked. (Linked, it read only the first
/// stream and lost every frame sent on the second: in the mixed fleet the
/// refusal of an exec rode the data lane, never arrived, and the exec said
/// the peer was offline while the devices list and `reach` said online.)
/// A worker carries data only, on a stream of its own. Pure.
pub fn has_data_lane(primary: bool) -> bool {
    primary
}

/// The lane of a data frame of L2 stream `sid`: its own on a link with a
/// data lane (`has_data_lane`); a worker carries data only, on its one
/// stream.
pub fn frame_lane(sid: u32, data_lane: bool) -> Lane {
    if data_lane {
        Lane::Data(sid)
    } else {
        Lane::Control
    }
}

/// Does a control message of `msg_type` end a stream whose data it follows?
/// Such a message (a close, an exec's exit, a file's end) rides that
/// stream's lane, after its data, because the peer drops a closed stream's
/// pipe and data arriving after its close is lost.
pub fn ends_a_stream(msg_type: &str) -> bool {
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
    assert_eq!(frame_lane(7, true), Lane::Data(7));
    assert_eq!(frame_lane(7, false), Lane::Control);
    assert!(bulk_has_room(0, BULK_QUEUE_SHARE));
    assert!(!bulk_has_room(1, BULK_QUEUE_SHARE));
    assert!(!bulk_has_room(BULK_QUEUE_SHARE, 1));
    assert!(ends_a_stream("l2-close"), "a close follows its data");
    assert!(ends_a_stream("exec-close"));
    assert!(!ends_a_stream("exec-open"));
}

#[cfg(test)]
#[test]
fn every_primary_link_has_a_data_lane_and_a_worker_none() {
    assert!(has_data_lane(true));
    assert!(!has_data_lane(false), "a worker has one stream");
}
