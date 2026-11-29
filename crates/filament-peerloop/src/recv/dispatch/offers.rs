//! Re-offers of a transfer already in flight (resume, a moved link,
//! `-o -` streams) and the consent question an offer asks.

use super::*;

/// One stream already open for the file a re-offer names: who it belongs
/// to, which transfer, and the link build it was accepted on.
pub struct Lingering<'a> {
    pub pid: &'a str,
    pub id: &'a str,
    pub accepted_on: Option<net::SourceId>,
}

/// Whether a re-offer is the same sender replacing its own lingering
/// stream(s) for that file. Such a sender has judged those streams dead, and
/// the transport its pid maps to now is the fresh link it re-dialed, so that
/// link's activity says nothing about the old stream. Pure.
///
/// Two shapes. A resume: the sender saw our accept, streamed, and asks to
/// continue. And the SAME transfer offered again without resume over a link
/// rebuilt since we accepted it: the sender never saw our `file-accept` (our
/// channel died before it arrived, the half-open link), re-dialed, and asked
/// again. Nothing can flow on that stream (the link it was accepted on is
/// gone, and a sender streams nothing before it sees the accept), so the
/// "first stream wins" rule would only wedge the send. On the link the stream
/// was accepted on, a repeated offer stays a duplicate: that accept may still
/// arrive.
pub fn resume_replaces_own_stream<'a>(
    is_resume: bool,
    lingering: impl Iterator<Item = Lingering<'a>>,
    offering_pid: &str,
    offer_id: &str,
    link_source: Option<net::SourceId>,
) -> bool {
    let mut reasked = true;
    for l in lingering {
        if l.pid != offering_pid {
            return false;
        }
        reasked &= l.id == offer_id && l.accepted_on.is_some() && l.accepted_on != link_source;
    }
    is_resume || reasked
}

/// Whether a re-offer is the same transfer MOVED to another link by its
/// sender: every lingering stream for that file carries the offer's transfer
/// id, sits on a different link, and that link proved the same device as the
/// one offering now. A transfer id is minted by one sender process (its random
/// uid and the file's index), so the same id from the same proven device is
/// that process, and it streams a transfer over one link at a time. A send
/// riding its daemon's warm link that fell back to its own link does exactly
/// this; the daemon's link can read busy for a while after, and the "first
/// stream wins" rule would ignore the resume and wedge the send. A device that
/// is not proven on either link never matches. Pure.
pub fn transfer_moved_link<'a>(
    lingering: impl Iterator<Item = (&'a str, &'a str, Option<&'a str>)>,
    offering_pid: &str,
    offer_id: &str,
    offering_device: Option<&str>,
) -> bool {
    let Some(device) = offering_device else {
        return false;
    };
    let mut any = false;
    for (pid, id, held_by) in lingering {
        if pid == offering_pid || id != offer_id || held_by != Some(device) {
            return false;
        }
        any = true;
    }
    any
}

/// `receive -o -`: the open stdout streams a new offer is the same transfer
/// as. Same transfer id, from the same signaling peer or (after a re-dial)
/// the same verified sender. Pure. Stdout cannot seek, so every key returned
/// is a stream whose sink the offer must continue, never a second sink.
pub fn stdout_streams_of_transfer<'a>(
    open: impl Iterator<Item = (&'a (String, u32), &'a str, Option<&'a str>)>,
    offering_pid: &str,
    offer_id: &str,
    offering_sender: Option<&str>,
) -> Vec<(String, u32)> {
    open.filter(|(k, id, sender)| {
        *id == offer_id
            && (k.0 == offering_pid || (sender.is_some() && *sender == offering_sender))
    })
    .map(|(k, _, _)| k.clone())
    .collect()
}

pub fn offer_question(
    log: &dyn LogSink,
    sender: &str,
    name: &str,
    size: u64,
    paired: bool,
) -> String {
    let sender = if sender.is_empty() {
        "unknown peer"
    } else {
        sender
    };
    let name = filament_transfer::safe_incoming_name(name);
    let hint = if paired { " [paired]" } else { "" };
    format!(
        "  {}{} offers {} ({}), accept? [y/N] ",
        log.paint(Tone::Bold, sender),
        hint,
        name,
        crate::present::human(size)
    )
}
