use super::{resume_replaces_own_stream, stdout_streams_of_transfer, transfer_moved_link, Lingering};
use filament_transport::net::SourceId;

/// A warm send that fell back: the transfer was accepted on the daemon's
/// link and is offered again, same id, from the same proven device over
/// the sender's own link. That replaces the lingering stream whether or
/// not the sender saw the accept. Anything short of that keeps the
/// flowing check: another transfer id, a link that proved another device
/// (or none), or the same link.
#[test]
fn a_transfer_moved_by_its_sender_to_another_link_replaces_its_stream() {
    let held = |pid, id, dev| [(pid, id, dev)].into_iter();
    assert!(transfer_moved_link(held("daemon", "t1", Some("boxa")), "cli", "t1", Some("boxa")));
    assert!(!transfer_moved_link(held("daemon", "t0", Some("boxa")), "cli", "t1", Some("boxa")));
    assert!(!transfer_moved_link(held("daemon", "t1", Some("boxc")), "cli", "t1", Some("boxa")));
    assert!(!transfer_moved_link(held("daemon", "t1", None), "cli", "t1", Some("boxa")));
    assert!(!transfer_moved_link(held("daemon", "t1", Some("boxa")), "cli", "t1", None));
    assert!(!transfer_moved_link(held("cli", "t1", Some("boxa")), "cli", "t1", Some("boxa")));
    // Every lingering stream must be that transfer's, and there must be one.
    assert!(!transfer_moved_link(
        [("daemon", "t1", Some("boxa")), ("x", "t1", Some("boxc"))].into_iter(),
        "cli",
        "t1",
        Some("boxa")
    ));
    assert!(!transfer_moved_link(std::iter::empty(), "cli", "t1", Some("boxa")));
}

/// The chaos replay's repaired send: it re-dialed the same sid and
/// re-offered with resume, and the receiver ignored it as a duplicate.
#[test]
fn a_same_sender_resume_replaces_its_lingering_stream() {
    let old = Some(SourceId::next());
    let l = |pid: &'static str| Lingering { pid, id: "t1", accepted_on: old };
    assert!(resume_replaces_own_stream(true, [l("sid-a")].into_iter(), "sid-a", "t1", old));
    // Not a resume, on the link it was accepted on: a concurrent duplicate
    // keeps the flowing check.
    assert!(!resume_replaces_own_stream(false, [l("sid-a")].into_iter(), "sid-a", "t1", old));
    // A different sender (a rejoin on a new sid) keeps the flowing check.
    assert!(!resume_replaces_own_stream(true, [l("sid-a")].into_iter(), "sid-b", "t1", old));
    assert!(!resume_replaces_own_stream(true, [l("sid-a"), l("sid-b")].into_iter(), "sid-a", "t1", old));
}

/// The half-open link: our `file-accept` never reached the sender (our
/// channel died first), so it re-dialed the same sid and offered the SAME
/// transfer again, without resume because it never saw the accept. The
/// stream we opened for that accept lingers and the fresh link reads busy;
/// ignored as a duplicate, the send waited out its answer bound.
#[test]
fn a_same_transfer_reoffered_on_a_rebuilt_link_replaces_its_stream() {
    let (old, fresh) = (Some(SourceId::next()), Some(SourceId::next()));
    let l = |pid: &'static str, id: &'static str| Lingering { pid, id, accepted_on: old };
    assert!(resume_replaces_own_stream(false, [l("sid-a", "t1")].into_iter(), "sid-a", "t1", fresh));
    // The link the accept went out on is still there: it may yet arrive.
    assert!(!resume_replaces_own_stream(false, [l("sid-a", "t1")].into_iter(), "sid-a", "t1", old));
    // A different transfer of the same file name keeps the flowing check.
    assert!(!resume_replaces_own_stream(false, [l("sid-a", "t0")].into_iter(), "sid-a", "t1", fresh));
    // Another sender offering that id keeps it too.
    assert!(!resume_replaces_own_stream(false, [l("sid-a", "t1")].into_iter(), "sid-b", "t1", fresh));
    // A stream with no recorded link is never judged replaced.
    let unknown = Lingering { pid: "sid-a", id: "t1", accepted_on: None };
    assert!(!resume_replaces_own_stream(false, [unknown].into_iter(), "sid-a", "t1", fresh));
}

/// `-o -`: a re-offer of the same transfer finds its open stdout stream,
/// from the same peer or the same verified sender re-dialed, so it never
/// opens a second sink. Another transfer, or an unverified stranger
/// reusing the id, is not that stream.
#[test]
fn stdout_reoffer_finds_its_open_stream() {
    let a = ("sid-a".to_string(), 1u32);
    let b = ("sid-b".to_string(), 2u32);
    let open = || {
        vec![(&a, "t1", Some("laptop")), (&b, "t2", None)].into_iter()
    };
    assert_eq!(stdout_streams_of_transfer(open(), "sid-a", "t1", Some("laptop")), vec![a.clone()]);
    assert_eq!(stdout_streams_of_transfer(open(), "sid-z", "t1", Some("laptop")), vec![a.clone()]);
    assert!(stdout_streams_of_transfer(open(), "sid-z", "t1", None).is_empty());
    assert!(stdout_streams_of_transfer(open(), "sid-z", "t1", Some("other")).is_empty());
    assert!(stdout_streams_of_transfer(open(), "sid-a", "t3", Some("laptop")).is_empty());
    assert_eq!(stdout_streams_of_transfer(open(), "sid-b", "t2", None), vec![b.clone()]);
}

/// End state of a mid-transfer relay-to-direct upgrade: the receiver's
/// lingering relay stream holds a partial; the sender's re-offer lands on
/// the direct link. Before the direct identity proves, the moved-link
/// decision refuses (the v1 lost-data bug: sender streams into an
/// unregistered sid and the file ends torn); once proven, the resume is
/// accepted at the receiver's .part offset and the completed file hashes
/// to the sender's offered digest.
#[tokio::test]
async fn a_proven_moved_link_resume_completes_with_matching_sha256() {
    use sha2::{Digest, Sha256};
    let held = |pid, id, dev| [(pid, id, dev)].into_iter();
    assert!(
        !transfer_moved_link(held("daemon", "t1", Some("boxa")), "cli", "t1", None),
        "pre-proof re-offer accepted as moved (v1 lost-data shape)"
    );
    assert!(
        transfer_moved_link(held("daemon", "t1", Some("boxa")), "cli", "t1", Some("boxa")),
        "post-proof re-offer refused as moved"
    );

    let content: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let sha = hex::encode(Sha256::digest(&content));
    let split = 40_000u64;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let part_path = std::env::temp_dir().join(format!(
        "moved-resume-{}-{}.part",
        std::process::id(),
        nanos
    ));
    std::fs::write(&part_path, &content[..split as usize]).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&part_path)
        .unwrap();
    let inc = crate::recv::IncomingFile {
        id: "t1".into(),
        name: "big.bin".into(),
        size: content.len() as u64,
        received: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(split)),
        ranges: std::sync::Arc::new(std::sync::Mutex::new(vec![(0, split)])),
        file: std::sync::Arc::new(file),
        part_path: part_path.clone(),
        full: Some(sha.clone()),
        inflight: std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0)),
        end_seen: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        completion: std::sync::Arc::new(crate::recv::CompletionGate::default()),
        ack_sid: 0,
        last_tick: 0,
        bar: Box::new(crate::present::NoBar),
        write_err: std::sync::Arc::new(std::sync::Mutex::new(None)),
        stdout: None,
        sender: None,
        accepted_on: None,
    };
    // The remainder lands on the direct link at the receiver offset.
    filament_transfer::pwrite_at(&inc.file, &content[split as usize..], split).unwrap();
    {
        let mut ranges = inc.ranges.lock().unwrap();
        filament_transfer::record_range(&mut ranges, split, content.len() - split as usize);
    }
    inc.received.store(content.len() as u64, std::sync::atomic::Ordering::Relaxed);
    inc.end_seen.store(true, std::sync::atomic::Ordering::Relaxed);
    let result = crate::recv::verify_incoming(&inc).await;
    assert!(
        matches!(result, filament_proto::VerifyResult::Match),
        "moved-link resumed file did not verify: {result:?}"
    );
    let on_disk = std::fs::read(&part_path).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&on_disk)), sha);
    let _ = std::fs::remove_file(&part_path);
}
