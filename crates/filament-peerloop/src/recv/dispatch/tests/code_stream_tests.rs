use super::{
    apply_code_stream_action, code_stream_action, take_streams_of, CodeStreamAction,
    CodeStreamEvent,
};
use crate::recv::IncomingFile;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64};
use std::sync::Arc;

const EVENTS: [CodeStreamEvent; 5] = [
    CodeStreamEvent::Ready,
    CodeStreamEvent::Chunk,
    CodeStreamEvent::FileEnd,
    CodeStreamEvent::Completion,
    CodeStreamEvent::Cancel,
];

#[test]
fn a_code_transfer_event_acts_only_on_the_covered_link() {
    use crate::conn::CodeContinuation::{Holds, Lost, NoLink};
    for e in EVENTS {
        assert_eq!(code_stream_action(true, true, true, Some(Holds), e), CodeStreamAction::Continue, "{e:?}");
        assert_eq!(code_stream_action(true, true, true, Some(Lost), e), CodeStreamAction::Retire, "{e:?}");
        assert_eq!(code_stream_action(true, true, false, Some(Lost), e), CodeStreamAction::Ignore, "{e:?}");
        assert_eq!(code_stream_action(true, true, false, Some(NoLink), e), CodeStreamAction::Ignore, "{e:?}");
        assert_eq!(code_stream_action(true, false, true, None, e), CodeStreamAction::Ignore, "{e:?}");
        assert_eq!(code_stream_action(false, false, false, None, e), CodeStreamAction::Continue, "{e:?}");
        assert_eq!(code_stream_action(false, true, false, Some(Lost), e), CodeStreamAction::Continue, "{e:?}");
        let no_link = code_stream_action(true, true, true, Some(NoLink), e);
        if e == CodeStreamEvent::Completion {
            assert_eq!(no_link, CodeStreamAction::Continue);
        } else {
            assert_eq!(no_link, CodeStreamAction::Ignore, "{e:?}");
        }
    }
}

#[test]
fn retiring_takes_only_that_peers_streams() {
    let mut by_sid: HashMap<(String, u32), &str> = HashMap::new();
    by_sid.insert(("sid-s1".into(), 1), "s1-a");
    by_sid.insert(("sid-s1".into(), 3), "s1-b");
    by_sid.insert(("sid-other".into(), 1), "other");
    let mut taken = take_streams_of(&mut by_sid, "sid-s1");
    taken.sort();
    assert_eq!(taken, vec!["s1-a", "s1-b"]);
    assert!(!by_sid.keys().any(|(p, _)| p == "sid-s1"));
    assert_eq!(by_sid.len(), 1);
    assert!(take_streams_of(&mut by_sid, "sid-s1").is_empty());
}

/// An in-flight stream with `bytes` already written to its `.part`.
fn incoming(part_path: &PathBuf, bytes: &[u8]) -> IncomingFile {
    std::fs::write(part_path, bytes).expect("write fixture part");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(part_path)
        .expect("open fixture part");
    IncomingFile {
        id: "id-1".into(),
        name: "f.bin".into(),
        size: bytes.len() as u64 * 2,
        received: Arc::new(AtomicU64::new(bytes.len() as u64)),
        ranges: Arc::new(std::sync::Mutex::new(vec![(0, bytes.len() as u64)])),
        file: Arc::new(file),
        part_path: part_path.clone(),
        full: None,
        inflight: Arc::new(AtomicI64::new(0)),
        end_seen: Arc::new(AtomicBool::new(false)),
        completion: Arc::new(crate::recv::CompletionGate::default()),
        ack_sid: 0,
        last_tick: 0,
        bar: Box::new(crate::present::NoBar),
        write_err: Arc::new(std::sync::Mutex::new(None)),
        stdout: None,
        sender: None,
        accepted_on: None,
    }
}

fn part_in_temp(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("code-stream-{tag}-{}-{nanos}.part", std::process::id()))
}

#[tokio::test]
async fn applying_the_action_keeps_or_retires_the_stream() {
    use crate::conn::CodeContinuation::{Holds, Lost, NoLink};
    let log = crate::host::NoLog;
    let mine = part_in_temp("mine");
    let other = part_in_temp("other");
    let mut by_sid: HashMap<(String, u32), IncomingFile> = HashMap::new();
    by_sid.insert(("sid-s1".into(), 1), incoming(&mine, b"abcd"));
    by_sid.insert(("sid-x".into(), 1), incoming(&other, b"wxyz"));

    // Holds: every event acts; the stream stays.
    for e in EVENTS {
        let action = code_stream_action(true, true, true, Some(Holds), e);
        assert!(apply_code_stream_action(action, &mut by_sid, "sid-s1", &log, e).await.unwrap());
    }
    assert!(by_sid.contains_key(&("sid-s1".to_string(), 1)));

    // NoLink: a completion finishes; chunk and file-end are not acted on.
    let action = code_stream_action(true, true, true, Some(NoLink), CodeStreamEvent::Completion);
    assert!(apply_code_stream_action(action, &mut by_sid, "sid-s1", &log, CodeStreamEvent::Completion)
        .await
        .unwrap());
    for e in [CodeStreamEvent::Chunk, CodeStreamEvent::FileEnd] {
        let action = code_stream_action(true, true, true, Some(NoLink), e);
        assert!(!apply_code_stream_action(action, &mut by_sid, "sid-s1", &log, e).await.unwrap());
    }
    assert!(by_sid.contains_key(&("sid-s1".to_string(), 1)));

    // Lost on a file-cancel: the transfer ends before the cancel runs; the
    // stream is released and its `.part` is kept with its bytes.
    let action = code_stream_action(true, true, true, Some(Lost), CodeStreamEvent::Cancel);
    assert!(apply_code_stream_action(action, &mut by_sid, "sid-s1", &log, CodeStreamEvent::Cancel)
        .await
        .is_err());
    assert!(!by_sid.contains_key(&("sid-s1".to_string(), 1)));
    assert_eq!(std::fs::read(&mine).expect("the .part is kept"), b"abcd");
    assert!(by_sid.contains_key(&("sid-x".to_string(), 1)));

    let _ = std::fs::remove_file(&mine);
    let _ = std::fs::remove_file(&other);
}
