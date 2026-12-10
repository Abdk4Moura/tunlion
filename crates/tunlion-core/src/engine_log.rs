//! An opt-in file log for the engine a Core runs. By default the engine logs
//! nothing (`NoLog`): an app has no terminal. When the file `engine-log` exists
//! in the Core's directory, info and debug lines go to `engine.log` beside it,
//! capped at [`CAP`] (the file starts again when it is full). For diagnosing a
//! device in hand; nothing is written unless someone created the marker.

use filament_peerloop::host::{Level, LogSink, NoLog, Tone};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MARKER: &str = "engine-log";
const FILE: &str = "engine.log";
const CAP: u64 = 2 * 1024 * 1024;

pub(crate) struct FileLog {
    path: PathBuf,
    lock: Mutex<()>,
}

/// The engine's log for a Core rooted at `dir`: the file log when the marker
/// is there, else nothing.
pub(crate) fn engine_log(dir: &Path) -> Arc<dyn LogSink> {
    if dir.join(MARKER).exists() {
        Arc::new(FileLog { path: dir.join(FILE), lock: Mutex::new(()) })
    } else {
        Arc::new(NoLog)
    }
}

impl FileLog {
    fn write(&self, level: &str, line: &str) {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        if std::fs::metadata(&self.path).map(|m| m.len() > CAP).unwrap_or(false) {
            let _ = std::fs::remove_file(&self.path);
        }
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(f, "{secs} {level} {line}");
        }
    }
}

impl LogSink for FileLog {
    fn debug(&self, line: &str) {
        self.write("debug", line)
    }
    fn trace(&self, _line: &str) {}
    fn say(&self, line: &str) {
        self.write("info", line)
    }
    fn critical(&self, line: &str) {
        self.write("critical", line)
    }
    fn paint(&self, _tone: Tone, s: &str) -> String {
        s.to_string()
    }
    fn glyph_ok(&self) -> &'static str {
        "ok"
    }
    fn glyph_warn(&self) -> &'static str {
        "!"
    }
    fn enabled(&self, level: Level) -> bool {
        level <= Level::Debug
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_logged_unless_the_marker_is_there() {
        let dir = tempfile::tempdir().unwrap();
        engine_log(dir.path()).say("a line");
        assert!(!dir.path().join(FILE).exists());
        std::fs::write(dir.path().join(MARKER), b"").unwrap();
        let log = engine_log(dir.path());
        log.say("refused: not a verified device");
        log.debug("detail");
        log.trace("too much");
        let text = std::fs::read_to_string(dir.path().join(FILE)).unwrap();
        assert!(text.contains("info refused: not a verified device"));
        assert!(text.contains("debug detail"));
        assert!(!text.contains("too much"));
    }
}
