use std::fs::{File, Metadata};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use tokio::sync::mpsc;
use tokio::time::{Duration, interval};
use tracing::{info, warn};

const POLL_INTERVAL_MS: u64 = 500;

// follows one log file the way `tail -F` does: survives rotation, truncation and files that do not
// exist yet, and never hands out half a line
pub struct LogTail {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    identity: Option<u64>,
    position: u64,
    partial: Vec<u8>,
}

impl LogTail {
    // only lines written from now on. a file that appears later is read from its start
    pub fn from_end(path: impl Into<PathBuf>) -> Self {
        let mut tail = Self {
            path: path.into(),
            reader: None,
            identity: None,
            position: 0,
            partial: Vec::new(),
        };
        if tail.open().is_ok()
            && let Some(reader) = tail.reader.as_mut()
            && let Ok(end) = reader.seek(SeekFrom::End(0))
        {
            tail.position = end;
        }
        tail
    }

    fn open(&mut self) -> std::io::Result<()> {
        let file = File::open(&self.path)?;
        self.identity = file_identity(&file.metadata()?);
        self.reader = Some(BufReader::new(file));
        self.position = 0;
        self.partial.clear();
        Ok(())
    }

    // complete lines added since the last call
    pub fn read_new(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        // finish the old file before switching, its last lines may have landed just before rotation
        self.drain(&mut lines);
        match std::fs::metadata(&self.path) {
            Ok(now) if self.reader.is_none() || self.was_replaced(&now) => {
                if let Err(e) = self.open() {
                    warn!("cannot open {}: {e}", self.path.display());
                } else {
                    self.drain(&mut lines);
                }
            }
            _ => {}
        }
        lines
    }

    fn was_replaced(&self, now: &Metadata) -> bool {
        now.len() < self.position || file_identity(now) != self.identity
    }

    fn drain(&mut self, lines: &mut Vec<String>) {
        let Some(reader) = self.reader.as_mut() else { return };
        loop {
            match reader.read_until(b'\n', &mut self.partial) {
                Ok(0) => break,
                Ok(n) => {
                    self.position += n as u64;
                    // no newline yet: the writer is mid line, keep it for the next round
                    if !self.partial.ends_with(b"\n") {
                        break;
                    }
                    let line = String::from_utf8_lossy(&self.partial).trim().to_string();
                    self.partial.clear();
                    if !line.is_empty() {
                        lines.push(line);
                    }
                }
                Err(e) => {
                    warn!("read error on {}: {e}", self.path.display());
                    break;
                }
            }
        }
    }
}

#[cfg(unix)]
fn file_identity(meta: &Metadata) -> Option<u64> {
    Some(std::os::unix::fs::MetadataExt::ino(meta))
}

// windows has no stable inode here, rotation is still noticed when the new file is shorter
#[cfg(not(unix))]
fn file_identity(_: &Metadata) -> Option<u64> {
    None
}

// follow a path in a spawned task, sending each new line to tx
pub fn spawn_watcher(path: &Path, tx: mpsc::Sender<String>) -> tokio::task::JoinHandle<()> {
    let mut tail = LogTail::from_end(path);
    info!("watching {}", path.display());
    tokio::spawn(async move {
        let mut tick = interval(Duration::from_millis(POLL_INTERVAL_MS));
        loop {
            tick.tick().await;
            for line in tail.read_new() {
                if tx.send(line).await.is_err() {
                    return;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write;

    fn append(path: &Path, text: &str) {
        let mut f = OpenOptions::new().create(true).append(true).open(path).unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    #[test]
    fn waits_for_the_end_of_a_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        append(&path, "old\n");
        let mut tail = LogTail::from_end(&path);
        assert!(tail.read_new().is_empty());
        append(&path, "half a ");
        assert!(tail.read_new().is_empty());
        append(&path, "line\nnext\n");
        assert_eq!(tail.read_new(), ["half a line", "next"]);
    }

    #[test]
    fn follows_rotation_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        append(&path, "old\n");
        let mut tail = LogTail::from_end(&path);

        append(&path, "last words\n");
        std::fs::rename(&path, dir.path().join("a.log.1")).unwrap();
        append(&path, "new file\n");
        assert_eq!(tail.read_new(), ["last words", "new file"]);

        std::fs::write(&path, "tiny\n").unwrap();
        assert_eq!(tail.read_new(), ["tiny"]);
    }

    #[test]
    fn picks_up_a_file_created_later() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("late.log");
        let mut tail = LogTail::from_end(&path);
        assert!(tail.read_new().is_empty());
        append(&path, "first\n");
        assert_eq!(tail.read_new(), ["first"]);
    }
}
