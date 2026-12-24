use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use anyhow::Context;

// longer lines are cut here, so a file without line ends cannot fill the memory. journald itself
// stops at 48 kb, everything else well before that
pub const MAX_LINE: usize = 64 * 1024;
// what the newest lines of one file may hold together
const MAX_TAIL: usize = 64 * 1024 * 1024;

// reads up to the end of the line and keeps what fits. `line` may already hold its beginning.
// returns how many bytes were read, and whether the line is complete
pub fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<(u64, bool)> {
    let mut read = 0;
    loop {
        let buffer = match reader.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if buffer.is_empty() {
            return Ok((read, false));
        }
        let end = buffer.iter().position(|b| *b == b'\n');
        let piece = &buffer[..end.unwrap_or(buffer.len())];
        line.extend_from_slice(&piece[..piece.len().min(MAX_LINE - line.len())]);
        let used = end.map_or(buffer.len(), |at| at + 1);
        reader.consume(used);
        read += used as u64;
        if end.is_some() {
            return Ok((read, true));
        }
    }
}

// the last max_lines non empty lines of a file, or all of them when max_lines is 0.
// bytes that are not utf8 are replaced, one bad character should not hide a line
pub fn read_tail(path: &Path, max_lines: usize) -> anyhow::Result<Vec<String>> {
    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut raw = Vec::new();
    let mut lines: VecDeque<String> = VecDeque::new();
    let mut size = 0;
    loop {
        raw.clear();
        let read = read_line(&mut reader, &mut raw);
        if read.with_context(|| format!("cannot read {}", path.display()))?.0 == 0 {
            return Ok(lines.into());
        }
        let line = String::from_utf8_lossy(&raw);
        if line.trim().is_empty() {
            continue;
        }
        let line = line.trim_end().to_string();
        size += line.len();
        lines.push_back(line);
        while max_lines > 0 && (lines.len() > max_lines || size > MAX_TAIL) {
            size -= lines.pop_front().map_or(0, |oldest| oldest.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn keeps_the_newest_lines() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"one\n\ntwo\r\nthr\xffee\n").unwrap();
        assert_eq!(read_tail(file.path(), 2).unwrap(), ["two", "thr\u{fffd}ee"]);
        assert_eq!(read_tail(file.path(), 0).unwrap().len(), 3);
    }

    #[test]
    fn missing_files_are_an_error() {
        assert!(read_tail(Path::new("/no/such/file"), 10).is_err());
    }
}
