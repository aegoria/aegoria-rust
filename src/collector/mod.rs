pub mod hosts;
pub mod volume;

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

use anyhow::Context;

// longer lines are cut here, so a file without line ends cannot fill the memory. journald itself
// stops at 48 kb, everything else well before that
pub const MAX_LINE: usize = 64 * 1024;
// what the newest lines of one file may hold together
const MAX_TAIL: usize = 64 * 1024 * 1024;
// where to start looking for them. most lines are shorter
const USUAL_LINE: u64 = 512;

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

// the last max_lines non empty lines of a file, or all of them when max_lines is 0. a busy web server writes
// gigabytes, so only the end of the file is read, and more of it when its lines are long
pub fn read_tail(path: &Path, max_lines: usize) -> anyhow::Result<Vec<String>> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let failed = || format!("cannot read {}", path.display());
    let size = file.metadata().with_context(failed)?.len();
    let mut wanted = if max_lines == 0 { size } else { max_lines as u64 * USUAL_LINE };
    loop {
        let start = size.saturating_sub(wanted);
        // a pipe says it is empty, and cannot be rewound
        if size > 0 {
            file.seek(SeekFrom::Start(start.saturating_sub(1))).with_context(failed)?;
        }
        let lines = last_lines(BufReader::new(&file), start > 0, max_lines).with_context(failed)?;
        if start == 0 || lines.len() == max_lines || wanted > MAX_TAIL as u64 {
            return Ok(lines);
        }
        wanted *= 8;
    }
}

// everything another program writes, such as journalctl
pub fn read_stdin() -> anyhow::Result<Vec<String>> {
    last_lines(io::stdin().lock(), false, 0).context("cannot read standard input")
}

// bytes that are not utf8 are replaced, one bad character should not hide a line
fn last_lines(
    mut reader: impl BufRead,
    in_the_middle: bool,
    max_lines: usize,
) -> io::Result<Vec<String>> {
    let mut raw = Vec::new();
    if in_the_middle {
        read_line(&mut reader, &mut raw)?;
    }
    let mut lines: VecDeque<String> = VecDeque::new();
    let mut size = 0;
    loop {
        raw.clear();
        if read_line(&mut reader, &mut raw)?.0 == 0 {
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
    fn the_end_of_a_big_file_is_the_same_as_the_end_of_a_small_one() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let lines: Vec<String> = (0..5_000)
            .map(|i| format!("{i} {}", "x".repeat(if i % 7 == 0 { 3_000 } else { 9 })))
            .collect();
        file.write_all((lines.join("\n") + "\n").as_bytes()).unwrap();
        for wanted in [1, 2, 3, 7, 100, 4_999, 5_000, 6_000] {
            let expected = &lines[lines.len().saturating_sub(wanted)..];
            assert_eq!(read_tail(file.path(), wanted).unwrap(), expected, "the last {wanted}");
        }
        assert_eq!(read_tail(file.path(), 0).unwrap(), lines);
    }

    #[test]
    fn missing_files_are_an_error() {
        assert!(read_tail(Path::new("/no/such/file"), 10).is_err());
    }
}
