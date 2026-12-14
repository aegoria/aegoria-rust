use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::Context;

// the last max_lines non empty lines of a file, or all of them when max_lines is 0.
// bytes that are not utf8 are replaced, one bad character should not hide a line
pub fn read_tail(path: &Path, max_lines: usize) -> anyhow::Result<Vec<String>> {
    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut lines = VecDeque::new();
    for chunk in BufReader::new(file).split(b'\n') {
        let chunk = chunk.with_context(|| format!("cannot read {}", path.display()))?;
        let line = String::from_utf8_lossy(&chunk);
        let line = line.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        if max_lines > 0 && lines.len() == max_lines {
            lines.pop_front();
        }
        lines.push_back(line.to_string());
    }
    Ok(lines.into())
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
