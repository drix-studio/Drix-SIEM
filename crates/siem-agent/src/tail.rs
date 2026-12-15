#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
//! Follows a log file that grows and gets rotated, like `tail -F`.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

/// Lines this long are cut; nothing legitimate in the files we follow comes close.
const MAX_LINE: usize = 64 * 1024;

pub struct Follower {
    path: PathBuf,
    /// Identifies the file, so that a new one after rotation is noticed.
    identity: Option<(u64, u64)>,
    offset: u64,
    partial: Vec<u8>,
}

impl Follower {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let mut follower = Follower { path: path.into(), identity: None, offset: 0, partial: Vec::new() };
        // What is already in the file is history, not news.
        if let Some((identity, length)) = follower.stat() {
            (follower.identity, follower.offset) = (Some(identity), length);
        }
        follower
    }

    /// Complete lines added since the last call.
    pub fn new_lines(&mut self) -> Vec<String> {
        let Some((identity, length)) = self.stat() else { return Vec::new() };
        if self.identity != Some(identity) || length < self.offset {
            // Rotated or truncated: the file is new, read it from the start.
            (self.identity, self.offset) = (Some(identity), 0);
            self.partial.clear();
        }
        if length == self.offset {
            return Vec::new();
        }
        let mut bytes = Vec::new();
        let read = File::open(&self.path).and_then(|mut file| {
            file.seek(SeekFrom::Start(self.offset))?;
            file.take(length - self.offset).read_to_end(&mut bytes)
        });
        let Ok(count) = read else { return Vec::new() };
        self.offset += count as u64;
        self.partial.extend_from_slice(&bytes);
        let mut lines = Vec::new();
        while let Some(end) = self.partial.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            let line = line.get(..line.len().saturating_sub(1)).unwrap_or_default();
            lines.push(
                String::from_utf8_lossy(line.get(..MAX_LINE.min(line.len())).unwrap_or_default())
                    .into_owned(),
            );
        }
        if self.partial.len() > MAX_LINE {
            self.partial.clear();
        }
        lines
    }

    fn stat(&self) -> Option<((u64, u64), u64)> {
        let metadata = std::fs::metadata(&self.path).ok()?;
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            (metadata.dev(), metadata.ino())
        };
        #[cfg(not(unix))]
        let identity = (0, 0);
        Some((identity, metadata.len()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn follows_growth_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dpkg.log");
        std::fs::write(&path, "old line\n").unwrap();
        let mut follower = Follower::new(&path);
        assert!(follower.new_lines().is_empty(), "history is skipped");

        let mut file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"one\ntw").unwrap();
        assert_eq!(follower.new_lines(), ["one"]);
        file.write_all(b"o\n").unwrap();
        assert_eq!(follower.new_lines(), ["two"], "a line written in two parts is one line");

        // logrotate: the file is moved away and a new one starts.
        std::fs::rename(&path, dir.path().join("dpkg.log.1")).unwrap();
        std::fs::write(&path, "fresh\n").unwrap();
        assert_eq!(follower.new_lines(), ["fresh"]);
        std::fs::remove_file(&path).unwrap();
        assert!(follower.new_lines().is_empty());
    }
}
