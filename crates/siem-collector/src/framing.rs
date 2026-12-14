//! Splits a TCP/TLS byte stream into syslog messages.
//!
//! TCP has no message boundaries, and syslog has two conventions for adding them
//! (RFC 6587):
//! * octet counting: `83 <34>1 2026-...` (length, space, message)
//! * newline framing: one message per line
//!
//! Which one is in use is detected per message: an octet count starts with a
//! digit, a syslog message with `<`.

use std::io;

use bytes::{Buf, Bytes, BytesMut};
use tokio_util::codec::Decoder;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub data: Bytes,
    /// The message exceeded the size limit and was cut off.
    pub truncated: bool,
}

pub struct SyslogFraming {
    max: usize,
    /// Skipping the rest of an oversized line.
    discarding: bool,
}

impl SyslogFraming {
    pub fn new(max: usize) -> Self {
        SyslogFraming { max, discarding: false }
    }

    fn decode_line(&mut self, buf: &mut BytesMut) -> Option<Frame> {
        match buf.iter().position(|b| *b == b'\n') {
            Some(end) => {
                let mut data = buf.split_to(end);
                buf.advance(1);
                let truncated = data.len() > self.max;
                data.truncate(self.max);
                Some(Frame { data: data.freeze(), truncated })
            }
            None if buf.len() > self.max => {
                self.discarding = true;
                let data = buf.split_to(self.max).freeze();
                Some(Frame { data, truncated: true })
            }
            None => None,
        }
    }
}

impl Decoder for SyslogFraming {
    type Item = Frame;
    type Error = io::Error;

    fn decode(&mut self, buf: &mut BytesMut) -> io::Result<Option<Frame>> {
        loop {
            if self.discarding {
                match buf.iter().position(|b| *b == b'\n') {
                    Some(end) => {
                        buf.advance(end + 1);
                        self.discarding = false;
                    }
                    None => {
                        buf.clear();
                        return Ok(None);
                    }
                }
            }
            // Blank lines, or the newline some senders add after a counted message.
            let blank = buf.iter().take_while(|b| matches!(b, b'\n' | b'\r' | b'\0')).count();
            buf.advance(blank);

            let frame = match octet_count(buf) {
                Count::Incomplete => return Ok(None),
                Count::NotCounted => self.decode_line(buf),
                Count::Message { header, length } if length > self.max => {
                    // Skipping it would mean trusting a length we just rejected.
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("message of {length} bytes after a {header}-byte header exceeds the limit"),
                    ));
                }
                Count::Message { header, length } => {
                    if buf.len() < header + length {
                        return Ok(None);
                    }
                    buf.advance(header);
                    Some(Frame { data: buf.split_to(length).freeze(), truncated: false })
                }
            };
            match frame {
                Some(frame) if frame.data.is_empty() => continue,
                frame => return Ok(frame),
            }
        }
    }

    /// The peer hung up. Whatever is left is a last line without its newline.
    fn decode_eof(&mut self, buf: &mut BytesMut) -> io::Result<Option<Frame>> {
        if let Some(frame) = self.decode(buf)? {
            return Ok(Some(frame));
        }
        if buf.is_empty() {
            return Ok(None);
        }
        let mut data = buf.split();
        let truncated = data.len() > self.max;
        data.truncate(self.max);
        Ok(Some(Frame { data: data.freeze(), truncated }))
    }
}

enum Count {
    NotCounted,
    Incomplete,
    Message { header: usize, length: usize },
}

fn octet_count(buf: &[u8]) -> Count {
    /// Enough for 99,999,999 bytes; the configured maximum is checked later.
    const MAX_DIGITS: usize = 8;
    let digits = buf.iter().take(MAX_DIGITS + 1).take_while(|b| b.is_ascii_digit()).count();
    // RFC 6587: the count never has a leading zero.
    if digits == 0 || digits > MAX_DIGITS || buf.first() == Some(&b'0') {
        return Count::NotCounted;
    }
    match buf.get(digits) {
        None => Count::Incomplete,
        Some(b' ') => {
            let length = buf.iter().take(digits).fold(0, |n, d| n * 10 + usize::from(d - b'0'));
            Count::Message { header: digits + 1, length }
        }
        Some(_) => Count::NotCounted,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use proptest::strategy::Strategy;

    use super::*;

    /// Feeds `input` in pieces of `chunk` bytes, like a slow network would.
    fn frames(input: &[u8], chunk: usize) -> io::Result<Vec<(String, bool)>> {
        let mut codec = SyslogFraming::new(16);
        let (mut buf, mut out) = (BytesMut::new(), Vec::new());
        let mut push = |f: Frame| {
            assert!(f.data.len() <= 16);
            out.push((String::from_utf8_lossy(&f.data).into_owned(), f.truncated));
        };
        for piece in input.chunks(chunk) {
            buf.extend_from_slice(piece);
            while let Some(frame) = codec.decode(&mut buf)? {
                push(frame);
            }
        }
        while let Some(frame) = codec.decode_eof(&mut buf)? {
            push(frame);
        }
        Ok(out)
    }

    fn texts(input: &[u8]) -> Vec<String> {
        let whole = frames(input, usize::MAX).unwrap();
        // The result must not depend on how the network splits the stream.
        assert_eq!(whole, frames(input, 1).unwrap());
        assert_eq!(whole, frames(input, 3).unwrap());
        whole.into_iter().map(|(text, _)| text).collect()
    }

    #[test]
    fn newline_framing() {
        assert_eq!(texts(b"<1>a\n\r\n<1>b\n<1>tail"), ["<1>a", "<1>b", "<1>tail"]);
    }

    #[test]
    fn octet_counting_allows_newlines_inside() {
        assert_eq!(texts(b"6 <1>a\nb5 <1>cd\n4 <1>e"), ["<1>a\nb", "<1>cd", "<1>e"]);
    }

    #[test]
    fn mixed_framing_on_one_connection() {
        assert_eq!(texts(b"4 <1>a<1>b\n"), ["<1>a", "<1>b"]);
    }

    #[test]
    fn long_lines_are_cut_and_the_stream_recovers() {
        let input = b"<1>0123456789abcdefXYZ\n<1>next\n";
        for chunk in [1, 3, usize::MAX] {
            let got = frames(input, chunk).unwrap();
            assert_eq!(got, [("<1>0123456789abc".to_owned(), true), ("<1>next".to_owned(), false)]);
        }
    }

    #[test]
    fn oversized_count_is_an_error() {
        assert!(frames(b"99999 <1>a", 4).is_err());
    }

    proptest::proptest! {
        /// Whatever arrives, in whatever pieces: no panic, no oversized message, and
        /// the result depends only on the bytes.
        #[test]
        fn arbitrary_streams(
            parts in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::sample::select(vec!["\n", "\r\n", "<13>", "5 ", "16 ", "99 ", "0", "123456789 ", "abcdefghijklmnopqrst"])
                        .prop_map(|s| s.as_bytes().to_vec()),
                    proptest::collection::vec(proptest::prelude::any::<u8>(), 0..8),
                ],
                0..20,
            ),
            chunk in 1_usize..9,
        ) {
            let input = parts.concat();
            let whole = frames(&input, usize::MAX);
            let pieces = frames(&input, chunk);
            proptest::prop_assert_eq!(whole.is_ok(), pieces.is_ok());
            if let (Ok(whole), Ok(pieces)) = (whole, pieces) {
                proptest::prop_assert_eq!(whole, pieces);
            }
        }
    }
}
