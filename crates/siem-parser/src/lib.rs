//! Turns raw log lines into [`siem_schema::Event`]s.
//!
//! This crate does no I/O and keeps no state: bytes in, event out. That makes it
//! easy to test and fuzz, which matters because every byte it sees may have been
//! chosen by an attacker.
//!
//! Two promises hold for any input whatsoever:
//! 1. **It never panics.** Checked by property tests here and the fuzz targets in
//!    `fuzz/`; indexing and `unwrap` are also linted against.
//! 2. **It never drops a line.** [`parse`] returns an `Event`, not a `Result`. A
//!    line nobody understands becomes an event with `parse_status = unparsed`
//!    and the original text in `raw`.
//!
//! Layers, outermost first:
//! * [`syslog`]: the envelope (priority, time, host, process)
//! * [`cef`] / [`netfilter`]: the message body; [`agent`]: our own agents' fields
//! * [`normalize`]: picks the right body parser and maps it to the schema

pub mod agent;
pub mod cef;
pub mod netfilter;
pub mod normalize;
pub mod syslog;
pub mod time;

pub use normalize::{ParseContext, parse};
