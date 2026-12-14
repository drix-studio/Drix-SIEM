//! Any bytes a sender can deliver, through the entire parser.
#![no_main]

use chrono::DateTime;
use libfuzzer_sys::fuzz_target;
use siem_parser::{ParseContext, time};
use siem_schema::Transport;

fuzz_target!(|data: &[u8]| {
    let ctx = ParseContext {
        received_at: DateTime::from_timestamp(1_797_000_000, 0).unwrap(),
        sender_ip: [192, 0, 2, 1].into(),
        transport: Transport::Udp,
        default_zone: chrono_tz::Europe::Copenhagen,
    };
    let event = siem_parser::parse(data, &ctx);
    // Storage relies on this: one partition per day.
    let age = event.ingested_at - event.timestamp;
    assert!(age <= time::MAX_AGE && age >= -time::MAX_FUTURE);
    serde_json::to_vec(&event).unwrap();
});
