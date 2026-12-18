//! Parser and batcher: raw lines in, ready-to-send batches out.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono_tz::Tz;
use siem_parser::ParseContext;
use siem_schema::{Event, ParseStatus};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until};
use uuid::Uuid;

use crate::config::BatchConfig;
use crate::listeners::RawLine;
use crate::metrics::Metrics;
use crate::spool::Batch;

/// Runs until every listener is gone and the queue is empty, then flushes.
///
/// `output` has a small capacity. When the writer falls behind, sending blocks
/// here, the input queue fills up, and the listeners apply backpressure.
pub async fn run(
    mut input: mpsc::Receiver<RawLine>,
    output: mpsc::Sender<Batch>,
    zone: Tz,
    config: BatchConfig,
    metrics: Arc<Metrics>,
) {
    let mut body: Vec<u8> = Vec::new();
    let mut rows = 0;
    let mut deadline = Instant::now();
    loop {
        let line = tokio::select! {
            line = input.recv() => line,
            // The clock starts with the first event of a batch.
            () = sleep_until(deadline), if rows > 0 => {
                if !flush(&mut body, &mut rows, &output).await { return }
                continue;
            }
        };
        let Some(line) = line else {
            flush(&mut body, &mut rows, &output).await;
            return;
        };
        let event = to_event(&line, zone);
        match event.parse_status {
            ParseStatus::Parsed => metrics.parsed.add(1),
            ParseStatus::Partial => metrics.partial.add(1),
            ParseStatus::Unparsed => metrics.unparsed.add(1),
        }
        let start = body.len();
        if let Err(error) = serde_json::to_writer(&mut body, &event) {
            tracing::error!(%error, "could not serialise an event");
            metrics.lost.add(1);
            body.truncate(start);
            continue;
        }
        body.push(b'\n');
        if rows == 0 {
            deadline = Instant::now() + Duration::from_millis(config.max_delay_ms);
        }
        rows += 1;
        if (rows >= config.max_events || body.len() >= config.max_bytes)
            && !flush(&mut body, &mut rows, &output).await
        {
            return;
        }
    }
}

async fn flush(body: &mut Vec<u8>, rows: &mut usize, output: &mpsc::Sender<Batch>) -> bool {
    if *rows == 0 {
        return true;
    }
    let batch = Batch { id: Uuid::now_v7(), rows: *rows, body: Bytes::from(std::mem::take(body)) };
    *rows = 0;
    output.send(batch).await.is_ok()
}

fn to_event(line: &RawLine, zone: Tz) -> Event {
    let ctx = ParseContext {
        received_at: line.received_at,
        sender_ip: line.sender,
        transport: line.transport,
        default_zone: zone,
    };
    // The parser is tested and fuzzed not to panic. If it does anyway, one crafted
    // packet must not be able to switch off logging.
    let mut event =
        catch_unwind(AssertUnwindSafe(|| siem_parser::parse(&line.data, &ctx))).unwrap_or_else(|_| {
            tracing::error!(sender = %line.sender, "BUG: the parser panicked; line stored unparsed");
            let raw = String::from_utf8_lossy(&line.data).into_owned();
            let mut event = Event::new(line.received_at, line.sender, line.transport, raw);
            event.tag("parser_panic");
            event
        });
    if line.truncated {
        event.tag("truncated");
    }
    // A signed-in agent's host is its certificate name, not a value it chose itself.
    if let Some(identity) = &line.identity {
        event.host = identity.to_string();
        event.tag("signed_in");
    }
    event
}
