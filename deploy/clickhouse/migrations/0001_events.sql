-- The common event table. Mirrors `Event` in crates/siem-schema/src/lib.rs.
CREATE DATABASE IF NOT EXISTS siem;

CREATE TABLE IF NOT EXISTS siem.events
(
    event_id       UUID,
    -- Delta stores differences between neighbouring values; since rows are
    -- time-sorted those are tiny, and ZSTD then compresses them very well.
    timestamp      DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
    ingested_at    DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
    sender_ip      IPv6,
    transport      LowCardinality(String),

    -- LowCardinality = dictionary encoding: ideal for columns with few distinct
    -- values (below roughly 10k). `user` is a plain String because a password
    -- spray can fill it with thousands of made-up names.
    host           LowCardinality(String),
    source_type    LowCardinality(String),
    event_category LowCardinality(String),
    event_type     LowCardinality(String),
    severity       Enum8('info' = 1, 'low' = 2, 'medium' = 3, 'high' = 4, 'critical' = 5),

    -- IPv4 is stored mapped (::ffff:a.b.c.d), so one column serves both families.
    -- Nullable because "no IP in this event" must not look like an address.
    src_ip         Nullable(IPv6),
    src_port       Nullable(UInt16),
    dst_ip         Nullable(IPv6),
    dst_port       Nullable(UInt16),

    user           String,
    process        LowCardinality(String),
    action         LowCardinality(String),
    outcome        LowCardinality(String),

    message        String CODEC(ZSTD(3)),
    raw            String CODEC(ZSTD(3)),
    parse_status   Enum8('parsed' = 1, 'partial' = 2, 'unparsed' = 3),
    tags           Array(LowCardinality(String)),
    attributes     Map(LowCardinality(String), String) CODEC(ZSTD(3)),

    -- Skip indexes: let ClickHouse ignore whole blocks of rows that cannot
    -- contain the address or user you are pivoting on.
    INDEX idx_src_ip src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_dst_ip dst_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_user   user   TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
-- One partition per day: retention drops whole days instantly. This is only safe
-- because the collector clamps timestamps to a sane window; otherwise one device
-- with a broken clock could create thousands of partitions.
PARTITION BY toYYYYMMDD(timestamp)
-- Every query has a time range, so time comes first, rounded to the hour so that
-- source_type and event_category still narrow the search inside each hour. A full
-- timestamp in first place would make the columns after it useless for filtering.
ORDER BY (toStartOfHour(timestamp), source_type, event_category, timestamp)
TTL toDateTime(timestamp) + INTERVAL 90 DAY DELETE
SETTINGS
    ttl_only_drop_parts = 1,
    -- Plain MergeTree does not deduplicate retried inserts by default. With this
    -- window on, re-sending a batch with the same insert_deduplication_token is a
    -- no-op, which makes the collector's retry and replay logic safe.
    non_replicated_deduplication_window = 10000;
