-- Alerts, device activity, and country and reputation data for IP addresses.
-- Like 0001, every statement can be run again.

-- Alerts written by siem-detect. An alert grows while its attack goes on, and each
-- change is a new row with a higher `version`; ReplacingMergeTree keeps the newest
-- one (read with FINAL). Whether someone has handled the alert is kept by the API in
-- SQLite, so that this table stays append-only.
CREATE TABLE IF NOT EXISTS siem.alerts
(
    alert_id    UUID,
    version     UInt64,
    rule_id     LowCardinality(String),
    rule_name   String,
    severity    Enum8('info' = 1, 'low' = 2, 'medium' = 3, 'high' = 4, 'critical' = 5),
    summary     String,
    -- The rule's explanation: what it means and what to do.
    description String,
    -- What the alert is about, for example {'src_ip': '203.0.113.7'}.
    entity      Map(LowCardinality(String), String),
    first_seen  DateTime64(3, 'UTC'),
    last_seen   DateTime64(3, 'UTC'),
    hits        UInt64,
    -- Up to 20 of the events that set it off.
    event_ids   Array(UUID),
    mitre       Array(LowCardinality(String))
)
ENGINE = ReplacingMergeTree(version)
PARTITION BY toYYYYMM(first_seen)
ORDER BY alert_id
TTL toDateTime(first_seen) + INTERVAL 365 DAY DELETE;
ALTER TABLE siem.alerts ADD COLUMN IF NOT EXISTS description String AFTER summary;

-- How many events each device sent per hour. Kept up to date by the view below at
-- every insert, so the device list never has to scan all events.
CREATE TABLE IF NOT EXISTS siem.host_hourly
(
    host        LowCardinality(String),
    hour        DateTime('UTC'),
    source_type LowCardinality(String),
    sender_ip   IPv6,
    transport   LowCardinality(String),
    events      SimpleAggregateFunction(sum, UInt64),
    last_seen   SimpleAggregateFunction(max, DateTime64(3, 'UTC'))
)
ENGINE = AggregatingMergeTree
ORDER BY (host, hour, source_type, sender_ip, transport)
TTL hour + INTERVAL 90 DAY DELETE;

-- The view runs as this user, not as the collector: the collector may only insert
-- events, while the view has to read them. HOST NONE: nobody can log in as it.
CREATE USER IF NOT EXISTS siem_view IDENTIFIED WITH no_password HOST NONE;
REVOKE ALL ON *.* FROM siem_view;
GRANT SELECT ON siem.events TO siem_view;
GRANT INSERT ON siem.host_hourly TO siem_view;

CREATE MATERIALIZED VIEW IF NOT EXISTS siem.host_hourly_mv TO siem.host_hourly
DEFINER = siem_view SQL SECURITY DEFINER AS
SELECT host, toStartOfHour(ingested_at) AS hour, source_type, sender_ip, transport,
       count() AS events, max(ingested_at) AS last_seen
FROM siem.events
GROUP BY host, hour, source_type, sender_ip, transport;
-- For installations whose view was created before it had a definer.
ALTER TABLE siem.host_hourly_mv MODIFY DEFINER = siem_view SQL SECURITY DEFINER;

-- The view only sees new inserts. Fill it from what is already stored, once.
INSERT INTO siem.host_hourly
SELECT host, toStartOfHour(ingested_at) AS hour, source_type, sender_ip, transport,
       count() AS events, max(ingested_at) AS last_seen
FROM siem.events
WHERE (SELECT count() FROM siem.host_hourly) = 0
GROUP BY host, hour, source_type, sender_ip, transport;

-- Country per network (DB-IP Lite) and networks on public blocklists. siem-detect
-- downloads them and inserts each list whole, with a new `loaded_at`; the
-- dictionaries read only the newest copy of each list. Networks are IPv6 prefixes,
-- with IPv4 written as ::ffff:a.b.c.d/(96 + n), to match the event columns.
CREATE TABLE IF NOT EXISTS siem.geo_networks
(
    network   String,
    country   LowCardinality(String),
    loaded_at DateTime('UTC')
)
ENGINE = MergeTree
ORDER BY (loaded_at, network)
TTL loaded_at + INTERVAL 70 DAY DELETE;

CREATE TABLE IF NOT EXISTS siem.intel_networks
(
    network   String,
    list      LowCardinality(String),
    category  LowCardinality(String),
    loaded_at DateTime('UTC')
)
ENGINE = MergeTree
ORDER BY (list, loaded_at, network)
-- A list that has not been refreshed for this long is dropped rather than trusted.
TTL loaded_at + INTERVAL 3 DAY DELETE;

-- Old copies are not deleted at once, only when the TTL above runs out.
-- Dictionaries load through this user. It has no password but can only connect
-- from inside the ClickHouse container, and can only read these two public lists.
CREATE USER IF NOT EXISTS siem_dictionary IDENTIFIED WITH no_password HOST LOCAL;
REVOKE ALL ON *.* FROM siem_dictionary;
GRANT SELECT ON siem.geo_networks TO siem_dictionary;
GRANT SELECT ON siem.intel_networks TO siem_dictionary;

CREATE DICTIONARY IF NOT EXISTS siem.geo
(
    network String,
    country String
)
PRIMARY KEY network
SOURCE(CLICKHOUSE(
    USER 'siem_dictionary'
    QUERY 'SELECT network, any(country) FROM siem.geo_networks
           WHERE loaded_at = (SELECT max(loaded_at) FROM siem.geo_networks) GROUP BY network'))
LAYOUT(IP_TRIE)
LIFETIME(MIN 600 MAX 900);

CREATE DICTIONARY IF NOT EXISTS siem.intel
(
    network  String,
    lists    String,
    category String
)
PRIMARY KEY network
SOURCE(CLICKHOUSE(
    USER 'siem_dictionary'
    QUERY 'SELECT network, arrayStringConcat(arraySort(groupUniqArray(list)), '','') AS lists,
                  arrayStringConcat(arraySort(groupUniqArray(category)), '','') AS category
           FROM siem.intel_networks
           WHERE (list, loaded_at) IN (SELECT list, max(loaded_at) FROM siem.intel_networks GROUP BY list)
           GROUP BY network'))
LAYOUT(IP_TRIE)
LIFETIME(MIN 300 MAX 600);
