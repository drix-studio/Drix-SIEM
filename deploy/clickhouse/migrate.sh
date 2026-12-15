#!/bin/bash
# Creates the schema and the least-privilege users. Every statement can be run
# again, so this runs on each start: that is how schema updates and password
# changes get applied.
#
# Environment:
#   CH_HOST                    host name, must match the server certificate
#   CH_ADMIN_USER              user that may create tables and users
#   SECRETS                    directory with ch_{admin,ingest,read}_password
#   CLIENT_CONFIG, MIGRATIONS  paths to client.xml and to the .sql files
set -euo pipefail

: "${CH_HOST:=clickhouse}" "${CH_ADMIN_USER:=siem_admin}" "${SECRETS:=/run/secrets}"
: "${CLIENT_CONFIG:=/siem/client.xml}" "${MIGRATIONS:=/siem/migrations}"

# The client reads CLICKHOUSE_PASSWORD itself, which keeps it out of `ps`.
CLICKHOUSE_PASSWORD="$(cat "$SECRETS/ch_admin_password")"
export CLICKHOUSE_PASSWORD

client() {
    clickhouse-client --config-file "$CLIENT_CONFIG" --secure --host "$CH_HOST" --port 9440 \
        --user "$CH_ADMIN_USER" "$@"
}

for file in "$MIGRATIONS"/*.sql; do
    echo "applying $(basename "$file")"
    client --queries-file "$file"
done

# Hash the passwords here, so they never appear in ClickHouse's query log. Plain
# SHA-256 is enough because these are long random strings, not chosen by people.
hash_of() { tr -d '\r\n' < "$SECRETS/$1" | sha256sum | cut -d' ' -f1; }
ingest_hash="$(hash_of ch_ingest_password)"
read_hash="$(hash_of ch_read_password)"
detect_hash="$(hash_of ch_detect_password)"

echo "applying users and grants"
client <<SQL
-- Collector: may add events. Cannot read them back, change or delete them.
CREATE USER IF NOT EXISTS siem_ingest IDENTIFIED WITH sha256_hash BY '$ingest_hash';
ALTER USER siem_ingest IDENTIFIED WITH sha256_hash BY '$ingest_hash';
REVOKE ALL ON *.* FROM siem_ingest;
GRANT INSERT ON siem.events TO siem_ingest;

-- Web API: may only read events. readonly = 1 also stops it from changing the
-- limits below, which keep one heavy search from taking the server down.
CREATE USER IF NOT EXISTS siem_read IDENTIFIED WITH sha256_hash BY '$read_hash';
ALTER USER siem_read IDENTIFIED WITH sha256_hash BY '$read_hash'
    SETTINGS readonly = 1, max_execution_time = 15, max_memory_usage = 2000000000, max_threads = 4,
             output_format_json_quote_64bit_integers = 0;
REVOKE ALL ON *.* FROM siem_read;
GRANT SELECT ON siem.events TO siem_read;
GRANT SELECT ON siem.alerts TO siem_read;
GRANT SELECT ON siem.host_hourly TO siem_read;
GRANT SELECT ON siem.geo_networks TO siem_read;
GRANT SELECT ON siem.intel_networks TO siem_read;
GRANT dictGet ON siem.geo TO siem_read;
GRANT dictGet ON siem.intel TO siem_read;

-- Detection: reads events, writes alerts, and refreshes the country and blocklist
-- data. It cannot change or delete events.
CREATE USER IF NOT EXISTS siem_detect IDENTIFIED WITH sha256_hash BY '$detect_hash';
ALTER USER siem_detect IDENTIFIED WITH sha256_hash BY '$detect_hash'
    SETTINGS max_execution_time = 30, max_memory_usage = 2000000000, max_threads = 4,
             output_format_json_quote_64bit_integers = 0;
REVOKE ALL ON *.* FROM siem_detect;
GRANT SELECT ON siem.events TO siem_detect;
GRANT SELECT ON siem.host_hourly TO siem_detect;
GRANT SELECT, INSERT ON siem.alerts TO siem_detect;
GRANT SELECT, INSERT ON siem.geo_networks TO siem_detect;
GRANT SELECT, INSERT ON siem.intel_networks TO siem_detect;
GRANT dictGet ON siem.geo TO siem_detect;
GRANT dictGet ON siem.intel TO siem_detect;
-- Only grantable for all dictionaries; geo and intel are the only ones there are.
GRANT SYSTEM RELOAD DICTIONARY ON *.* TO siem_detect;
SQL
echo "done"
