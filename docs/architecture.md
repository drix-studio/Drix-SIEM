# Architecture

Drix SIEM is a handful of small services that each do one job. This page explains how
they fit together and where your data lives.

## The big picture

```
 UniFi gateway ──UDP/TCP 514──┐
 Drix agents ───TLS 6514──────┤   (Linux, Windows, macOS)
                              ▼
   ┌──────────────── siem-collector ────────────────┐
   │ allowlist + rate limit → parse → batch → write │──TLS──► ClickHouse
   └──────────────────────────────────────┬─────────┘            ▲
                        ClickHouse down?  ▼                      │ read-only user
                                      disk spool              siem-api ──► SQLite
                                                                 ▲ TLS     (users, sessions,
                                                               Envoy        audit log)
                                                    HTTPS 8443   ▲
                                                              browser

 siem-detect ── every minute: rules over the events ──► alerts (ClickHouse)
             └─ every 6 hours: country data and blocklists from the internet
```

Every connection in that picture is **TLS 1.3 with post-quantum key exchange**. See
[Security model](security.md#encryption).

## The services

| Service | Role |
|---|---|
| **siem-collector** | Receives syslog (UDP/TCP 514) and agent events (TLS 6514). Checks the sender allowlist, rate-limits, parses and normalises each line, batches, and writes to ClickHouse. If ClickHouse is down, it spools to disk and replays later. |
| **siem-api** | The brain of the web page: login, sessions, audit log, event search, dashboard figures, device/agent management. Reads events from ClickHouse with a **read-only** user; keeps accounts, sessions and the audit log in **SQLite**. Serves the compiled frontend. |
| **siem-detect** | Runs every detection rule over the events once a minute and raises alerts into ClickHouse. It is the only part with internet access: every 6 hours it refreshes country data and blocklists. |
| **Envoy** | The TLS front door (port 8443). The API can only be reached through it. It normalises paths, limits header sizes and connections, rate-limits the whole site, and reveals nothing about itself. |
| **ClickHouse** | The event and alert store. Fast columnar database; holds the bulk of your data. |

## How a log becomes an event

1. A device sends a line — as syslog (gateway) or as an agent frame (servers/laptops).
2. The collector checks the sender is allowed and within its rate limit.
3. A parser recognises the format (syslog, CEF, netfilter, the Drix agent format) and
   **normalises** it into one common event shape: time, severity, source and destination
   address, user, host, action, outcome, category, and so on. A line no parser understands
   keeps its raw text and is marked `partial` or `unparsed` — **nothing is dropped**.
4. Each address is tagged, at display time, with its **country** and any **blocklist** it
   appears on, using ClickHouse dictionaries — so this enrichment applies to old events too.
5. The event is written to ClickHouse.
6. Once a minute, `siem-detect` runs the rules over recent events and raises or updates
   alerts.

## Where your data lives

| Data | Stored in | Notes |
|---|---|---|
| Events and alerts | **ClickHouse** (`clickhouse-data` volume) | Retention is 90 days by default. |
| Accounts, sessions, the audit log, device certificates | **SQLite** (`api-data` volume) | Append-only audit log at the application level. |
| Certificates and passwords | **`secrets/`** on the host | Back this up. Never commit it. |
| Disk spool (when ClickHouse is unreachable) | collector volume (`spool/`) | Replayed automatically; failures land in `spool/dead/`. |

For backups, retention changes and password rotation, see [Operations](operations.md).

## The agent

`crates/siem-agent` is one program that runs on Linux, macOS and Windows and reports the
security-relevant events of each platform. It holds a **persistent, one-way** TLS
connection to the collector on port 6514 and streams events as they happen, plus a
sign-of-life every 15 minutes. If the SIEM is unreachable, up to 20,000 events wait in
memory until it comes back.

For what each platform reports and how the agent is installed, see
[Sending logs](sending-logs.md).

## The code, at a glance

| Path | Contents |
|---|---|
| `crates/siem-schema` | The common event type everything shares. |
| `crates/siem-parser` | Syslog, CEF, netfilter parsing and normalisation. No I/O. |
| `crates/siem-tls` | The TLS policy every Rust component uses. |
| `crates/siem-clickhouse` | Small HTTPS client for ClickHouse. |
| `crates/siem-collector` | Listeners, allowlist, rate limiting, batching, disk spool. |
| `crates/siem-agent` | The cross-platform agent. |
| `crates/siem-detect` | Rules, alerts, quiet-device checks, threat-intel refresh. |
| `crates/siem-api` | Login, sessions, audit, search, figures, device management; serves the UI. |
| `web` | React + Vite + Tailwind + shadcn/ui. One folder per page in `src/features`. |
| `deploy` | ClickHouse schema and users, Envoy, rules, service config, systemd units. |
| `fuzz` | Fuzz targets for the parsers. |

The ClickHouse schema (with the reasons for its ordering, partitioning and retention) is
in `deploy/clickhouse/migrations/0001_events.sql`.
