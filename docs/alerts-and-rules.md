# Alerts and rules

`siem-detect` runs every rule in [`deploy/rules`](../deploy/rules) once a minute over the
latest events. An attack that keeps going stays **one alert**, which keeps counting; after
30 minutes with no new events, the next one is a new alert.

On the **Alerts** page you open an alert to see what it means, the events behind it and its
history, and you mark it **investigating**, **resolved** or **false alarm** and write
notes. That history can't be changed afterwards, and every step is in the
[audit log](accounts-and-permissions.md#the-audit-log). Each alert links to MITRE ATT&CK
and to its events. Handling alerts needs the **Handle alerts** permission.

## What the built-in rules find

| Rule | Fires when |
|---|---|
| Password guessing from one address | 10 failed logins from one address in 5 minutes |
| One address tries many accounts | 5+ user names from one address in 15 minutes |
| Successful login after failed attempts | 5 failures then a success from the same address |
| Repeated failed sudo, account locked out, guessing at a locked screen | as the names say |
| Login from a new country, login through Tor | a user's first country in 30 days; a Tor exit |
| New user account, someone made administrator | on servers/computers with the agent |
| Logs deleted, security protection turned off, malware found | Windows and macOS |
| New service or scheduled task, suspicious PowerShell, hacking tool installed | |
| New port open to the network | a program starts listening |
| Port scan, network sweep | 20 ports or 20 addresses blocked for one source in 5 minutes |
| Threat stopped by the gateway | UniFi IPS |
| Traffic let in from a known bad address, connection to a botnet server | blocklists |
| Agent format sent as plain syslog | a plain-syslog sender poses as an agent (see [Security](security.md)) |
| A device stopped sending logs | agents after 45 min, other devices after 2 hours |

`docker compose exec detect siem-detect rules` lists the active rules.

## Writing a rule

A rule is a ClickHouse condition over `siem.events`, grouped and counted over a window:

```toml
[[rule]]
id = "rdp-from-outside"
name = "Remote desktop from the internet"
severity = "high"
description = "Someone logged in over remote desktop from a public address."
window = "10m"
where = "event_type = 'login_succeeded' AND attributes['method'] = 'remote desktop' AND NOT isIPAddressInRange(toString(src_ip), '::ffff:192.168.0.0/112')"
group_by = ["user", "src_ip"]       # one alert per user and address
having = "hits >= 1"                # the default
summary = "{user} logged in over remote desktop from {src_ip}"
mitre = ["T1021.001"]
```

Put it in a `.toml` file in `deploy/rules` and run `./start.sh restart`. A rule ClickHouse
rejects is logged (`./start.sh logs detect`) and skipped; the others keep running.

Useful extras:

- **`values`** adds named aggregates, e.g. `ports = "uniqExact(dst_port)"`, for use in
  `having` and `summary`.
- **`dictGetOrDefault('siem.geo', 'country', …)`** and **`siem.intel`** give an address's
  country and blocklists.
- **`match_on = "ingested_at"`** makes the window use arrival time instead of the sender's
  own time, for rules that must not be dodged by backdating a log line.
- **`group_by`** also accepts `src_country` and `dst_country`, looked up from the address.

## Richer rule types

Besides the threshold rule above, three kinds live in the same files and still produce
ordinary, growing alerts:

- **`[[firstseen]]`** — fires when a group appears that wasn't seen within a longer
  `baseline`. E.g. `group_by = ["host", "src_country"]`, `baseline = "21d"`: the first
  successful login to a host from a country it was never reached from before.
- **`[[beacon]]`** — fires on connections that repeat on a steady clock, the signature of
  command-and-control malware. Give `group_by = ["host", "dst_ip"]`, `min_hits`,
  `min_interval`/`max_interval`, and `max_jitter` (how regular the gaps must be, stddev ÷
  mean). Exposes `{beacon_interval}` and `{beacon_jitter}` for the summary.
- **`[[sequence]]`** — fires when, for the same `join` key within the window, at least
  `first_min` events matching `first` are followed by an event matching `then` — such as
  many failed logins then a success from one address (`{attempts}` in the summary).

See `deploy/rules/*.toml` for working examples (`new-country-login`, `c2-beacon`,
`brute-force-success`) and `crates/siem-detect/src/rules.rs` for the full format.

> **Rules are trusted like configuration.** They are SQL; whoever can edit `deploy/rules`
> can read every event. They run as a ClickHouse user that can only read events and write
> alerts. See [Security model](security.md).

## Threat intelligence (countries and blocklists)

Every address on the page shows its country and whether it's on a public blocklist. The
data lives in ClickHouse dictionaries, so it applies to old events too. `siem-detect`
downloads it — the only part of the SIEM with internet access:

| Source | What | Refreshed |
|---|---|---|
| [DB-IP Lite](https://db-ip.com) | country of every address (CC BY 4.0) | monthly |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | hijacked networks run by criminals | every 6 hours |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch) | command servers of banking malware | every 6 hours |
| [CINS Army](https://cinsscore.com) | addresses that scan and attack | every 6 hours |
| [Tor exit nodes](https://check.torproject.org/torbulkexitlist) | the Tor anonymity network | every 6 hours |

**Settings** shows when each was last updated. Without internet the rest works and
countries stay empty. A list not updated for 3 days is dropped rather than trusted. Lists
and their URLs are in `[intel]` in `deploy/config/detect*.toml`.
