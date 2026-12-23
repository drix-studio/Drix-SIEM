# Drix SIEM

A SIEM built from scratch as a learning project: Rust for collection and the API,
ClickHouse for storage, React for the interface.

It receives syslog and events from its own agents for Linux, Windows and macOS,
normalises and stores them, marks the country and blocklist status of every address,
and runs detection rules that raise alerts. The web page has an overview, search, alert
handling and a list of every device that sends logs.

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

Every connection in the picture is TLS 1.3 with post-quantum key exchange; see
[Encryption](#encryption).

> **Full documentation** is in [`docs/`](docs/README.md): getting started, architecture,
> sending logs, managing devices, using the dashboard, alerts and rules, accounts and
> permissions, operations, and the security model. This README is the one-page overview.

## Quick start

You need Docker with Compose and `openssl`.

```sh
./install.sh     # asks a few questions, builds everything, creates your account
./start.sh       # from then on: starts the SIEM and shows a menu
```

Open <https://localhost:8443>. The browser warns about the certificate because your
machine does not know the CA that the installer created. Import `secrets/ca.crt` as a
trusted authority to get rid of the warning.

`install.sh` can be run again to change its answers, for example to open the web page to
other machines, or to renew the certificates. It keeps logs, accounts and passwords.

Everything in the menu is also a command:

| Command | |
|---|---|
| `./start.sh start`, `stop`, `restart` | Stopping keeps all data |
| `./start.sh status` | Is it running, and are logs arriving? |
| `./start.sh logs [service]` | Follow the service logs |
| `./start.sh mac-logs on`, `off` | Collect this Mac's own security events |
| `./start.sh samples` | Send made-up UniFi events |
| `./start.sh add-user`, `password`, `users` | Manage accounts |
| `./start.sh audit [count]` | Who logged in and searched for what |
| `./start.sh update` | Rebuild after changing the code |

## Adding servers and computers

Open **Devices → Add a device** in the web page. For Linux, macOS and Windows it makes
an installer with everything inside: the agent, this SIEM's certificate and its address.
Nothing else has to be downloaded on the computer you set up. Linux and macOS get one
script each; Windows gets a zip file with the agent and a small script. Each checks the
agent's SHA-256 before installing it.

| System | Install | Remove |
|---|---|---|
| Linux (Debian, Ubuntu, Proxmox, Raspberry Pi OS; systemd, x86_64 or ARM) | `sudo sh install-drix-agent.sh` | `sudo sh install-drix-agent.sh --uninstall` |
| macOS (Apple Silicon or Intel), downloaded | `sh install-drix-agent-macos.sh` | `sh install-drix-agent-macos.sh --uninstall` |
| Windows 10/11, Server 2016+ | unpack `drix-agent-windows.zip`, then as administrator in that folder: `powershell -ExecutionPolicy Bypass -File .\install-drix-agent.ps1` | the same with `-Uninstall` |
| This Mac, from source (for development) | `./start.sh mac-logs on` | `./start.sh mac-logs off` |

The macOS download needs one extra step: unlike Linux and Windows, an Apple binary
cannot be built inside the Linux container. On a Mac with Rust, run
`scripts/build-macos-agent.sh` once (it writes a universal Apple Silicon + Intel binary
to `deploy/agents/macos/`), then rebuild with `./start.sh update`. The macOS option then
appears on **Add a device**. That binary is committed to the repository, so a server that
pulls the repo and rebuilds gets it automatically; build it again on a Mac and commit
whenever the agent code changes.

What the agent (`crates/siem-agent`) reports:

- **Linux**, from the systemd journal: SSH logins (failed, succeeded, unknown user names),
  `sudo`, `su`, `pkexec`, console logins, new and deleted users, group changes (with a mark
  for sudo, wheel, docker and the like), password changes, `crontab` edits, AppArmor
  denials, Proxmox web logins and VM or container starts, stops, creation and deletion, and
  firewall drops logged by iptables, nftables or ufw. From `/var/log/dpkg.log`: installed
  and removed packages.
- **Windows**, from the Event Log: logons (with remote desktop), run-as (explicit-credential)
  logons, failed logons with the reason, lockouts, accounts created, changed or deleted,
  members added to groups (with a mark for administrators), cleared logs, new/changed
  services and scheduled tasks, audit policy changes, Microsoft Defender detections and the
  action taken and real-time protection being turned off, and PowerShell scripts that look
  like attack tools.
- **macOS**, from the unified log: screen locks and wrong passwords, remote logins over SSH,
  `sudo`, admin rights, apps asking for the camera or microphone, and XProtect.
- **Everywhere:** which programs connect to which addresses, which ports are open, and
  a sign of life every 15 minutes.

How it runs:

- Events go over TLS 1.3 with post-quantum key exchange. The agent only accepts the
  collector's certificate, signed by this SIEM's own CA. While the SIEM cannot be
  reached, up to 20,000 events wait in memory.
- On **Linux** it runs as the system user `drix-agent`, which can read the logs (groups
  `systemd-journal` and `adm`) and nothing else, in a sandboxed systemd service. Without
  root it sees other users' connections but not which program they belong to.
- On **Windows** it runs as SYSTEM from a scheduled task that starts with Windows and
  restarts it if it stops: only administrators may read the Security log. Its messages
  are in `C:\ProgramData\Drix SIEM Agent\agent.log`. What Windows logs depends on its audit
  policy; logons, account changes and cleared logs are logged by default.
- On the **Mac** it runs as you (see below).
- The address the installer uses must be in the collector's certificate. Give the
  SIEM's IP address or name to `./install.sh` when it asks, and the page offers it.
- The list of addresses a computer talks to says a lot about its user. Only install the
  agent on other people's computers with their permission.

### Logs from this Mac

```sh
scripts/mac-logs.sh preview   # shows what would be sent, without sending it
./start.sh mac-logs on        # needs Rust; runs in the background, also after a restart
./start.sh mac-logs off       # stops it and removes everything it installed
```

- It runs as you, without admin rights, so it only sees **your** programs' connections.
- It looks every 10 seconds, so a very short connection can be missed. The same program and
  address are reported again after 30 minutes.
- Apple does not document its log messages. After a macOS update, lock the screen once and
  check that it shows up.

## Alerts

`siem-detect` runs every rule in [`deploy/rules`](deploy/rules) once a minute over the
latest events. An attack that goes on stays one alert, which keeps counting; after 30
minutes without new events, the next one is a new alert. On the **Alerts** page you mark
an alert as *investigating*, *resolved* or *false alarm* and write notes; that history
cannot be changed afterwards, and every step is in the audit log.

| Rule | Fires when |
|---|---|
| Password guessing from one address | 10 failed logins from one address in 5 minutes |
| One address tries many accounts | 5 or more user names from one address in 15 minutes |
| Successful login after failed attempts | 5 failures and then a success from the same address |
| Repeated failed sudo, account locked out, guessing at a locked screen | as the names say |
| Login from a new country, login through Tor | a user's first country in 30 days; a Tor exit |
| New user account, someone was made administrator | on servers and computers with the agent |
| Logs were deleted, security protection turned off, malware found | Windows and macOS |
| New service or scheduled task, suspicious PowerShell, hacking tool installed | |
| New port open to the network | a program starts listening |
| Port scan, network sweep | 20 ports or 20 addresses blocked for one source in 5 minutes |
| Threat stopped by the gateway | UniFi IPS |
| Traffic let in from a known bad address, connection to a botnet server | blocklists |
| A device stopped sending logs | agents after 45 minutes, other devices after 2 hours |

`docker compose exec detect siem-detect rules` lists them. Each alert links to MITRE
ATT&CK and to the events behind it.

### Writing a rule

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

Put it in a `.toml` file in `deploy/rules` and run `./start.sh restart`. A rule that
ClickHouse rejects is logged (`./start.sh logs detect`) and left out; the others keep
running. `values` adds named aggregates such as `ports = "uniqExact(dst_port)"` for use in
`having` and `summary`. `dictGetOrDefault('siem.geo', 'country', ...)` and
`siem.intel` give an address's country and blocklists. `match_on = "ingested_at"` makes
the window use arrival time instead of the sender's own time, for rules that must not be
dodged by backdating a log line. `group_by` also accepts `src_country` and `dst_country`,
looked up from the address.

### Behavioural rule types

Besides the threshold rule above, three richer kinds live in the same files. Each is
written as its own table and still produces ordinary, growing alerts:

- **`[[firstseen]]`** — fires when a group appears that was not seen in a longer
  `baseline`. For example `group_by = ["host", "src_country"]`, `baseline = "21d"`:
  the first successful login to a host from a country it was never reached from before.
- **`[[beacon]]`** — fires on connections that repeat on a steady clock, the signature
  of command-and-control malware. Give `group_by = ["host", "dst_ip"]`, `min_hits`,
  `min_interval`/`max_interval`, and `max_jitter` (how regular the gaps must be, as
  stddev ÷ mean). Exposes `{beacon_interval}` and `{beacon_jitter}` for the summary.
- **`[[sequence]]`** — fires when, for the same `join` key within the window, at least
  `first_min` events matching `first` are followed by an event matching `then` — such
  as many failed logins and then a success from one address (`{attempts}` in the summary).

See `deploy/rules/*.toml` for working examples (`new-country-login`, `c2-beacon`,
`brute-force-success`) and `crates/siem-detect/src/rules.rs` for the full format.

## Countries and blocklists

Every address on the web page shows its country and whether it is on a public
blocklist. The data lives in ClickHouse dictionaries, so it applies to old events too.
`siem-detect` downloads it, the only part of the SIEM with internet access:

| Source | What | Refreshed |
|---|---|---|
| [DB-IP Lite](https://db-ip.com) | country of every address (CC BY 4.0) | monthly |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | hijacked networks run by criminals | every 6 hours |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch) | command servers of banking malware | every 6 hours |
| [CINS Army](https://cinsscore.com) | addresses that scan and attack | every 6 hours |
| [Tor exit nodes](https://check.torproject.org/torbulkexitlist) | the Tor anonymity network | every 6 hours |

**Settings** shows when each was last updated. Without internet the rest works and
countries stay empty. A list that has not been updated for 3 days is dropped rather than
trusted. Lists and their URLs are in `[intel]` in `deploy/config/detect*.toml`.

## Connecting the UniFi gateway

1. Check that the time zone you gave `install.sh` is the gateway's. Most syslog lines do
   not state one, so a wrong value shifts events by whole hours. Run `install.sh` again to
   change it.
2. In UniFi Network, go to **Settings → Control Plane → Integrations → Activity Logging**.
   Some versions call it *System Logging / SIEM*, or have a second one under
   **CyberSecure → Traffic Logging**.
3. Choose **SIEM Server**, and enter the IP address of the machine running this stack and
   port **514**.
4. Select the categories to send. Include **Security** (firewall, IDS/IPS) and **System**
   (admin activity, VPN).
5. Firewall rules only produce log lines if logging is switched on for that rule.
6. Press **Send Test Event**. It reports success but sends nothing unless the System
   category is selected, so check that first.
7. Search for the last 15 minutes in the interface.

### Nothing arrives?

| Check | How |
|---|---|
| Does the collector see anything? | `./start.sh status`. The totals are updated every minute. |
| `rejected_senders` is rising | Add the gateway's network to `allowed_senders` in `deploy/config/collector.docker.toml`, then `./start.sh restart`. |
| `received` stays at 0 | Packets are not reaching the host: check the host's firewall and the VLAN rules. `sudo tcpdump -ni any port 514` shows what arrives. |
| Events are there but at the wrong time | The time zone is wrong. Search a longer range and compare *Time* with *Received*. |

### Lines that are not understood

Formats are detected automatically, line by line. Nothing is dropped: a line without a
matching parser keeps its raw text and gets a `parse_status`:

- `parsed`: a format-specific parser understood it
- `partial`: valid syslog, but the message format is unknown
- `unparsed`: not recognised as syslog

Open **Not fully understood** on the overview to see what still needs a parser. To try parser changes on real
lines, without storing anything:

```sh
cargo run -p siem-collector -- parse --timezone Europe/Copenhagen < lines.log
```

Then add the line to `crates/siem-parser/tests/samples/unifi.log` as a test. Remove real
names and public addresses first.

## Using the web page

- **Overview** shows the period as a whole, with the open alerts. Everything on it is a
  link to the events behind it. Click a column in the chart, or drag across several, to
  zoom in.
- **Alerts** lists what the rules found. Open one to see what it means, its events and
  its history, and to handle it.
- **Events** searches. Type text, filters or both: `failed ip:203.0.113.5 port:22`. The
  filter names are `ip`, `port`, `host`, `user`, `type`, `category`, `action`, `severity`,
  `source`, `parsing`, `country` (two letters: `country:CN`) and `listed` (`listed:listed`
  for any blocklist, or `malicious`, `botnet`, `scanner`, `tor`). Use quotes for spaces:
  `host:"Office UDM Pro"`.
- **Attack map** draws a globe with a glowing arc from every source country to this
  network, points sized by how much came from each, and a ranked list; click a country
  to see its events. Needs threat intelligence (country data) enabled.
- **Devices** lists everything that sends logs, when it was last heard from, and its
  activity over 24 hours. **Add a device** makes the agent installers.
- In an event's details, every underlined value starts a search for it.
- **Cmd+K** (Ctrl+K) opens a menu to go to a page or look up an address, port or user.
- **Audit log** shows who logged in and searched for what. There are no roles yet: every
  account can see everything.
- **Settings** has the theme, your password, your other sessions, and the state of the
  country data and blocklists.
- The address bar always contains the complete search, so it can be bookmarked or shared.
- Red, orange and yellow always mean severity. Blue marks what you can act on.
- Pages do not refresh by themselves: each load is recorded in the audit log, and
  automatic requests would keep an unattended session logged in.

## Layout

| Path | Contents |
|---|---|
| `crates/siem-schema` | The common event type |
| `crates/siem-parser` | Syslog, CEF, netfilter and normalisation. No I/O. |
| `crates/siem-tls` | The TLS policy every Rust component uses: TLS 1.3, post-quantum key exchange |
| `crates/siem-clickhouse` | Small HTTPS client shared by both services |
| `crates/siem-collector` | Listeners, rate limiting, batching, disk spool |
| `crates/siem-agent` | The agent for Linux, Windows and macOS |
| `crates/siem-detect` | Detection rules, alerts, quiet devices, country data and blocklists |
| `crates/siem-api` | Login, sessions, audit log, search, dashboard figures. Serves the frontend. |
| `web` | React, Vite, Tailwind, shadcn/ui. One folder per page in `src/features`; colours and sizes in `src/index.css`. |
| `deploy` | ClickHouse schema, users and TLS policy, Envoy, detection rules, service configuration, systemd units |
| `fuzz` | Fuzz targets for the parsers |

The schema is in
[`deploy/clickhouse/migrations/0001_events.sql`](deploy/clickhouse/migrations/0001_events.sql),
with the reasons for ordering, partitioning and retention as comments.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
cargo +nightly fuzz run parse -- -max_total_time=60   # needs: cargo install cargo-fuzz

cd web && pnpm install && pnpm test
pnpm dev     # https://localhost:5173, uses the API from docker compose
```

## Operations

- **Retention** is 90 days. To change it, run
  `ALTER TABLE siem.events MODIFY TTL toDateTime(timestamp) + INTERVAL 30 DAY` as
  `siem_admin`. Editing the migration file only affects new installations.
- **Rotating passwords:** delete `secrets/ch_ingest_password` and
  `secrets/ch_read_password`, then run `./install.sh`. The `migrate` service applies the
  new ones.
- **Rejected batches** end up in `spool/dead/`; `./start.sh status` reports them, and
  `docker compose exec collector ls -R /var/lib/siem/spool` lists them. After fixing the cause, move them up one
  directory and restart the collector.
- **Backups:** `secrets/` and the `api-data` and `clickhouse-data` volumes.

## Installing without Docker

For a lab server it is simplest to run the compose file in a Debian VM on Proxmox. To run
the two services directly under systemd, with ClickHouse in its own VM or container:

1. **ClickHouse VM:** install ClickHouse 26.8 and copy `deploy/clickhouse/config.d/siem.xml`
   to `/etc/clickhouse-server/config.d/`, with the certificate paths adjusted. Issue a
   certificate that contains the VM's name. Create a user `siem_admin` with
   `access_management`, then run `deploy/clickhouse/migrate.sh` with `CH_HOST`, `SECRETS`,
   `CLIENT_CONFIG` and `MIGRATIONS` set. Only allow the SIEM server to reach port 8443.
2. **Build:** `cargo build --release` and `pnpm build`. Copy the two binaries to
   `/usr/local/bin` and `web/dist` to `/usr/share/siem/web`.
3. **Users:** `groupadd --system siem`, then
   `useradd --system --gid siem siem-collector` and the same for `siem-api` and
   `siem-detect`.
4. **Configuration:** copy `deploy/config/{collector,api}.toml` to `/etc/siem/`, the
   certificates to `/etc/siem/tls/` and the passwords to `/etc/siem/secrets/`. Make them
   `root:siem` with mode `0640`.
5. **Services:** copy `deploy/systemd/*.service` to `/etc/systemd/system/` and run
   `systemctl enable --now siem-collector siem-api siem-detect`. Copy `deploy/rules` to
   `/etc/siem/rules`. Browsers then talk to the API
   directly, with the same TLS policy as Envoy. To put Envoy in front anyway, use
   `deploy/envoy/envoy.yaml` with the certificate paths changed, and set
   `trusted_proxies` in `api.toml` to Envoy's address.
6. **ClickHouse TLS policy:** set `OPENSSL_CONF=/path/to/deploy/clickhouse/openssl.cnf`
   in the environment of `clickhouse-server` (a systemd drop-in with `Environment=`).
7. **First account:**
   `sudo -u siem-api siem-api --config /etc/siem/api.toml user add lucas`

## Encryption

Every encrypted connection uses **TLS 1.3**, and nothing older. The session keys come
from **X25519MLKEM768**: classical X25519 and the post-quantum ML-KEM-768 (NIST FIPS
203) combined. The keys stay secret as long as either of the two is unbroken, so traffic
recorded today cannot be decrypted later by a quantum computer ("harvest now, decrypt
later"). Certificates are still classical ECDSA: a signature only has to hold during the
handshake, and browsers do not accept post-quantum certificates yet.

| Connection | Post-quantum | Set in |
|---|---|---|
| Browser → Envoy (8443) | required | `deploy/envoy/envoy.yaml` |
| Envoy → API | required | the same file; `crates/siem-tls` |
| Collector and API → ClickHouse | required | `crates/siem-tls`; `deploy/clickhouse/openssl.cnf` |
| Mac agent → collector | required | `crates/siem-tls` |
| Devices → collector (6514) | preferred; X25519 for devices without ML-KEM | `post_quantum_only` in the collector config |

Chrome, Edge, Brave, Firefox and Safari (macOS and iOS 26) support it. `./start.sh
status` shows what the web page negotiates, and counts devices that connect to 6514
without post-quantum key exchange (`tls_without_post_quantum`). To look for yourself:

```sh
openssl s_client -connect localhost:8443 -groups X25519MLKEM768 </dev/null | grep Negotiated
```

This needs OpenSSL 3.5 or newer (`brew install openssl`): the `openssl` and `curl` in
macOS cannot do post-quantum TLS and get a handshake error from the web page.

Envoy also normalises paths, limits header sizes, timeouts and connections, rate-limits
the whole site, and does not reveal itself in headers. It has no admin interface. The API
can only be reached through it, and believes the client address that Envoy passes on only
from Envoy's own address.

## Security notes

What protects the SIEM itself:

- Everything is TLS 1.3 with post-quantum key exchange (see above), with a private CA that
  the services pin. ClickHouse's plaintext ports are removed from its configuration.
- The collector can only insert, and the API can only read. Neither can delete events.
- Passwords use Argon2id. Only a hash of each session token is stored. Logins are throttled.
- Every login, logout and search is recorded in an append-only audit log.
- Containers run without root, without capabilities and with a read-only file system.

Known limits:

- **UDP and TCP syslog are neither encrypted nor authenticated.** UniFi offers nothing
  better. Anyone on the path can read it, and anyone who can send packets from an allowed
  address can send events (though not *trusted* ones — see below). Keep this traffic on a
  management VLAN that the test company's VLAN cannot reach. Servers should use TLS on 6514,
  with client certificates (`client_ca_file`).
- **The agent format is trusted only over TLS.** The `drix@32473` element sets trusted
  columns directly (severity, host, source_type, src_ip, ...), so it is honoured only on
  the encrypted agent port (6514). The same element arriving as plain syslog on 514 is
  ignored, kept as attributes, and flagged `agent_format_on_plain_syslog`, which the
  "Agent format sent as plain syslog" rule alerts on. So a plain-syslog sender cannot pose
  as an agent, forge another host, or choose its own severity. Device formats (CEF,
  netfilter) are device-reported by nature and are accepted only in anchored positions.
- **Event time comes from the sender**, so a plain-syslog sender can backdate an event
  within the 7-day clamp. This does not let it forge trusted fields. A rule that must not
  be evaded this way sets `match_on = "ingested_at"` (arrival time, which the sender does
  not control) instead of the default `"timestamp"`; the "Agent format sent as plain
  syslog" rule already does.
- UDP loses packets silently when a network is overloaded. The collector counts what it
  drops itself, but cannot know what never arrived.
- If the collector is killed (not stopped), events still in memory are lost: normally
  about a second's worth.
- Docker Desktop on Mac and Windows hides the real sender address, so `allowed_senders` and
  the login throttle see every client as one address. This does not happen on a Linux host
  with default Docker networking.
- The audit log is append-only for the application, not for someone with root on the server.
- Detection rules are SQL, trusted like the configuration: whoever can edit `deploy/rules`
  can read every event. They run as a user that can only read events and write alerts.
- Agents are not authenticated yet: anyone who can reach port 6514 and has the CA (which
  is public) can send events that look like an agent's. Restrict port 6514 to your
  networks, or require client certificates with `client_ca_file`.
- The Windows agent runs as SYSTEM. It only reads, but a flaw in it would be serious.
- The ClickHouse dictionaries load through a password-less user that can only connect
  from inside the ClickHouse container and only read the two public lists.

## Roadmap

1. **Done:** syslog → ClickHouse → search page
2. **Done:** agents for Linux, Windows and macOS, detection rules, countries and
   blocklists. Still to come: the XDP server and VPN logs, the HTTP/JSON endpoint
3. **Done:** alert handling. Still to come: Discord notifications
4. Sigma rules
5. Blocklist feedback to the XDP server
