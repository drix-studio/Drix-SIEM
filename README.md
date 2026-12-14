# Drix SIEM

A SIEM built from scratch as a learning project: Rust for collection and the API,
ClickHouse for storage, React for the interface.

**Status: Phase 1.** It receives syslog, normalises it, stores it, and has an overview
dashboard and a search page. There are no detection rules or alerts yet.

```
 UniFi gateway ──UDP/TCP 514──┐
 servers ───────TLS 6514──────┤
                              ▼
   ┌──────────────── siem-collector ────────────────┐
   │ allowlist + rate limit → parse → batch → write │──TLS──► ClickHouse
   └──────────────────────────────────────┬─────────┘            ▲
                        ClickHouse down?  ▼                      │ read-only user
                                      disk spool              siem-api ──► SQLite
                                                                 ▲         (users, sessions,
                                                    HTTPS 8443   │          audit log)
                                                              browser
```

## Quick start

You need Docker with Compose, `openssl` and `curl`.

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
| `./start.sh samples` | Send made-up UniFi events |
| `./start.sh add-user`, `password`, `users` | Manage accounts |
| `./start.sh audit [count]` | Who logged in and searched for what |
| `./start.sh update` | Rebuild after changing the code |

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

- **Overview** shows the period as a whole. Everything on it is a link to the events
  behind it. Click a column in the chart, or drag across several, to zoom in.
- **Events** searches. Type text, filters or both: `failed ip:203.0.113.5 port:22`. The
  filter names are `ip`, `port`, `host`, `user`, `type`, `category`, `action`, `severity`,
  `source` and `parsing`. Use quotes for spaces: `host:"Office UDM Pro"`.
- In an event's details, every underlined value starts a search for it.
- **Cmd+K** (Ctrl+K) opens a menu to go to a page or look up an address, port or user.
- **Audit log** shows who logged in and searched for what. There are no roles yet: every
  account can see everything.
- **Settings** has the theme, your password and your other sessions.
- The address bar always contains the complete search, so it can be bookmarked or shared.
- Red, orange and yellow always mean severity. Blue marks what you can act on.
- Pages do not refresh by themselves: each load is recorded in the audit log, and
  automatic requests would keep an unattended session logged in.

## Layout

| Path | Contents |
|---|---|
| `crates/siem-schema` | The common event type |
| `crates/siem-parser` | Syslog, CEF, netfilter and normalisation. No I/O. |
| `crates/siem-clickhouse` | Small HTTPS client shared by both services |
| `crates/siem-collector` | Listeners, rate limiting, batching, disk spool |
| `crates/siem-api` | Login, sessions, audit log, search, dashboard figures. Serves the frontend. |
| `web` | React, Vite, Tailwind, shadcn/ui. One folder per page in `src/features`; colours and sizes in `src/index.css`. |
| `deploy` | ClickHouse schema and users, service configuration, systemd units |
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
   `useradd --system --gid siem siem-collector` and the same for `siem-api`.
4. **Configuration:** copy `deploy/config/{collector,api}.toml` to `/etc/siem/`, the
   certificates to `/etc/siem/tls/` and the passwords to `/etc/siem/secrets/`. Make them
   `root:siem` with mode `0640`.
5. **Services:** copy `deploy/systemd/*.service` to `/etc/systemd/system/` and run
   `systemctl enable --now siem-collector siem-api`.
6. **First account:**
   `sudo -u siem-api siem-api --config /etc/siem/api.toml user add lucas`

## Security notes

What protects the SIEM itself:

- Everything is TLS, with a private CA that the services pin. ClickHouse's plaintext ports
  are removed from its configuration.
- The collector can only insert, and the API can only read. Neither can delete events.
- Passwords use Argon2id. Only a hash of each session token is stored. Logins are throttled.
- Every login, logout and search is recorded in an append-only audit log.
- Containers run without root, without capabilities and with a read-only file system.

Known limits:

- **UDP and TCP syslog are neither encrypted nor authenticated.** UniFi offers nothing
  better. Anyone on the path can read it, and anyone who can send packets from an allowed
  address can forge events. Keep this traffic on a management VLAN that the test company's
  VLAN cannot reach. Servers should use TLS on 6514, with client certificates
  (`client_ca_file`).
- UDP loses packets silently when a network is overloaded. The collector counts what it
  drops itself, but cannot know what never arrived.
- If the collector is killed (not stopped), events still in memory are lost: normally
  about a second's worth.
- Docker Desktop on Mac and Windows hides the real sender address, so `allowed_senders` and
  the login throttle see every client as one address. This does not happen on a Linux host
  with default Docker networking.
- The audit log is append-only for the application, not for someone with root on the server.

## Roadmap

1. **Done:** syslog → ClickHouse → search page
2. More sources (journald, XDP server, VPN), the HTTP/JSON endpoint, first detection rules
3. Discord alerts and alert handling
4. Windows agent and Sigma rules
5. Blocklist feedback to the XDP server
