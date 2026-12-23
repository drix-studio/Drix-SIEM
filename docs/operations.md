# Operations

Day-to-day running, keeping it healthy, and what to do when something is off.

## Health check

```sh
./start.sh status
```

Shows whether the stack is running, whether logs are arriving (totals update every
minute), what TLS the web page negotiates, and counters like `received`,
`rejected_senders` and `tls_without_post_quantum`.

Follow a service's logs with `./start.sh logs [collector|api|detect|…]`.

## Updating

After pulling new code or changing configuration:

```sh
git pull          # on the server
./start.sh update # rebuild images and restart; keeps all data
```

A typical lab workflow is to develop and commit on a workstation, then `git pull &&
./start.sh update` on the server. Front-end-only or Envoy-config changes also just need
`./start.sh update`; hard-refresh the browser afterwards so it drops the old JS bundle.

## Retention

Event retention is **90 days** by default. To change it, run as the `siem_admin`
ClickHouse user:

```sql
ALTER TABLE siem.events MODIFY TTL toDateTime(timestamp) + INTERVAL 30 DAY
```

Editing the migration file only affects *new* installations.

## Rotating passwords

Delete the password files and re-run the installer; the `migrate` service applies the new
ones:

```sh
rm secrets/ch_ingest_password secrets/ch_read_password
./install.sh
```

## Backups

Back up:

- **`secrets/`** — the CA, certificates and passwords.
- The **`api-data`** volume — accounts, sessions, the audit log, device certificates.
- The **`clickhouse-data`** volume — events and alerts.

Never commit `secrets/` (it's in `.gitignore`).

## The disk spool

If ClickHouse is unreachable, the collector spools batches to disk and replays them when it
recovers. Batches it can't apply end up in `spool/dead/`:

```sh
./start.sh status                                   # reports dead batches
docker compose exec collector ls -R /var/lib/siem/spool
```

After fixing the cause, move the dead batches up one directory and restart the collector.

## Checking the encryption

```sh
openssl s_client -connect localhost:8443 -groups X25519MLKEM768 </dev/null | grep Negotiated
```

This needs OpenSSL 3.5+ (`brew install openssl` on macOS — the system `openssl`/`curl`
can't do post-quantum TLS). `./start.sh status` also reports what the page negotiates and
counts agent-port connections made without post-quantum key exchange.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Nothing from the gateway | See [Sending logs → Nothing arrives?](sending-logs.md#nothing-arrives) |
| `rejected_senders` rising | A sender isn't in `allowed_senders` in `deploy/config/collector.docker.toml`. Add it, `./start.sh restart`. |
| Events at the wrong time | Wrong time zone for a syslog source; re-run `install.sh`. Compare *Time* with *Received*. |
| A rule never fires / detect errors | `./start.sh logs detect`; a rule ClickHouse rejects is skipped and logged. |
| A new machine can't connect | Its address must be in the collector certificate — add it with `install.sh`, and check it can reach port 6514. |
| Agent not sending (Windows) | Check `C:\ProgramData\Drix SIEM Agent\agent.log` and that the scheduled task is running as SYSTEM. |
| All clients look like one address | Docker Desktop on Mac/Windows hides the real sender address. Use a Linux host. |

## Lines that need a parser

See [Sending logs → Lines that aren't understood](sending-logs.md#lines-that-arent-understood)
for how to test parser changes on real lines and add them as tests.
