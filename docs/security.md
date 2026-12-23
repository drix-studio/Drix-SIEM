# Security model

Drix SIEM is honest about what it protects and what it doesn't. Read this before trusting
it with anything that matters.

## Encryption

Every encrypted connection uses **TLS 1.3**, and nothing older. Session keys come from
**X25519MLKEM768** — classical X25519 and post-quantum ML-KEM-768 (NIST FIPS 203)
combined. The keys stay secret as long as *either* half is unbroken, so traffic recorded
today can't be decrypted later by a quantum computer ("harvest now, decrypt later").
Certificates are still classical ECDSA: a signature only needs to hold during the
handshake, and browsers don't accept post-quantum certificates yet.

| Connection | Post-quantum | Set in |
|---|---|---|
| Browser → Envoy (8443) | preferred; classical fallback (X25519, P-256) for clients without ML-KEM | `deploy/envoy/envoy.yaml` |
| Envoy → API | required | the same file; `crates/siem-tls` |
| Collector & API → ClickHouse | required | `crates/siem-tls`; `deploy/clickhouse/openssl.cnf` |
| Mac agent → collector | required | `crates/siem-tls` |
| Devices → collector (6514) | preferred; X25519 for devices without ML-KEM | `post_quantum_only` in the collector config |

Chrome, Edge, Brave, Firefox and Safari (macOS and iOS 26) negotiate post-quantum key
exchange with the page.

> **The browser-port classical fallback is a deliberate trade-off.** It exists so the
> one-command agent install works from Windows `curl.exe` (Schannel) and older `curl`
> builds, which have no ML-KEM. Connections that fall back lose harvest-now-decrypt-later
> protection on that hop, and the installer download carries the device's key. The
> internal Envoy → API hop stays post-quantum only. To make the browser port
> post-quantum-only again, set its `ecdh_curves` back to `[X25519MLKEM768]` in
> `deploy/envoy/envoy.yaml` (documented in that file) — Windows curl install then stops
> working.

Envoy also normalises paths, limits header sizes, timeouts and connections, rate-limits
the whole site, and reveals nothing in its headers. It has no admin interface. The API can
only be reached through it, and trusts the client address Envoy passes on only from Envoy's
own address.

## What protects the SIEM

- Everything is TLS 1.3 with post-quantum key exchange (above), with a private CA the
  services pin. ClickHouse's plaintext ports are removed from its configuration.
- The collector can only **insert**, and the API can only **read**. Neither can delete
  events.
- Passwords use **Argon2id**; only a hash of each session token is stored; logins are
  throttled.
- Every login, logout, search and change is in an **append-only audit log**.
- Containers run **without root, without capabilities, and with a read-only file system**.
- **Agent commands are signed.** Remote uninstall is an ed25519-signed command bound to the
  device serial; the agent verifies it with a baked-in public key, and the collector can
  only relay it. Local uninstall requires the device's secret key (only a salted hash is
  stored on the machine). See [Managing devices](managing-devices.md).

## Known limits

- **UDP and TCP syslog are neither encrypted nor authenticated.** UniFi offers nothing
  better. Anyone on the path can read it, and anyone who can send packets from an allowed
  address can send events (though not *trusted* ones — see below). Keep this traffic on a
  management VLAN the monitored VLAN can't reach. Servers should use TLS on 6514 with
  client certificates (`client_ca_file`).
- **The agent format is trusted only over TLS.** The `drix@32473` element sets trusted
  columns directly (severity, host, source_type, src_ip, …), so it's honoured only on the
  encrypted agent port (6514). The same element arriving as plain syslog on 514 is ignored,
  kept as attributes, and flagged `agent_format_on_plain_syslog` — which a rule alerts on.
  A plain-syslog sender therefore can't pose as an agent, forge a host, or choose its own
  severity. Device formats (CEF, netfilter) are accepted only in anchored positions.
- **Event time comes from the sender,** so a plain-syslog sender can backdate an event
  within the 7-day clamp (this does not let it forge trusted fields). A rule that must not
  be evaded this way sets `match_on = "ingested_at"` (arrival time).
- **UDP loses packets silently** when a network is overloaded. The collector counts what it
  drops itself but can't know what never arrived.
- If the collector is **killed** (not stopped), events still in memory are lost — normally
  about a second's worth.
- **Docker Desktop on Mac/Windows hides the real sender address,** so `allowed_senders` and
  the login throttle see every client as one address. This doesn't happen on a Linux host
  with default Docker networking.
- The audit log is append-only **for the application**, not for someone with **root** on
  the server.
- **Detection rules are SQL, trusted like configuration:** whoever can edit `deploy/rules`
  can read every event. They run as a user that can only read events and write alerts.
- **Agents authenticate with client certificates**, but anyone who can reach port 6514 and
  has the CA (which is public) could send events that look like an agent's unless the port
  is restricted or `client_ca_file` requires a valid client certificate. Restrict port 6514
  to your networks.
- The **Windows agent runs as SYSTEM.** It only reads, but a flaw in it would be serious.
- The ClickHouse dictionaries load through a password-less user that can only connect from
  inside the ClickHouse container and only read the two public lists.

## Reporting

This is a learning project, not audited software. If you find a problem, treat it as a
learning opportunity — and don't point it at anything you can't afford to have wrong.
