# Getting started

This guide takes you from nothing to a running SIEM with your first account.

## Requirements

- A Linux host (a Debian VM on Proxmox is the simplest for a lab), or macOS/Windows with
  Docker Desktop for trying it out.
- **Docker** with the Compose plugin.
- **`openssl`** on the host (used to create the private certificate authority).
- A few GB of free disk for the event store; more if you keep logs for the full 90 days.

> **Docker Desktop note.** On macOS and Windows, Docker hides the real sender address, so
> the allowlist and the login throttle see every client as one address. Use a Linux host
> for anything beyond trying it out. See [Security model](security.md).

## Install

From the repository root:

```sh
./install.sh     # asks a few questions, builds everything, creates your account
./start.sh       # from then on: starts the SIEM and shows a menu
```

`install.sh` asks for, among other things:

- **The address other machines will use to reach this server** — its IP address or DNS
  name. This matters: it is written into the server's certificate, and agents will only
  connect to an address the certificate knows. If you only ever use `localhost`, agents on
  other machines cannot connect. You can re-run `install.sh` later to add an address.
- **The time zone of your UniFi gateway.** Most syslog lines carry no time zone, so a
  wrong value shifts those events by whole hours.

`install.sh` is safe to run again — to open the page to other machines, renew
certificates, or change the time zone. It keeps your logs, accounts and passwords.

## First login

Open **`https://localhost:8443`** (or `https://<your-server>:8443`).

Your browser warns about the certificate, because your machine doesn't know the private CA
that the installer created. That's expected. To remove the warning, import
**`secrets/ca.crt`** as a trusted authority on the machines you browse from.

Log in with the account `install.sh` created. To add more accounts and control what each
can do, see [Accounts and permissions](accounts-and-permissions.md).

## The `start.sh` menu

Everything in the interactive menu is also a direct command:

| Command | What it does |
|---|---|
| `./start.sh start` / `stop` / `restart` | Start, stop or restart. Stopping keeps all data. |
| `./start.sh status` | Is it running, and are logs arriving? Also shows TLS negotiation. |
| `./start.sh logs [service]` | Follow a service's logs (`collector`, `api`, `detect`, …). |
| `./start.sh mac-logs on` / `off` | Collect *this* Mac's own security events (dev/testing). |
| `./start.sh samples` | Send made-up UniFi events, to see the pipeline work. |
| `./start.sh add-user` / `password` / `users` | Manage accounts from the command line. |
| `./start.sh audit [count]` | Who logged in and searched for what. |
| `./start.sh update` | Rebuild after changing the code (or pulling new code). |

## Deploying to a real server

For a lab, the simplest route is a Debian VM on Proxmox running the Compose file. The
typical workflow is:

1. Develop and commit on your workstation.
2. On the server: `git pull`, then `./start.sh update`.

`./start.sh update` rebuilds the images and restarts the services, keeping all data.

To run the services directly under systemd (without Docker), or with ClickHouse in its own
VM, see **Installing without Docker** in the [top-level README](../README.md).

## Next steps

- [Send logs](sending-logs.md) from your first server or your gateway.
- Learn [the dashboard](using-the-dashboard.md).
- Understand [what the rules detect](alerts-and-rules.md).
