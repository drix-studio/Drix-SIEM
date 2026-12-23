# Drix SIEM — Documentation

Drix SIEM is a self-hosted **Security Information and Event Management** system. It
collects logs from your servers, computers and network gateway, normalises and stores
them, enriches every address with its country and blocklist status, runs detection rules
that raise alerts, and gives you a web page to search, investigate and manage it all.

This folder is the user and operator manual. If you just want the short version, the
[top-level README](../README.md) is the one-page overview. Start here when you actually
want to run it.

## Who this is for

- **People setting it up** for the first time — start with *Getting started*.
- **People sending logs** from a server, laptop or gateway — see *Sending logs*.
- **Analysts** using the dashboard day to day — see *Using the dashboard* and *Alerts and rules*.
- **Operators** keeping it healthy — see *Operations* and *Security*.

## Contents

| Guide | What it covers |
|---|---|
| [Getting started](getting-started.md) | Requirements, install, first login, the `start.sh` menu |
| [Architecture](architecture.md) | How the pieces fit together, the data flow, where data lives |
| [Sending logs](sending-logs.md) | Adding agents (Linux, macOS, Windows) and the UniFi gateway |
| [Managing devices](managing-devices.md) | The Devices page, install keys and tokens, remote uninstall, revoking |
| [Using the dashboard](using-the-dashboard.md) | Every page, the search language, keyboard shortcuts |
| [Alerts and rules](alerts-and-rules.md) | What the detection rules find and how to write your own |
| [Accounts and permissions](accounts-and-permissions.md) | Logins, per-account permissions, the audit log |
| [Operations](operations.md) | Retention, backups, updates, rotating passwords, troubleshooting |
| [Security model](security.md) | What protects the SIEM, encryption, and the known limits |

## What it is (and is not)

Drix SIEM was built from scratch as a learning project: **Rust** for collection and the
API, **ClickHouse** for storage, **React** for the interface, all over **TLS 1.3 with
post-quantum key exchange**. It is designed for a lab or a small network, not as a
drop-in replacement for a commercial SIEM. It is honest about its limits — read the
[Security model](security.md) before trusting it with anything that matters.

## A 60-second tour

1. `./install.sh` builds everything, asks a few questions, and creates your first account.
2. `./start.sh` starts the stack and shows a menu.
3. Open `https://localhost:8443` (or your server's address) and log in.
4. **Devices → Add a device** generates a one-command installer for each machine.
5. Logs start arriving within a minute; **Events** searches them, **Alerts** shows what
   the rules found, and the **Attack map** shows where traffic comes from.
