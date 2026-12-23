# Managing devices

The **Devices** page lists everything that sends logs — gateways and agents alike — when
each was last heard from, and its activity over the last 24 hours. For machines running
the agent it also lets you uninstall or cut them off, with protection against an employee
quietly removing the agent from their own computer.

Managing devices requires the **Manage devices** permission
([Accounts and permissions](accounts-and-permissions.md)).

## What identifies an agent

When you add a device, the SIEM issues it a client **certificate** with a unique serial
and records it. From then on:

- The agent authenticates to the collector with that certificate (on port 6514).
- The Devices page can act on the device by its serial.
- Each device also gets its own **uninstall key** — a random secret needed to remove the
  agent locally. The machine only stores a salted SHA-256 of it; the plaintext is kept by
  the SIEM so you can read it from the dashboard.

## The row menu

Each agent row has a menu (⋯) with these actions:

| Action | What it does |
|---|---|
| **Uninstall agent…** | Tells the agent to remove itself from the machine (see below). |
| **Copy uninstall key** | Copies this device's uninstall key, for a local `--uninstall --key KEY`. |
| **Revoke certificate…** | The collector stops accepting this agent's logs. The agent stays installed but can no longer connect. |
| **Cancel pending uninstall** | Appears while an uninstall is queued; cancels it before the agent picks it up. |

Each destructive action asks for confirmation first.

## Remote uninstall — how it works

Choosing **Uninstall agent** does two things:

1. **Queues a signed uninstall command** for that device, and
2. **Revokes** its certificate, so it can't reconnect afterwards.

The command is delivered over the agent's existing connection to the collector and is
**cryptographically signed** so nothing on the wire can forge it:

- The API holds an **ed25519** signing key. Each uninstall command is signed and **bound to
  the specific device serial**, so it can't be replayed against another machine.
- The agent carries the matching **public key**, baked into its installer, and verifies
  every command before acting. The collector only relays the command — it can't mint one.
- Once a valid command arrives, the agent removes itself and exits.

On the dashboard the device shows **"· uninstalling"** until it picks up the command. If
you change your mind before then, use **Cancel pending uninstall**.

Removing the agent does **not** delete that device's logs. Its history stays searchable in
**Events** and the **Attack map** — useful if you later need it for an investigation.

### Why uninstall is privileged on Linux

The Linux agent runs unprivileged, so it can't delete its own system files. The installer
adds a tiny root helper (a oneshot systemd service triggered through a watched runtime
path) that performs the removal when the agent asks. macOS and Windows agents remove
themselves directly via a detached helper process.

## Local uninstall (with the key)

You can also remove an agent on the machine itself — but it requires that device's
**uninstall key**, so an ordinary user can't simply uninstall the logging agent from their
own computer. Copy the key from the row menu, then:

| System | Command |
|---|---|
| Linux | `sudo sh install-drix-agent.sh --uninstall --key KEY` |
| macOS | `sh install-drix-agent-macos.sh --uninstall --key KEY` |
| Windows | `...install-drix-agent.ps1 -Uninstall -Key KEY` |

The machine checks the key against the salted hash it stored at install time; a wrong key
is refused.

## Revoke vs. uninstall

- **Revoke** cuts the agent off at the collector (certificate no longer accepted) but
  leaves it installed. Use it when you want to stop trusting a machine immediately but
  can't reach it, or when a certificate may be compromised.
- **Uninstall** removes the agent from the machine *and* revokes it.

Both are recorded in the [audit log](accounts-and-permissions.md#the-audit-log) as
`agent.uninstall`, `agent.revoke` or `agent.cancel_command`, alongside `agent.enroll` when
a device is added and `agent.install_token` when a one-command token is minted.

## Install tokens

The one-command install (`curl … /api/agent/install?token=…`) uses a short-lived token:

- Minted on demand when you click **Create install command**.
- **Single use** and valid for **15 minutes**.
- Fixed to the system, server and device name you chose, so it can't enrol a different
  machine. The download endpoint needs the token and no login session.

See [Sending logs](sending-logs.md#option-a--one-command-recommended) for the full install
flow.
