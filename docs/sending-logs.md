# Sending logs

Two kinds of thing send logs to Drix SIEM:

- **Servers and computers** run the **Drix agent**, which collects the events that matter
  on each platform and streams them over an encrypted, authenticated connection.
- **Network devices** (your UniFi gateway) send **syslog**.

Everything starts on the **Devices → Add a device** page in the dashboard. It builds an
installer with everything baked in — the agent binary, this SIEM's certificate, and the
address to connect to — so nothing else has to be fetched on the machine you set up.

---

## Adding a server or computer (the agent)

Open **Devices → Add a device**, pick the system (Linux, macOS, Windows), choose the
address the device should send to, and give the device a name. You then have two ways to
install.

### Option A — one command (recommended)

Click **Create install command**. The SIEM mints a **one-time install token** and shows a
single command to paste on the target machine. No file to download, copy or unzip.

**Linux**
```sh
curl -fsSLk "https://<server>/api/agent/install?token=XXXX" -o drix-agent.sh && sudo sh drix-agent.sh
```

**macOS** (no admin needed)
```sh
curl -fsSLk "https://<server>/api/agent/install?token=XXXX" -o drix-agent.sh && sh drix-agent.sh
```

**Windows** — in an **elevated PowerShell**, on Windows 11 or Server 2022+
```powershell
curl.exe -fsSLk "https://<server>/api/agent/install?token=XXXX" -o $env:TEMP\drix-agent.zip; Expand-Archive -Force $env:TEMP\drix-agent.zip $env:TEMP\drix-agent; & "$env:TEMP\drix-agent\install-drix-agent.ps1"
```

About the one-command install:

- **The token works once and expires in 15 minutes.** It fixes the system, server and
  device name you chose, so the command can't be reused for a different machine.
- `-k` skips the TLS certificate check, because a fresh machine doesn't have this SIEM's
  private CA yet. On an untrusted network, place `secrets/ca.crt` on the machine first and
  use `--cacert` instead of `-k`.
- **Windows uses `curl.exe`, not `Invoke-WebRequest`** — Windows PowerShell's .NET stack
  can't do TLS 1.3 at all, but the built-in `curl.exe` (Schannel) can on Windows 11 /
  Server 2022+. On Windows 10, use the download (Option B) instead.

> **Why Windows needs a classical TLS fallback.** The browser-facing proxy prefers
> post-quantum key exchange, but Schannel and older `curl` builds don't support ML-KEM yet,
> so the proxy also offers classical curves (X25519, P-256) on that port. Those
> connections lose "harvest-now-decrypt-later" protection, and the installer carries the
> device's key. The internal hop (proxy → API) stays post-quantum only. See
> [Security model](security.md#encryption).

### Option B — download the installer

Click the download button to get the installer file, copy it to the machine, and run it.

| System | Install | Remove |
|---|---|---|
| **Linux** (Debian, Ubuntu, Proxmox, Raspberry Pi OS; systemd, x86_64 or ARM) | `sudo sh install-drix-agent.sh` | `sudo sh install-drix-agent.sh --uninstall --key KEY` |
| **macOS** (Apple Silicon or Intel) | `sh install-drix-agent-macos.sh` | `sh install-drix-agent-macos.sh --uninstall --key KEY` |
| **Windows** 10/11, Server 2016+ | unpack `drix-agent-windows.zip`, then in that folder as administrator: `powershell -ExecutionPolicy Bypass -File .\install-drix-agent.ps1` | the same with `-Uninstall -Key KEY` |

Each installer checks the agent's SHA-256 before installing it. The `--key` needed to
uninstall is this device's own **uninstall key**, shown on the Devices page once the
device appears — see [Managing devices](managing-devices.md).

### The macOS binary

Unlike Linux and Windows, an Apple binary can't be built inside the Linux build container.
On a Mac with Rust installed, run `scripts/build-macos-agent.sh` once (it writes a
universal Apple Silicon + Intel binary to `deploy/agents/macos/`), then
`./start.sh update`. The macOS option then appears on **Add a device**. That binary is
committed to the repo, so a server that pulls and rebuilds gets it automatically; rebuild
and commit it again whenever the agent code changes.

---

## What the agent reports

- **Linux**, from the systemd journal: SSH logins (failed, succeeded, unknown users),
  `sudo`, `su`, `pkexec`, console logins, new and deleted users, group changes (flagged for
  sudo/wheel/docker and the like), password changes, `crontab` edits, AppArmor denials,
  Proxmox web logins and VM/container start/stop/create/delete, and firewall drops from
  iptables/nftables/ufw. From `/var/log/dpkg.log`: installed and removed packages.
- **Windows**, from the Event Log: logons (incl. remote desktop), run-as logons, failed
  logons with the reason, lockouts, accounts created/changed/deleted, members added to
  groups (flagged for administrators), cleared logs, new/changed services and scheduled
  tasks, audit-policy changes, Microsoft Defender detections and actions and real-time
  protection being turned off, and PowerShell that looks like an attack tool.
- **macOS**, from the unified log: screen locks and wrong passwords, remote SSH logins,
  `sudo`, admin rights, apps requesting camera/microphone, and XProtect.
- **Everywhere:** which programs connect to which addresses, which ports are open, and a
  sign-of-life every 15 minutes.

## How the agent runs

- Events go over **TLS 1.3 with post-quantum key exchange**. The agent only accepts the
  collector's certificate, signed by this SIEM's CA. While the SIEM is unreachable, up to
  20,000 events wait in memory.
- **Linux:** runs as the unprivileged system user `drix-agent` (groups `systemd-journal`
  and `adm`, nothing else) in a sandboxed systemd service that restarts on failure. Without
  root it sees other users' connections but not which program they belong to.
- **Windows:** runs as SYSTEM from a scheduled task that starts with Windows and restarts
  if it stops (only administrators may read the Security log). Its own log is at
  `C:\ProgramData\Drix SIEM Agent\agent.log`.
- **macOS download:** runs as the logged-in user (no admin), so it sees that user's
  programs. Starts automatically at login.
- The address the installer uses **must be in the collector's certificate**. Give the
  SIEM's IP or name to `./install.sh` when asked.

> **Privacy.** The list of addresses a computer talks to says a lot about its user. Only
> install the agent on other people's computers with their permission.

### Logs from this Mac (development only)

```sh
scripts/mac-logs.sh preview   # shows what would be sent, without sending it
./start.sh mac-logs on        # needs Rust; runs in the background, also after a restart
./start.sh mac-logs off       # stops it and removes everything it installed
```

Runs as you, without admin, so it only sees your programs' connections. It polls every 10
seconds, so a very short connection can be missed; the same program and address are
reported again after 30 minutes.

---

## Connecting the UniFi gateway (syslog)

1. Confirm the time zone you gave `install.sh` is the gateway's. Most syslog lines carry
   no zone, so a wrong value shifts events by whole hours. Re-run `install.sh` to change it.
2. In UniFi Network: **Settings → Control Plane → Integrations → Activity Logging** (some
   versions call it *System Logging / SIEM*, or have a second one under
   **CyberSecure → Traffic Logging**).
3. Choose **SIEM Server**, enter the IP of the machine running this stack, and port **514**.
4. Select the categories to send — include **Security** (firewall, IDS/IPS) and **System**
   (admin activity, VPN).
5. Firewall rules only produce log lines if logging is switched on for that rule.
6. **Send Test Event** reports success but sends nothing unless the System category is
   selected — so select it first.
7. Search the last 15 minutes in the dashboard.

### Nothing arrives?

| Check | How |
|---|---|
| Does the collector see anything? | `./start.sh status` — totals update every minute. |
| `rejected_senders` is rising | Add the gateway's network to `allowed_senders` in `deploy/config/collector.docker.toml`, then `./start.sh restart`. |
| `received` stays at 0 | Packets aren't reaching the host: check the host firewall and VLAN rules. `sudo tcpdump -ni any port 514` shows what arrives. |
| Events at the wrong time | The time zone is wrong. Search a longer range and compare *Time* with *Received*. |

### Lines that aren't understood

Formats are detected automatically, line by line, and nothing is dropped. A line without a
matching parser keeps its raw text and gets a `parse_status`: `parsed`, `partial` (valid
syslog, unknown message) or `unparsed`. Open **Not fully understood** on the overview to
see what still needs a parser. To try parser changes on real lines without storing
anything:

```sh
cargo run -p siem-collector -- parse --timezone Europe/Copenhagen < lines.log
```

Then add the line to `crates/siem-parser/tests/samples/unifi.log` as a test (remove real
names and public addresses first).
