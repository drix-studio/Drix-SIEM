#!/bin/sh
# Drix SIEM agent for Linux (Debian, Ubuntu, Proxmox, Raspberry Pi OS, ...).
# Made by the SIEM on {{GENERATED}}. Sends this computer's security events to
# {{SERVER}} over TLS 1.3 with post-quantum key exchange.
#
#   sudo sh install-drix-agent.sh                        install or update, and start
#   sudo sh install-drix-agent.sh --uninstall --key KEY  remove everything it installed
#
# The uninstall key is per-device; find it in the SIEM under Devices. It stops a
# user from simply uninstalling the agent. (Someone with root can still remove the
# files by hand; the key only guards this installer's own uninstall.)
#
# It creates a system user "drix-agent" that may read the logs and nothing else,
# and a systemd service of the same name. Logs: journalctl -u drix-agent
set -eu

SERVER='{{SERVER}}'
BIN=/usr/local/bin/drix-agent
CONF=/etc/drix-agent
UNIT=/etc/systemd/system/drix-agent.service
LIBDIR=/usr/local/lib/drix-agent
UNINSTALL_UNIT=/etc/systemd/system/drix-agent-uninstall.service
UNINSTALL_PATH=/etc/systemd/system/drix-agent-uninstall.path
UNINSTALL_SALT='{{UNINSTALL_SALT}}'
UNINSTALL_HASH='{{UNINSTALL_HASH}}'

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# Everything happens in main, which is called on the last line: the shell has to
# read the agent (the functions at the bottom) before it can install it.
main() {
[ "$(id -u)" = 0 ] || fail "run it as root: sudo sh $0"
command -v systemctl >/dev/null 2>&1 || fail "this installer needs systemd"

if [ "${1:-}" = "--uninstall" ]; then
    # The uninstall key (shown in the SIEM) must match, so a user cannot just remove
    # the agent. The endpoint keeps only a salted hash, never the key itself.
    key=""
    [ "${2:-}" = "--key" ] && key="${3:-}"
    got=$(printf '%s' "$UNINSTALL_SALT:$key" | sha256sum | cut -d' ' -f1)
    [ "$got" = "$UNINSTALL_HASH" ] ||
        fail "wrong or missing --key; find this device's uninstall key in the SIEM under Devices"
    if [ -x "$LIBDIR/uninstall.sh" ]; then
        "$LIBDIR/uninstall.sh"
    else
        systemctl disable --now drix-agent 2>/dev/null || true
        rm -f "$UNIT" "$BIN"
        rm -rf "$CONF"
        systemctl daemon-reload
        userdel drix-agent 2>/dev/null || true
    fi
    echo "The Drix SIEM agent was removed. Events it already sent stay in the SIEM."
    exit 0
fi

case "$(uname -m)" in
    x86_64 | amd64) ARCH=x86_64 ;;
    aarch64 | arm64) ARCH=aarch64 ;;
    *) fail "this processor ($(uname -m)) is not supported; x86_64 and aarch64 are" ;;
esac
for tool in base64 gunzip sha256sum useradd; do
    command -v "$tool" >/dev/null 2>&1 || fail "$tool is missing"
done

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
if [ "$ARCH" = x86_64 ]; then
    agent_x86_64 | base64 -d | gunzip > "$TMP/drix-agent"
    EXPECTED='{{SHA256_X86_64}}'
else
    agent_aarch64 | base64 -d | gunzip > "$TMP/drix-agent"
    EXPECTED='{{SHA256_AARCH64}}'
fi
echo "$EXPECTED  $TMP/drix-agent" | sha256sum -c --status - || fail "the agent in this file is damaged; download the installer again"

# A user that can read the journal and /var/log, and nothing else.
if ! id drix-agent >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin drix-agent
fi
GROUPS_LINE=""
for group in systemd-journal adm; do
    if getent group "$group" >/dev/null 2>&1; then
        usermod -a -G "$group" drix-agent
        GROUPS_LINE="$GROUPS_LINE $group"
    fi
done

install -d -m 755 "$CONF"
cat > "$CONF/ca.crt" <<'CERTIFICATE'
{{CA}}
CERTIFICATE
chmod 644 "$CONF/ca.crt"
# This device's sign-in certificate and private key. The agent presents them so the
# collector knows it is enrolled; the key is readable only by the agent's user.
cat > "$CONF/agent.crt" <<'CERTIFICATE'
{{DEVICE_CERT}}
CERTIFICATE
cat > "$CONF/agent.key" <<'PRIVATEKEY'
{{DEVICE_KEY}}
PRIVATEKEY
chmod 644 "$CONF/agent.crt"
chmod 640 "$CONF/agent.key"
chown root:drix-agent "$CONF/agent.key"
install -m 755 "$TMP/drix-agent" "$BIN"

cat > "$UNIT" <<UNIT
[Unit]
Description=Drix SIEM agent (sends security events to $SERVER)
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=$BIN --server $SERVER --ca-file $CONF/ca.crt --cert-file $CONF/agent.crt --key-file $CONF/agent.key --command-key {{COMMAND_PUBKEY}} --serial {{SERIAL}}
User=drix-agent
Group=drix-agent
SupplementaryGroups=$GROUPS_LINE
Restart=always
RestartSec=5
# A private, agent-writable runtime directory (/run/drix-agent, cleaned on stop). The
# agent writes a trigger file here to ask the root uninstall unit to remove it, since
# it is otherwise unprivileged and cannot remove itself.
RuntimeDirectory=drix-agent
RuntimeDirectoryMode=0700
# It only reads: no privileges, no writable files, no new processes with more rights.
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
UNIT

# The uninstall helper (run as root) and the units that let the SIEM trigger it. The
# agent itself is unprivileged and cannot remove its own files or unit; when the SIEM
# sends a verified uninstall it writes /run/drix-agent/uninstall, and the path unit
# below runs the helper as root to do the removal.
install -d -m 755 "$LIBDIR"
cat > "$LIBDIR/uninstall.sh" <<'REMOVE'
#!/bin/sh
# Removes the Drix SIEM agent and these uninstall units. Root only.
set -u
systemctl disable --now drix-agent-uninstall.path 2>/dev/null || true
systemctl disable --now drix-agent 2>/dev/null || true
rm -f /etc/systemd/system/drix-agent.service \
      /etc/systemd/system/drix-agent-uninstall.service \
      /etc/systemd/system/drix-agent-uninstall.path \
      /usr/local/bin/drix-agent
rm -rf /etc/drix-agent
systemctl daemon-reload 2>/dev/null || true
userdel drix-agent 2>/dev/null || true
rm -rf /usr/local/lib/drix-agent
REMOVE
chmod 755 "$LIBDIR/uninstall.sh"

cat > "$UNINSTALL_UNIT" <<UNIT
[Unit]
Description=Removes the Drix SIEM agent when asked

[Service]
Type=oneshot
ExecStart=$LIBDIR/uninstall.sh
UNIT

cat > "$UNINSTALL_PATH" <<UNIT
[Unit]
Description=Watches for a Drix SIEM agent uninstall request

[Path]
# The agent's RuntimeDirectory (0700) means only the agent user and root can write
# this, so a normal user cannot trigger a removal.
PathExists=/run/drix-agent/uninstall
Unit=drix-agent-uninstall.service

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable drix-agent >/dev/null 2>&1
systemctl enable --now drix-agent-uninstall.path >/dev/null 2>&1
systemctl restart drix-agent

i=0
while [ $i -lt 20 ]; do
    if journalctl -u drix-agent --since "-1min" --no-pager 2>/dev/null | grep -q ' connected '; then
        echo "The Drix SIEM agent is running and connected to $SERVER."
        exit 0
    fi
    sleep 1
    i=$((i + 1))
done
echo "The agent is installed but has not reached $SERVER yet; it keeps trying."
echo "Check that this computer can reach port ${SERVER##*:}. Messages: journalctl -u drix-agent"
}

# The agent itself, gzip-compressed and base64-encoded, for both processors.
agent_x86_64() {
    cat <<'PAYLOAD'
{{AGENT_X86_64}}
PAYLOAD
}
agent_aarch64() {
    cat <<'PAYLOAD'
{{AGENT_AARCH64}}
PAYLOAD
}

main "$@"
