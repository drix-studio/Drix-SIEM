#!/bin/sh
# Drix SIEM agent for Linux (Debian, Ubuntu, Proxmox, Raspberry Pi OS, ...).
# Made by the SIEM on {{GENERATED}}. Sends this computer's security events to
# {{SERVER}} over TLS 1.3 with post-quantum key exchange.
#
#   sudo sh install-drix-agent.sh              install or update, and start
#   sudo sh install-drix-agent.sh --uninstall  remove everything it installed
#
# It creates a system user "drix-agent" that may read the logs and nothing else,
# and a systemd service of the same name. Logs: journalctl -u drix-agent
set -eu

SERVER='{{SERVER}}'
BIN=/usr/local/bin/drix-agent
CONF=/etc/drix-agent
UNIT=/etc/systemd/system/drix-agent.service

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# Everything happens in main, which is called on the last line: the shell has to
# read the agent (the functions at the bottom) before it can install it.
main() {
[ "$(id -u)" = 0 ] || fail "run it as root: sudo sh $0"
command -v systemctl >/dev/null 2>&1 || fail "this installer needs systemd"

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now drix-agent 2>/dev/null || true
    rm -f "$UNIT" "$BIN"
    rm -rf "$CONF"
    systemctl daemon-reload
    userdel drix-agent 2>/dev/null || true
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
ExecStart=$BIN --server $SERVER --ca-file $CONF/ca.crt --cert-file $CONF/agent.crt --key-file $CONF/agent.key
User=drix-agent
Group=drix-agent
SupplementaryGroups=$GROUPS_LINE
Restart=always
RestartSec=5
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

systemctl daemon-reload
systemctl enable drix-agent >/dev/null 2>&1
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
