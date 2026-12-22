#!/bin/sh
# Drix SIEM agent for macOS. Made by the SIEM on {{GENERATED}}. Sends this Mac's
# security events to {{SERVER}} over TLS 1.3 with post-quantum key exchange.
#
#   sh install-drix-agent-macos.sh                        install or update, and start
#   sh install-drix-agent-macos.sh --uninstall --key KEY  remove everything it installed
#
# The uninstall key is per-device; find it in the SIEM under Devices. It stops a
# casual uninstall. (You own this account's files, so you can still delete them by
# hand; the key only guards this installer's own uninstall.)
#
# No admin rights needed: it installs a per-user LaunchAgent that runs as you and
# only reads the log. Messages: ~/Library/Logs/drix-siem-agent.log
set -eu

SERVER='{{SERVER}}'
LABEL=local.drix-siem.agent
FOLDER="$HOME/Library/Application Support/Drix SIEM"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG="$HOME/Library/Logs/drix-siem-agent.log"
DOMAIN="gui/$(id -u)"
UNINSTALL_SALT='{{UNINSTALL_SALT}}'
UNINSTALL_HASH='{{UNINSTALL_HASH}}'

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# Everything happens in main, called on the last line: the shell has to read the
# agent (the function at the bottom) before it can install it.
main() {
[ "$(uname)" = Darwin ] || fail "this installer is for macOS"
[ "$(id -u)" != 0 ] || fail "run it as your normal user, not with sudo"

if [ "${1:-}" = "--uninstall" ]; then
    key=""
    [ "${2:-}" = "--key" ] && key="${3:-}"
    got=$(printf '%s' "$UNINSTALL_SALT:$key" | shasum -a 256 | cut -d' ' -f1)
    [ "$got" = "$UNINSTALL_HASH" ] ||
        fail "wrong or missing --key; find this device's uninstall key in the SIEM under Devices"
    launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
    rm -f "$PLIST" "$LOG"
    rm -rf "$FOLDER"
    echo "The Drix SIEM agent was removed. Events it already sent stay in the SIEM."
    exit 0
fi

for tool in base64 gunzip shasum plutil launchctl; do
    command -v "$tool" >/dev/null 2>&1 || fail "$tool is missing"
done

mkdir -p "$FOLDER" "$(dirname "$PLIST")" "$(dirname "$LOG")"
agent_macos | base64 -d | gunzip > "$FOLDER/siem-agent"
EXPECTED='{{SHA256_MACOS}}'
echo "$EXPECTED  $FOLDER/siem-agent" | shasum -a 256 -c --status - ||
    fail "the agent in this file is damaged; download the installer again"
chmod 755 "$FOLDER/siem-agent"
# A file written from a quarantined script can inherit the quarantine flag, which
# would stop launchd from running it. The binary is already here, not downloaded, so
# clearing it is safe.
xattr -d com.apple.quarantine "$FOLDER/siem-agent" 2>/dev/null || true

cat > "$FOLDER/ca.crt" <<'CERTIFICATE'
{{CA}}
CERTIFICATE
chmod 644 "$FOLDER/ca.crt"
# This Mac's sign-in certificate and private key. The agent presents them so the
# collector knows it is enrolled; the key is readable only by you.
cat > "$FOLDER/agent.crt" <<'CERTIFICATE'
{{DEVICE_CERT}}
CERTIFICATE
cat > "$FOLDER/agent.key" <<'PRIVATEKEY'
{{DEVICE_KEY}}
PRIVATEKEY
chmod 644 "$FOLDER/agent.crt"
chmod 600 "$FOLDER/agent.key"

launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
# Wait for a previous instance to be fully gone, or bootstrap would fail.
n=0
while launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1 && [ $n -lt 20 ]; do
    sleep 0.25
    n=$((n + 1))
done

rm -f "$PLIST"
plutil -create xml1 "$PLIST"
plutil -insert Label -string "$LABEL" "$PLIST"
plutil -insert ProgramArguments -array "$PLIST"
# Each argument is inserted on its own, so the spaces in the folder path are safe.
for arg in "$FOLDER/siem-agent" --server "$SERVER" --ca-file "$FOLDER/ca.crt" \
    --cert-file "$FOLDER/agent.crt" --key-file "$FOLDER/agent.key" \
    --command-key '{{COMMAND_PUBKEY}}' --serial '{{SERIAL}}'; do
    plutil -insert ProgramArguments -string "$arg" -append "$PLIST"
done
plutil -insert RunAtLoad -bool true "$PLIST"
plutil -insert KeepAlive -bool true "$PLIST"
plutil -insert ProcessType -string Background "$PLIST"
plutil -insert StandardErrorPath -string "$LOG" "$PLIST"
chmod 600 "$PLIST"
: > "$LOG"
launchctl bootstrap "$DOMAIN" "$PLIST"

i=0
while [ $i -lt 20 ]; do
    if grep -q ' connected ' "$LOG" 2>/dev/null; then
        echo "The Drix SIEM agent is running and connected to $SERVER."
        exit 0
    fi
    sleep 1
    i=$((i + 1))
done
echo "The agent is installed but has not reached $SERVER yet; it keeps trying."
echo "Check that this Mac can reach port ${SERVER##*:}. Messages: $LOG"
}

# The agent itself (a universal binary for Apple Silicon and Intel), gzip-compressed
# and base64-encoded.
agent_macos() {
    cat <<'PAYLOAD'
{{AGENT_MACOS}}
PAYLOAD
}

main "$@"
