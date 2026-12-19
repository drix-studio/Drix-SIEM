#!/usr/bin/env bash
# Sends security events from this Mac to the SIEM, in the background.
#
#   scripts/mac-logs.sh on        install the agent and start it, now and at login
#   scripts/mac-logs.sh off       stop it and remove everything it installed
#   scripts/mac-logs.sh status    is it running?
#   scripts/mac-logs.sh preview   show on screen what it would send; sends nothing
#
# It runs as you, without admin rights. Already stored events are not affected by off.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

label=local.drix-siem.agent
folder="$HOME/Library/Application Support/Drix SIEM"
plist="$HOME/Library/LaunchAgents/$label.plist"
log="$HOME/Library/Logs/drix-siem-agent.log"
domain="gui/$(id -u)"

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
is_loaded() { launchctl print "$domain/$label" >/dev/null 2>&1; }

build() {
    command -v cargo >/dev/null || fail "Rust is needed to build the agent. See https://rustup.rs"
    echo "Building the agent..."
    cargo build --quiet --release --locked -p siem-agent
}

unload() {
    is_loaded || return 0
    launchctl bootout "$domain/$label" 2>/dev/null || true
    # It returns before the service is gone, and loading it again would then fail.
    for _ in $(seq 20); do
        is_loaded || return 0
        sleep 0.25
    done
}

on() {
    [ -s secrets/ca.crt ] || fail "run ./install.sh first"
    build
    unload
    # A copy outside the project, so that rebuilding or moving it does no harm.
    mkdir -p "$folder" "$(dirname "$plist")" "$(dirname "$log")"
    install -m 755 target/release/siem-agent "$folder/siem-agent"
    install -m 644 secrets/ca.crt "$folder/ca.crt"

    # Sign-in: ask the running SIEM for a certificate for this Mac (recorded, so it
    # shows on the Devices page and can be revoked). Falls back to no certificate if
    # the SIEM is not running or sign-in is off.
    # An array, not a string: the paths contain spaces ("Application Support/Drix
    # SIEM"), so word-splitting a string would break each path into several arguments.
    local -a cert_args=()
    local name
    name=$(scutil --get LocalHostName 2>/dev/null || hostname -s)
    if docker compose exec -T api siem-api agent-cert "$name" > "$folder/agent.pem" 2>/dev/null &&
        grep -q "BEGIN CERTIFICATE" "$folder/agent.pem"; then
        sed -n '1,/END CERTIFICATE/p' "$folder/agent.pem" > "$folder/agent.crt"
        sed -n '/BEGIN.*PRIVATE KEY/,$p' "$folder/agent.pem" > "$folder/agent.key"
        rm -f "$folder/agent.pem"
        chmod 600 "$folder/agent.key"
        cert_args=(--cert-file "$folder/agent.crt" --key-file "$folder/agent.key")
    else
        rm -f "$folder/agent.pem"
        echo "Note: could not get a sign-in certificate (is the SIEM running?); connecting without one."
    fi

    rm -f "$plist"
    plutil -create xml1 "$plist"
    plutil -insert Label -string "$label" "$plist"
    plutil -insert ProgramArguments -array "$plist"
    local argument
    # ${cert_args[@]+...} keeps `set -u` happy with an empty array on bash 3.2 (macOS).
    for argument in "$folder/siem-agent" --server localhost:6514 --ca-file "$folder/ca.crt" ${cert_args[@]+"${cert_args[@]}"}; do
        plutil -insert ProgramArguments -string "$argument" -append "$plist"
    done
    plutil -insert RunAtLoad -bool true "$plist"
    plutil -insert KeepAlive -bool true "$plist"
    plutil -insert ProcessType -string Background "$plist"
    plutil -insert StandardErrorPath -string "$log" "$plist"
    chmod 600 "$plist"
    : > "$log"
    launchctl bootstrap "$domain" "$plist"

    for _ in $(seq 20); do
        if grep -q ' connected ' "$log"; then
            echo "This Mac now sends its security events to the SIEM."
            return
        fi
        sleep 0.5
    done
    echo "The agent is installed, but has not reached the SIEM yet. It keeps trying. Last messages:"
    tail -n 3 "$log"
}

off() {
    unload
    rm -f "$plist" "$log" "$folder/siem-agent" "$folder/ca.crt" "$folder/agent.crt" "$folder/agent.key"
    rmdir "$folder" 2>/dev/null || true
    echo "This Mac no longer sends events."
}

status() {
    if ! is_loaded; then
        echo "Mac logs: off"
        return
    fi
    # The last of these messages tells the current state.
    if grep -E ' connected |connection lost|cannot connect' "$log" 2>/dev/null | tail -n 1 | grep -q ' connected '; then
        echo "Mac logs: on, connected"
    else
        echo "Mac logs: on, but not connected. See $log"
    fi
}

[ "$(uname)" = Darwin ] || fail "this only works on a Mac"
case "${1:-}" in
    on) on ;;
    off) off ;;
    status) status ;;
    preview)
        build
        echo "Press Ctrl+C to stop."
        exec target/release/siem-agent --print
        ;;
    *) sed -n '2,10s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; exit 1 ;;
esac
