#!/usr/bin/env bash
# Sets up the SIEM with Docker: asks a few questions, creates certificates and
# passwords, builds and starts everything, and creates the first account.
#
#   ./install.sh          ask questions
#   ./install.sh --yes    accept the defaults; create the account afterwards
#
# Safe to run again: existing logs, accounts and passwords are kept. Afterwards, use
# ./start.sh for everything else.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

config=deploy/config/collector.docker.toml
interactive=true
case "${1:-}" in
    "") [ -t 0 ] || interactive=false ;;
    --yes) interactive=false ;;
    *) sed -n '2,9s/^# \{0,1\}//p' "$0"; exit 1 ;;
esac

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# ask <variable> <question> <default>
ask() {
    local answer=""
    if $interactive; then read -r -p "$2 [${3:-none}]: " answer; fi
    printf -v "$1" '%s' "${answer:-$3}"
}

# Settings live in .env, which docker compose reads by itself.
get_env() { [ ! -f .env ] || sed -n "s/^$1=//p" .env | tail -n 1; }
set_env() {
    local rest=""
    if [ -f .env ]; then rest=$(grep -v "^$1=" .env || true); fi
    printf '%s%s=%s\n' "${rest:+$rest
}" "$1" "$2" > .env
}

step "Checking requirements"
command -v openssl >/dev/null || fail "openssl is not installed"
./start.sh check

step "Settings"
# The gateway's time zone, because most syslog lines do not say which one they use.
zone=$(sed -n 's/^timezone = "\(.*\)"/\1/p' "$config")
while :; do
    ask new_zone "Time zone of the UniFi gateway" "$zone"
    if [[ $new_zone =~ ^[A-Za-z0-9_+/-]+$ ]] &&
        { [ ! -d /usr/share/zoneinfo ] || [ -f "/usr/share/zoneinfo/$new_zone" ]; }; then
        break
    fi
    $interactive || fail "unknown time zone: $new_zone"
    echo "Unknown time zone. Use a name like Europe/Copenhagen."
done

bind=$(get_env SIEM_UI_BIND)
default=no
[ "${bind:-127.0.0.1}" = 127.0.0.1 ] || default=yes
ask remote "Open the web page to other machines on the network? (yes/no)" "$default"
names=$(get_env SIEM_CERT_NAMES)
case "$remote" in
    [Yy]*)
        bind=0.0.0.0
        while :; do
            ask names "This server's IP address and/or host name, separated by spaces" "$names"
            [[ $names =~ ^[A-Za-z0-9.:-]+(\ +[A-Za-z0-9.:-]+)*$ ]] && break
            $interactive || fail "invalid server address: $names"
            echo "Enter at least one address, for example: 192.168.1.20 siem.lab.example"
        done
        ;;
    *) bind=127.0.0.1 ;;
esac

if [ "$new_zone" != "$zone" ]; then
    # Through a temporary file: `sed -i` differs between macOS and Linux.
    sed "s|^timezone = .*|timezone = \"$new_zone\"|" "$config" > "$config.tmp"
    cat "$config.tmp" > "$config"
    rm "$config.tmp"
fi
set_env SIEM_UI_BIND "$bind"
set_env SIEM_CERT_NAMES "$names"

step "Creating certificates and passwords"
# shellcheck disable=SC2086  # names is a validated, space-separated list
scripts/bootstrap.sh $names

step "Building and starting (the first time takes several minutes)"
# Recreated, so that running containers pick up new certificates and settings.
./start.sh update

if [ -z "$(docker compose exec -T api siem-api user list)" ]; then
    if $interactive; then
        step "Create your account"
        until ask username "Username" "${USER:-admin}" && ./start.sh add-user "$username"; do
            echo "That did not work. Try again, or press Ctrl+C to do it later with: ./start.sh add-user"
        done
    else
        echo "Create an account with: ./start.sh add-user <name>"
    fi
fi

if [ "$(uname)" = Darwin ] && $interactive && command -v cargo >/dev/null; then
    step "Logs from this Mac"
    echo "The SIEM can collect this Mac's own security events: screen locks, sudo, permission"
    echo "requests, malware scans, and which programs connect to which addresses."
    ask mac_logs "Collect them? (yes/no)" yes
    case "$mac_logs" in [Yy]*) scripts/mac-logs.sh on ;; esac
fi

step "Done"
cat <<TEXT
Web page:    https://localhost:8443$([ "$bind" = 127.0.0.1 ] || printf ' or https://%s:8443' "${names%% *}")
Send logs:   UDP or TCP port 514, TLS port 6514, at this machine's address
Everything else (status, logs, accounts, stop):  ./start.sh

Your browser will warn about the certificate. Import secrets/ca.crt as a trusted
authority to stop that. How to connect the UniFi gateway is in README.md.
TEXT
