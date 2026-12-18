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

# Keep the host services on the Ubuntu server's native architecture.
host_os=$(uname -s)
host_arch=$(uname -m)
case "$host_os:$host_arch" in
    Linux:x86_64|Linux:amd64|Darwin:x86_64|Darwin:amd64) docker_arch=amd64 ;;
    Linux:aarch64|Linux:arm64|Darwin:aarch64|Darwin:arm64) docker_arch=arm64 ;;
    *) printf 'Error: unsupported platform: %s %s\n' "$host_os" "$host_arch" >&2; exit 1 ;;
esac
export DOCKER_DEFAULT_PLATFORM="linux/$docker_arch"

config=deploy/config/collector.docker.toml
detect_config=deploy/config/detect.docker.toml
interactive=true
case "${1:-}" in
    "") [ -t 0 ] || interactive=false ;;
    --yes) interactive=false ;;
    *) sed -n '2,9s/^# \{0,1\}//p' "$0"; exit 1 ;;
esac

# Colours, only on a real terminal.
if [ -t 1 ]; then
    bold=$(tput bold 2>/dev/null || printf '\033[1m')
    dim=$(tput dim 2>/dev/null || printf '\033[2m')
    cyan=$(tput setaf 6 2>/dev/null || printf '\033[36m')
    green=$(tput setaf 2 2>/dev/null || printf '\033[32m')
    reset=$(tput sgr0 2>/dev/null || printf '\033[0m')
else
    bold="" dim="" cyan="" green="" reset=""
fi

step() { printf '\n%s▸%s %s%s%s\n' "$cyan" "$reset" "$bold" "$*" "$reset"; }
info() { printf '%s  %s%s\n' "$dim" "$*" "$reset"; }
fail() { printf '\n%sError:%s %s\n' "$bold" "$reset" "$*" >&2; exit 1; }

# ask <variable> <question> <default>
ask() {
    local answer=""
    if $interactive; then read -r -p "  $2 [${3:-none}]: " answer || answer=""; fi
    printf -v "$1" '%s' "${answer:-$3}"
}

# confirm <variable> <question> <default: yes|no>  -> sets variable to yes|no
confirm() {
    local def=$3 hint answer
    [ "$def" = yes ] && hint="Y/n" || hint="y/N"
    if ! $interactive; then printf -v "$1" '%s' "$def"; return; fi
    while :; do
        read -r -p "  $2 [$hint]: " answer || answer=""
        case "${answer:-$def}" in
            [Yy] | [Yy][Ee][Ss]) printf -v "$1" yes; return ;;
            [Nn] | [Nn][Oo]) printf -v "$1" no; return ;;
            *) echo "  Please answer yes or no." ;;
        esac
    done
}

# Settings live in .env, which docker compose reads by itself.
get_env() { [ ! -f .env ] || sed -n "s/^$1=//p" .env | tail -n 1; }
set_env() {
    local rest=""
    if [ -f .env ]; then rest=$(grep -v "^$1=" .env || true); fi
    printf '%s%s=%s\n' "${rest:+$rest
}" "$1" "$2" > .env
}

# Best guess at this machine's time zone (used as the default for the gateway's).
detect_zone() {
    local tz=""
    [ -f /etc/timezone ] && tz=$(cat /etc/timezone 2>/dev/null || true)
    [ -z "$tz" ] && [ -L /etc/localtime ] && tz=$(readlink /etc/localtime | sed 's#.*/zoneinfo/##')
    [ -z "$tz" ] && command -v timedatectl >/dev/null 2>&1 &&
        tz=$(timedatectl show -p Timezone --value 2>/dev/null || true)
    printf '%s' "$tz"
}

# Best guess at this machine's LAN address (a suggestion for the certificate).
detect_ip() {
    local ip=""
    if [ "$host_os" = Darwin ] && command -v ipconfig >/dev/null 2>&1; then
        for i in en0 en1 en2; do
            ip=$(ipconfig getifaddr "$i" 2>/dev/null || true)
            [ -n "$ip" ] && break
        done
    fi
    [ -z "$ip" ] && command -v hostname >/dev/null 2>&1 && ip=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
    [ -z "$ip" ] && command -v ip >/dev/null 2>&1 &&
        ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{print $7; exit}' || true)
    printf '%s' "$ip"
}

clear 2>/dev/null || true
cat <<BANNER
${cyan}${bold}
  ╺┳┓┏━┓╻╻ ╻   ┏━┓╻┏━╸┏┳┓
   ┃┃┣┳┛┃┏╋┛   ┗━┓┃┣╸ ┃┃┃
  ╺┻┛╹┗╸╹╹ ╹   ┗━┛╹┗━╸╹ ╹${reset}
  ${dim}A self-hosted SIEM. This sets it up with Docker.${reset}
BANNER
$interactive || info "Non-interactive: using defaults."

step "Checking requirements"
command -v openssl >/dev/null || fail "openssl is not installed"
./start.sh check
info "Docker and openssl are ready."

# --- Gather the settings (nothing is changed on disk until you confirm) -----------
step "Settings"

# 1. Time zone. Most syslog lines do not state one, so this must match the gateway.
config_zone=$(sed -n 's/^timezone = "\(.*\)"/\1/p' "$config")
default_zone=$(detect_zone); default_zone=${default_zone:-$config_zone}
while :; do
    ask new_zone "Time zone of the UniFi gateway" "$default_zone"
    if [[ $new_zone =~ ^[A-Za-z0-9_+/-]+$ ]] &&
        { [ ! -d /usr/share/zoneinfo ] || [ -f "/usr/share/zoneinfo/$new_zone" ]; }; then
        break
    fi
    $interactive || fail "unknown time zone: $new_zone"
    echo "  Unknown time zone. Use a name like Europe/Copenhagen."
done

# 2. Who may open the web page.
bind=$(get_env SIEM_UI_BIND)
names=$(get_env SIEM_CERT_NAMES)
open_default=no
[ "${bind:-127.0.0.1}" = 127.0.0.1 ] || open_default=yes
info "By default the web page is reachable only from this machine."
confirm open_remote "Open it to other machines on the network too?" "$open_default"
if [ "$open_remote" = yes ]; then
    bind=0.0.0.0
    suggested=${names:-$(detect_ip)}
    info "These names go into the certificate, so browsers and agents trust this server."
    while :; do
        ask names "This server's IP address and/or host name (space-separated)" "$suggested"
        [[ $names =~ ^[A-Za-z0-9.:-]+(\ +[A-Za-z0-9.:-]+)*$ ]] && break
        $interactive || fail "invalid server address: $names"
        echo "  Enter at least one, for example: 192.168.1.20 siem.lab.example"
    done
else
    bind=127.0.0.1
fi

# 3. Threat-intelligence downloads (country data + public blocklists).
intel=$(awk '/^\[/ { s = $0 } s == "[intel]" && /^enabled = / { print $3; exit }' "$detect_config")
intel_default=yes
[ "${intel:-true}" = false ] && intel_default=no
info "The SIEM can download country data and blocklists to flag bad addresses (needs internet)."
confirm use_intel "Enable threat-intelligence downloads?" "$intel_default"
[ "$use_intel" = yes ] && intel_enabled=true || intel_enabled=false

# --- Summary and confirmation -----------------------------------------------------
if [ "$bind" = 127.0.0.1 ]; then reach="this machine only"; else reach="the network — ${names}"; fi
step "Ready to set up"
cat <<SUMMARY
  Time zone .............. ${bold}${new_zone}${reset}
  Web page reachable from  ${bold}${reach}${reset}
  Threat intelligence .... ${bold}$([ "$intel_enabled" = true ] && echo "download (needs internet)" || echo "off")${reset}
SUMMARY
confirm go "Build and start the SIEM now?" yes
[ "$go" = yes ] || { info "Nothing was changed. Run ./install.sh again when ready."; exit 0; }

# --- Apply ------------------------------------------------------------------------
if [ "$new_zone" != "$config_zone" ]; then
    # Through a temporary file: `sed -i` differs between macOS and Linux.
    sed "s|^timezone = .*|timezone = \"$new_zone\"|" "$config" > "$config.tmp"
    cat "$config.tmp" > "$config"
    rm "$config.tmp"
fi
# Set `enabled` under the [intel] section only (awk, so the [quiet_devices] one is left alone).
awk -v v="$intel_enabled" '
    /^\[/ { section = $0 }
    section == "[intel]" && /^enabled = / { print "enabled = " v; next }
    { print }
' "$detect_config" > "$detect_config.tmp"
cat "$detect_config.tmp" > "$detect_config"
rm "$detect_config.tmp"
set_env SIEM_UI_BIND "$bind"
set_env SIEM_CERT_NAMES "$names"

step "Creating certificates and passwords"
# shellcheck disable=SC2086  # names is a validated, space-separated list
scripts/bootstrap.sh $names
info "Private keys and passwords are in secrets/ (kept out of git)."

step "Building and starting"
info "The first build downloads and compiles everything; it can take several minutes."
./start.sh update

if [ -z "$(docker compose exec -T api siem-api user list)" ]; then
    if $interactive; then
        step "Create your account"
        info "There is no default login; this is the account you will sign in with."
        until ask username "Username" "${USER:-admin}" && ./start.sh add-user "$username"; do
            echo "  That did not work. Try again, or press Ctrl+C to do it later with: ./start.sh add-user"
        done
    else
        info "Create an account with: ./start.sh add-user <name>"
    fi
fi

if [ "$host_os" = Darwin ] && $interactive && command -v cargo >/dev/null; then
    step "Logs from this Mac"
    info "The SIEM can collect this Mac's own security events: screen locks, sudo, permission"
    info "requests, malware scans, and which programs connect to which addresses."
    confirm mac_logs "Collect them?" yes
    [ "$mac_logs" = yes ] && scripts/mac-logs.sh on
fi

web="https://localhost:8443"
[ "$bind" = 127.0.0.1 ] || web="$web or https://${names%% *}:8443"
step "${green}Done${reset}"
cat <<TEXT
  Web page ...... ${bold}${web}${reset}
  Send logs ..... UDP or TCP port 514, TLS port 6514, at this machine's address
  Manage it ..... ${bold}./start.sh${reset}  (status, logs, accounts, stop, Mac logs)

  What's inside:
    Overview & Events  search and chart everything that arrives
    Alerts             detection rules run every minute and flag attacks
    Devices            every log source, with "Add a device" for the Linux,
                       Windows and Mac agents$([ "$intel_enabled" = true ] && printf '\n    Threat intel       country and blocklist data refresh automatically')

  Connect the UniFi gateway, and add servers and computers, from the web page.
  Details and how to write detection rules are in README.md.

  ${dim}Your browser will warn about the certificate. Import secrets/ca.crt as a
  trusted authority to stop that.${reset}
TEXT
