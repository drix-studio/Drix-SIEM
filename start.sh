#!/usr/bin/env bash
# Day-to-day control of the SIEM. Run ./install.sh once first.
#
#   ./start.sh                  start the SIEM and show a menu
#   ./start.sh <command>
#
#   start              start everything
#   stop               stop everything (logs and accounts are kept)
#   restart            restart, for example after changing a configuration file
#   status             is it running, and are logs arriving?
#   open               open the web page
#   logs [service]     follow the service logs (clickhouse, collector, api)
#   samples            send made-up UniFi events to try it out
#   add-user [name]    create an account
#   password [name]    change a password and end that user's sessions
#   users              list accounts
#   audit [count]      who logged in and searched for what
#   update             rebuild and restart after the code has changed
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

url=https://localhost:8443
export DOCKER_CLI_HINTS=false # no advertisements after errors

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,20s/^# \{0,1\}//p' start.sh; }

check_docker() {
    command -v docker >/dev/null || fail "Docker is not installed. See https://docs.docker.com/get-docker/"
    docker compose version >/dev/null 2>&1 || fail "the Docker Compose plugin is missing"
    docker info >/dev/null 2>&1 && return
    if [ "$(uname)" = Darwin ] && open -a Docker 2>/dev/null; then
        echo "Starting Docker Desktop..."
        for _ in $(seq 60); do
            sleep 2
            if docker info >/dev/null 2>&1; then return; fi
        done
    fi
    fail "cannot use Docker. Is it running, and may your user access it?"
}

check_installed() {
    [ -s secrets/api.crt ] || fail "not installed yet. Run ./install.sh first."
    check_docker
    if ! openssl x509 -in secrets/api.crt -noout -checkend $((30 * 86400)) >/dev/null; then
        echo "Warning: the certificates expire within 30 days. Run ./install.sh to renew them."
    fi
}

is_up() { curl -fsS --max-time 3 --cacert secrets/ca.crt "$url/healthz" >/dev/null 2>&1; }

up() { # up [docker compose options]
    if ! docker compose up -d "$@"; then
        fail "could not start. If a port is in use, another program is listening on 514, 6514 or 8443."
    fi
    for _ in $(seq 30); do
        if is_up; then
            echo "The SIEM is running: $url"
            return
        fi
        sleep 1
    done
    docker compose ps -a
    fail "the web page does not respond. See: ./start.sh logs api"
}

ask_name() { # ask_name <name or empty>
    name=${1:-}
    [ -n "$name" ] || read -r -p "Username: " name
    [ -n "$name" ] || fail "no username given"
}

siem_api() {
    # Without a terminal (in a script), the password is read from standard input.
    if [ -t 0 ]; then docker compose exec api siem-api "$@"; else docker compose exec -T api siem-api "$@"; fi
}

need_running() { is_up || fail "the SIEM is not running. Start it with: ./start.sh start"; }

status() {
    docker compose ps -a --format 'table {{.Service}}\t{{.Status}}'
    if is_up; then echo "Web page: $url"; else echo "Web page: not responding"; fi
    local totals waiting
    totals=$(docker compose logs --no-log-prefix --no-color collector 2>/dev/null | grep 'totals since start' | tail -n 1 || true)
    if [ -n "$totals" ]; then
        echo "Collector totals since it started:"
        # "... totals since start received=5 parsed=3": one per line, zeroes left out.
        echo "$totals" | tr ' ' '\n' | grep -E '^[a-z_]+=[0-9]+$' | grep -v '=0$' | sed 's/^/  /; s/=/: /' ||
            echo "  nothing received yet"
    else
        echo "No collector totals yet. They are written once a minute."
    fi
    waiting=$(docker compose exec -T collector sh -c 'ls /var/lib/siem/spool/*.ndjson /var/lib/siem/spool/dead/*.ndjson 2>/dev/null | wc -l' 2>/dev/null || true)
    if [ "${waiting:-0}" -gt 0 ]; then
        echo "Batches on disk, not in ClickHouse: $((waiting)). See the README about the spool."
    fi
}

open_page() {
    need_running
    if command -v open >/dev/null && [ "$(uname)" = Darwin ]; then open "$url"
    elif command -v xdg-open >/dev/null; then xdg-open "$url" >/dev/null 2>&1
    else echo "Open $url in a browser."; fi
}

run() {
    local command=$1
    shift
    case "$command" in
        check) check_docker; return ;; # used by install.sh
        help | -h | --help) usage; return ;;
    esac
    check_installed
    case "$command" in
        start) up ;;
        stop) docker compose stop ;;
        restart) up --force-recreate ;;
        update) up --build --force-recreate ;;
        status) status ;;
        open) open_page ;;
        logs) docker compose logs --tail 100 --follow "$@" ;;
        samples) need_running; scripts/send-samples.sh ;;
        add-user) need_running; ask_name "${1:-}"; siem_api user add "$name" ;;
        password) need_running; ask_name "${1:-}"; siem_api user passwd "$name" ;;
        users) need_running; siem_api user list ;;
        audit) need_running; siem_api audit --limit "${1:-50}" ;;
        *) usage; fail "unknown command: $command" ;;
    esac
}

menu() {
    local choice command
    while :; do
        cat <<'TEXT'

 1) Status             6) Change a password
 2) Open the web page  7) Audit log
 3) Service logs       8) Start / restart
 4) Send sample logs   9) Rebuild after code changes
 5) Add an account     0) Stop the SIEM
 q) Quit (the SIEM keeps running)
TEXT
        read -r -p "> " choice || return 0
        case "$choice" in
            1) command=status ;; 2) command=open ;; 3) command=logs ;; 4) command=samples ;; 5) command=add-user ;;
            6) command=password ;; 7) command=audit ;; 8) command=restart ;; 9) command=update ;; 0) command=stop ;;
            q | Q) return 0 ;;
            *) echo "Choose one of the options."; continue ;;
        esac
        if [ "$command" = logs ]; then echo "Press Ctrl+C to return to the menu."; fi
        # A separate process, so that an error or Ctrl+C there returns here.
        trap : INT
        ./start.sh "$command" || true
        trap - INT
    done
}

if [ $# -gt 0 ]; then
    run "$@"
else
    run start
    if [ -t 0 ]; then menu; fi
fi
