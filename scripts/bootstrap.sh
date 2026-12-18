#!/usr/bin/env bash
# Creates everything the stack needs but that must not be in git: a private
# certificate authority, one certificate per service, and random passwords.
#
#   scripts/bootstrap.sh [extra host name or IP ...]
#
# The extra names go into the certificates that browsers and devices see: the
# web page's (Envoy, "proxy") and the collector's. Pass the
# address people and devices will use, for example:
#   scripts/bootstrap.sh siem.lab.example 192.168.1.20
#
# Passwords and the CA are kept if they exist. Certificates are always renewed, so
# run it again to change names or before they expire (825 days).
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077

command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }

# Docker mounts secret files with their host permissions, and the containers run as
# other users, so the files have to be world-readable. The directory is not: no
# other user on this machine can reach them.
mkdir -p secrets
chmod 700 secrets
cd secrets

for name in admin ingest read detect; do
    file="ch_${name}_password"
    [ -s "$file" ] || openssl rand -hex 32 > "$file"
done

if [ ! -s ca.key ]; then
    openssl ecparam -name prime256v1 -genkey -noout -out ca.key
    openssl req -x509 -new -key ca.key -sha256 -days 3650 -out ca.crt -subj "/CN=SIEM lab CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

# A separate authority for agent sign-in. It signs one client certificate per agent;
# the collector accepts only agents that present one. It is kept apart from the CA
# above so that a leak of the API's signing key cannot forge a *server* certificate.
if [ ! -s agent-ca.key ]; then
    # PKCS#8 (BEGIN PRIVATE KEY), which the API's certificate library can read; the
    # SEC1 form that `openssl ecparam` writes is not accepted there.
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out agent-ca.key
    openssl req -x509 -new -key agent-ca.key -sha256 -days 3650 -out agent-ca.crt -subj "/CN=SIEM agent CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

issue() { # issue <service> <name or IP> ...
    local service=$1 san="" name
    shift
    for name in "$@"; do
        # IP addresses need their own type; browsers ignore them as DNS names.
        if [[ $name =~ ^[0-9.]+$ || $name == *:* ]]; then san+=",IP:$name"; else san+=",DNS:$name"; fi
    done
    openssl ecparam -name prime256v1 -genkey -noout -out "$service.key"
    openssl req -new -key "$service.key" -subj "/CN=$service" -out "$service.csr"
    openssl x509 -req -in "$service.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days 825 \
        -out "$service.crt" -extfile <(
            printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
            printf 'extendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "${san#,}"
        ) 2>/dev/null
    rm "$service.csr"
}
issue clickhouse clickhouse localhost 127.0.0.1
issue collector collector localhost 127.0.0.1 "$@"
issue proxy proxy localhost 127.0.0.1 "$@"
# Browsers reach the API through Envoy, except in an install without Docker.
issue api api localhost 127.0.0.1 "$@"

chmod 644 ./*.crt ch_*_password clickhouse.key collector.key api.key proxy.key
# The API container (uid 10001) signs agent certificates, so it must read this key.
# The directory is 0700, so no other user on the host can.
chmod 644 agent-ca.key
chmod 600 ca.key

echo "Wrote certificates and passwords to $(pwd)"
echo "To avoid browser warnings, import secrets/ca.crt as a trusted authority."
