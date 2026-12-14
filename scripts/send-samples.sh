#!/usr/bin/env bash
# Sends made-up UniFi-style log lines, so you can try the SIEM before the gateway
# is connected. Addresses come from ranges reserved for documentation.
#
#   scripts/send-samples.sh [host] [port]      (default: 127.0.0.1 514, over UDP)
set -euo pipefail
host=${1:-127.0.0.1}
port=${2:-514}
utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cef="CEF:0|Ubiquiti|UniFi Network|9.4.19"

send() { printf '%s' "$1" > "/dev/udp/$host/$port"; }

send "<30>$(date '+%b %e %T') sample-gw dnsmasq[4797]: query[A] example.org from 192.168.1.10" # "partial": no parser yet
for n in 1 2 3 4 5; do
    send "<4>$(date '+%b %e %T') sample-gw [WAN_LOCAL-D-2147483647] DESCR=\"Block all\" IN=eth8 OUT= SRC=203.0.113.$n DST=198.51.100.1 LEN=40 TTL=243 PROTO=TCP SPT=4000$n DPT=22 SYN URGP=0"
done
send "$(date '+%b %e %T') sample-gw $cef|201|Threat Detected and Blocked|7|proto=TCP src=203.0.113.66 spt=54321 dst=192.168.1.50 dpt=443 UNIFIcategory=Security UNIFIsubCategory=Intrusion Prevention UNIFIhost=sample-gw UNIFIipsSignature=ET SCAN Sample UNIFIutcTime=$utc msg=A network intrusion attempt has been detected and blocked."
send "$(date '+%b %e %T') sample-gw $cef|544|Admin Accessed UniFi Network|1|UNIFIcategory=System UNIFIsubCategory=Admin UNIFIhost=sample-gw UNIFIaccessMethod=web UNIFIadmin=sample-admin src=192.168.1.10 UNIFIutcTime=$utc msg=sample-admin accessed UniFi Network using the web."
send "$(date '+%b %e %T') sample-gw CEF:0|Ubiquiti|UniFi OS|4.3.6|admins|1|msg=sample-admin accessed the UniFi OS via unifi.ui.com."
send "$(date '+%b %e %T') sample-ap f09100000001,U7-Pro-8.0.9: hostapd[812]: wifi0ap1: STA 02:00:00:00:00:01 associated"
send "this is not syslog at all <script>alert(1)</script>"
echo "sent 11 sample lines to $host:$port/udp"
