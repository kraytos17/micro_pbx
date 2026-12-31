#!/usr/bin/env bash
# Two-phone LAN test: opens the firewall, runs the PBX, closes it again.
#   ./phone-test.sh            detects this machine's LAN address
#   ./phone-test.sh 10.0.0.5   uses that address
set -euo pipefail
cd "$(dirname "$0")"

die() { echo "error: $*" >&2; exit 1; }

for tool in zig ip ufw sudo; do
    command -v "$tool" >/dev/null || die "missing $tool"
done

ip_addr=${1:-$(ip -4 route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')}
[[ -n $ip_addr ]] || die "no LAN address found; pass it as an argument"
# The connected network that holds the address, e.g. 192.168.0.0/24.
subnet=$(ip -4 route show scope link | awk -v ip="$ip_addr" '
    { for (i = 1; i < NF; i++) if ($i == "src" && $(i + 1) == ip) { print $1; exit } }')
[[ -n $subnet ]] || die "$ip_addr is not an address of this machine"

if [[ ! -f users.conf ]]; then
    umask 077
    for user in alice bob; do
        echo "$user:$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
    done >users.conf
    echo "created users.conf"
fi

zig build

# Ports: SIP, then the RTP relay range.
ports=(5060 10000:60000)
added=()

cleanup() {
    trap '' INT TERM HUP
    for port in "${added[@]}"; do
        echo "closing UDP $port for $subnet"
        sudo ufw delete allow from "$subnet" to any port "$port" proto udp ||
            echo "FAILED. Run: sudo ufw delete allow from $subnet to any port $port proto udp" >&2
    done
}

trap cleanup EXIT
trap 'exit 1' TERM HUP

for port in "${ports[@]}"; do
    echo "opening UDP $port for $subnet"
    result=$(sudo ufw allow from "$subnet" to any port "$port" proto udp)
    echo "$result"
    # A rule that was already there is not ours to delete.
    [[ $result == *Skipping* ]] || added+=("$port")
done

cat <<EOF

Phone settings (UDP; media encryption, ICE and STUN off):
  server: $ip_addr   port: 5060
$(grep -v '^[[:space:]]*\(#\|$\)' users.conf | sed 's/\([^:]*\):\(.*\)/  user: \1   password: \2/')

Checklist:
  1. Both phones show registered.
  2. Call each way (dial sip:bob@$ip_addr); listen on both ends.
  3. Hold and resume from each side; the call must survive 40s.
  4. Hang up from each side, and cancel once while ringing.
  5. Press Ctrl+C, restart the PBX, and call without touching the phones.

EOF

: >phones.log
while true; do
    echo "PBX starting. Ctrl+C stops it."
    # Ctrl+C stops the PBX but not this script; tee -i drains its last lines.
    trap : INT
    ./zig-out/bin/micro_pbx --advertise "$ip_addr" --state registrations.txt users.conf 2>&1 |
        tee -i -a phones.log || true
    trap 'exit 130' INT
    echo
    read -rp "Enter restarts the PBX, q finishes the test: " answer || break
    [[ $answer == q ]] && break
done

echo
echo "Summary of phones.log:"
echo "  registrations accepted: $(grep -c 'REGISTER .* authenticated as' phones.log || true)"
grep -E 'audio from .* started|relayed [0-9]+ packets|dropping audio|removed, |\] (warning|error)' phones.log |
    grep -v 'no --advertise' || echo "  no calls with audio, warnings or errors"
echo "Full log: phones.log"
