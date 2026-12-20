#!/usr/bin/env bash
# Run the same pair of processes on loopback or inside isolated Linux namespaces.
set -euo pipefail
cd "$(dirname "$0")/.."
py=${PYTHON:-python3}
mode=${1:-netem}
tmp=$(mktemp -d)
a=kza$$
b=kzb$$
pid=
left=()
right=()
host=127.0.0.1
cleanup() {
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    if [[ $mode == netem ]]; then
        ip netns del "$a" 2>/dev/null || true
        ip netns del "$b" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
if [[ $mode == netem ]]; then
    [[ $EUID == 0 ]] || { echo "netem requires network namespace privileges" >&2; exit 1; }
    ip netns add "$a"
    ip netns add "$b"
    ip link add va netns "$a" type veth peer name vb netns "$b"
    ip -n "$a" addr add 192.0.2.1/30 dev va
    ip -n "$b" addr add 192.0.2.2/30 dev vb
    for ns in "$a" "$b"; do
        dev=va
        if [[ $ns == "$b" ]]; then dev=vb; fi
        ip -n "$ns" link set lo up
        ip -n "$ns" link set "$dev" up
        ip netns exec "$ns" tc qdisc add dev "$dev" root netem delay "${DELAY_MS:-30}ms" loss "${LOSS:-2}%" rate "${RATE:-20}mbit"
    done
    left=(ip netns exec "$a")
    right=(ip netns exec "$b")
    host=192.0.2.2
elif [[ $mode != loopback ]]; then exit 2; fi
export KAZE_PSK=$(openssl rand -hex 32)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext "subjectAltName=IP:$host" -keyout "$tmp/key" -out "$tmp/cert" 2>/dev/null
for transport in udp tls; do
    args=("$host:${PORT:-34455}" --bench --transport "$transport" --paths 2 --tier "${TIER:-0}")
    "${right[@]}" "$py" -m kaze server "${args[@]}" --key "$tmp/key" --cert "$tmp/cert" 2>"$tmp/server" &
    pid=$!
    for i in {1..100}; do
        grep -q listening "$tmp/server" && break
        kill -0 "$pid" || { cat "$tmp/server" >&2; exit 1; }
        sleep .05
    done
    "${left[@]}" "$py" -m kaze client "${args[@]}" --ca "$tmp/cert" --seconds "${DURATION:-5}" --mbps "${MBPS:-12}" --settle "${SETTLE:-2}" || { cat "$tmp/server" >&2; exit 1; }
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
    pid=
done
