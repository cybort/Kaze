#!/usr/bin/env bash
# Run a real pair in two temporary network namespaces.
set -euo pipefail
exe=$1
a=krsa$$
b=krsb$$
srv=
cli=
cleanup() {
    for pid in "$srv" "$cli"; do
        if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    done
    ip netns del "$a" || true
    ip netns del "$b" || true
}
trap cleanup EXIT
ip netns add "$a"
ip netns add "$b"
ip link add va netns "$a" type veth peer name vb netns "$b"
ip -n "$a" addr add 192.0.2.1/30 dev va
ip -n "$b" addr add 192.0.2.2/30 dev vb
for ns in "$a" "$b"; do
    ip -n "$ns" link set lo up
    dev=va
    if [[ "$ns" == "$b" ]]; then dev=vb; fi
    ip -n "$ns" link set "$dev" up
    ip netns exec "$ns" tc qdisc add dev "$dev" root netem delay 30ms loss 2% rate 20mbit
done
export KAZE_PSK=$(openssl rand -hex 32)
ip netns exec "$b" "$exe" server --bind 192.0.2.2:9000 &
srv=$!
sleep 1
ip netns exec "$a" "$exe" client --server 192.0.2.2:9000 --bench --paths 2 --seconds 10 --size 1000 --mbps 12 --settle 2
kill "$srv"
wait "$srv" || true
srv=
if [[ -c /dev/net/tun ]]; then
    ip netns exec "$b" "$exe" server --bind 192.0.2.2:9000 --tun kaze0 --tun-cidr 10.77.0.1/30 &
    srv=$!
    sleep 1
    ip netns exec "$a" "$exe" client --server 192.0.2.2:9000 --tun kaze0 --tun-cidr 10.77.0.2/30 &
    cli=$!
    sleep 3
    ip netns exec "$a" ping -c 4 -W 2 10.77.0.1 >&2
else
    echo 'TUN device unavailable, skipping L3 check' >&2
fi
