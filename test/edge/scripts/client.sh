#!/bin/sh
# A real WireGuard client (wireguard-go via wg-quick), with the profile the
# server made for it: the test asks the server for a peer and leaves its
# client config in /run/wg0.conf. Then it reaches the inside network through
# the edge, moves some TCP across it, and marks itself done.
set -eu
export WG_QUICK_USERSPACE_IMPLEMENTATION=wireguard-go
i=0
until [ -s /run/wg0.conf ]; do
  i=$((i + 1)); [ "$i" -gt 600 ] && { echo "no client config"; exit 1; }
  sleep 0.2
done
mkdir -p /etc/wireguard
cp /run/wg0.conf /etc/wireguard/wg0.conf
wg-quick up wg0
for i in $(seq 1 30); do
  ping -c1 -W1 10.78.0.30 >/dev/null 2>&1 && break
  sleep 1
done
i=1
until iperf3 -c 10.78.0.30 -p "$IPERF_PORT" -n 2M; do
  i=$((i + 1)); [ "$i" -gt 10 ] && { echo "iperf3 never finished"; exit 1; }
  sleep 2
done
touch /tmp/done
echo "wg-client: done"
while true; do sleep 3600; done
