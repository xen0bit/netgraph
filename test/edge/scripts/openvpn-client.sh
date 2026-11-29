#!/bin/sh
# The OpenVPN reference client, proving frank's laptop by its certificate:
# connect to the edge, move some TCP to the inside network, mark done.
set -u
[ -c /dev/net/tun ] || { mkdir -p /dev/net; mknod /dev/net/tun c 10 200; }
cat > /client.conf <<CONF
client
dev tun0
proto udp
remote 198.18.1.10 1194
topology subnet
ca /pki/ovpn-ca.crt
cert /pki/ovpn-client.crt
key /pki/ovpn-client.key
remote-cert-tls server
data-ciphers AES-256-GCM
keepalive 10 60
nobind
connect-retry 2
route 10.78.0.0 255.255.255.0
verb 3
CONF
openvpn --config /client.conf --daemon --log /tmp/openvpn.log
i=0
until ping -c1 -W1 10.78.0.30 >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -gt 60 ] && { echo "never reached the inside"; cat /tmp/openvpn.log; exit 1; }
  sleep 1
done
i=1
until iperf3 -c 10.78.0.30 -p "$IPERF_PORT" -n 2M; do
  i=$((i + 1)); [ "$i" -gt 10 ] && { echo "iperf3 never finished"; exit 1; }
  sleep 2
done
touch /tmp/done
echo "openvpn-client: done"
while true; do sleep 3600; done
