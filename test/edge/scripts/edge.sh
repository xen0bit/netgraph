#!/bin/sh
# netgraph-edge for the edge lab: one WireGuard listener, NATed onto the
# inside network. The listener file is written here because hostnet needs the
# WAN interface's name, which Docker does not promise.
set -eu
wan=$(ip -o -4 addr show | awk '$4 ~ /^10\.78\.0\./ {print $2; exit}')
mkdir -p /etc/netgraph-edge/listeners
cat > /etc/netgraph-edge/listeners/office.json <<JSON
{
  "name": "office",
  "protocol": "wireguard",
  "setup_nat": true,
  "wan": "${wan}",
  "options": {
    "private-key": "${SERVER_PRIVATE}",
    "address": "${SERVER_TUN_IP}/24",
    "listen-port": "51820",
    "tun": "wg-office",
    "peer-public-key": "${CLIENT_PUBLIC}",
    "peer-preshared-key": "${PSK}",
    "peer-allowed-ips": "${CLIENT_TUN_IP}/32"
  }
}
JSON
printf 'alice:wonderland\n' > /etc/netgraph-edge/eap-users
cat > /etc/netgraph-edge/listeners/remote.json <<JSON
{
  "name": "remote",
  "protocol": "ikev2",
  "setup_nat": true,
  "wan": "${wan}",
  "options": {
    "psk": "edge-lab-psk",
    "id": "vpn.example.com",
    "public": "198.18.1.10",
    "pool": "10.11.11.0/24",
    "tun": "ike-remote",
    "eap-users": "/etc/netgraph-edge/eap-users",
    "dpd-delay": "3",
    "dpd-timeout": "6"
  }
}
JSON
cat > /etc/netgraph-edge/listeners/ssl.json <<JSON
{
  "name": "ssl",
  "protocol": "anyconnect",
  "setup_nat": true,
  "wan": "${wan}",
  "options": {
    "cert": "/pki/server.crt",
    "key": "/pki/server.key",
    "user": "carol",
    "password": "letmein",
    "port": "8443",
    "pool": "10.12.12.0/24",
    "tun": "ac-ssl"
  }
}
JSON
cat > /etc/netgraph-edge/listeners/gp.json <<JSON
{
  "name": "gp",
  "protocol": "gp",
  "setup_nat": true,
  "wan": "${wan}",
  "options": {
    "cert": "/pki/server.crt",
    "key": "/pki/server.key",
    "user": "dave",
    "pass": "opensesame",
    "port": "443",
    "esp-port": "4501",
    "public": "198.18.1.10",
    "pool": "10.13.13.0/24",
    "tun": "gp-gp"
  }
}
JSON
cat > /etc/netgraph-edge/listeners/forti.json <<JSON
{
  "name": "forti",
  "protocol": "fortinet",
  "setup_nat": true,
  "wan": "${wan}",
  "options": {
    "cert": "/pki/server.crt",
    "key": "/pki/server.key",
    "user": "erin",
    "pass": "swordfish",
    "port": "10443",
    "no-dtls": "true",
    "pool": "10.14.14.0/24",
    "tun": "ft-forti"
  }
}
JSON
cat > /etc/netgraph-edge/listeners/ovpn.json <<JSON
{
  "name": "ovpn",
  "protocol": "openvpn",
  "setup_nat": true,
  "wan": "${wan}",
  "options": {
    "ca": "/pki/ovpn-ca.crt",
    "cert": "/pki/ovpn-server.crt",
    "key": "/pki/ovpn-server.key",
    "port": "1194",
    "pool": "10.15.15.0/24",
    "tun": "ov-ovpn"
  }
}
JSON
cat > /etc/netgraph-edge/listeners/sstp.json <<JSON
{
  "name": "sstp",
  "protocol": "sstp",
  "setup_nat": true,
  "wan": "${wan}",
  "options": {
    "cert": "/pki/server.crt",
    "key": "/pki/server.key",
    "user": "grace",
    "password": "hopper",
    "port": "4443",
    "pool": "10.16.16.0/24",
    "tun": "st-sstp"
  }
}
JSON
cat > /etc/netgraph-edge/listeners/pulse.json <<JSON
{
  "name": "pulse",
  "protocol": "pulse",
  "setup_nat": true,
  "wan": "${wan}",
  "options": {
    "cert": "/pki/server.crt",
    "key": "/pki/server.key",
    "user": "heidi",
    "pass": "trustno1",
    "port": "9443",
    "no-esp": "true",
    "public": "198.18.1.10",
    "pool": "10.17.17.0/24",
    "tun": "pl-pulse"
  }
}
JSON
echo "edge: WAN is ${wan}"
exec netgraph-edge run -server http://10.78.0.20:8443 -name edge-lab \
  -active-timeout 5s -flush 1s -log-level debug
