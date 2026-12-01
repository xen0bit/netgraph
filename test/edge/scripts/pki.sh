#!/bin/sh
# A throwaway certificate for the edge's TLS listeners, shared
# with the clients on a volume so they can pin it.
set -eu
if [ ! -s /pki/server.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=vpn.example.com -addext "subjectAltName=IP:198.18.1.10,DNS:vpn.example.com,DNS:*.vpn.example.com" \
    -keyout /pki/server.key -out /pki/server.crt
  chmod 0644 /pki/server.key /pki/server.crt
fi

# OpenVPN authenticates clients by certificate: a CA, a server certificate
# for the edge and a client certificate for frank's laptop, with the key
# usages OpenVPN's remote-cert-tls checks.
[ -s /pki/ovpn-client.crt ] && exit 0
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=edge-lab CA" -keyout /pki/ovpn-ca.key -out /pki/ovpn-ca.crt
leaf() { # name cn eku
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
    -keyout "/pki/$1.key" -out "/pki/$1.csr"
  printf 'extendedKeyUsage=%s\nkeyUsage=digitalSignature\n' "$3" > "/pki/$1.ext"
  openssl x509 -req -in "/pki/$1.csr" -CA /pki/ovpn-ca.crt -CAkey /pki/ovpn-ca.key \
    -CAcreateserial -days 1 -extfile "/pki/$1.ext" -out "/pki/$1.crt"
}
leaf ovpn-server vpn.example.com serverAuth
leaf ovpn-client frank-laptop clientAuth
chmod 0644 /pki/*.key /pki/*.crt
