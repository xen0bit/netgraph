#!/bin/sh
# netgraph-edge for the edge lab, run by its controller: it has no listener
# files. The test issues this edge an enrollment token and writes its
# listeners at the server; the edge enrolls, fetches the configuration the
# server signed, checks it against the controller's key and runs it.
#
# The WAN interface's name, which hostnet needs and Docker does not promise,
# is left in /run/wan for the test to put in the configuration.
set -eu
ip -o -4 addr show | awk '$4 ~ /^10\.78\.0\./ {print $2; exit}' > /run/wan
echo "edge: WAN is $(cat /run/wan); waiting for an enrollment token"
i=0
until [ -s /run/enroll.token ]; do
  i=$((i + 1)); [ "$i" -gt 600 ] && { echo "no enrollment token"; exit 1; }
  sleep 0.2
done
exec netgraph-edge run -server http://10.78.0.20:8443 -name edge-lab \
  -controller-key /keys/controller.pub -enroll-token-file /run/enroll.token \
  -state-dir /var/lib/netgraph-edge \
  -active-timeout 5s -flush 1s -log-level debug
