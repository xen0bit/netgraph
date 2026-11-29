#!/bin/sh
# sstpc and pppd, as grace with MS-CHAPv2: connect to the edge's SSTP
# listener, route the inside network through ppp0, move some TCP, mark done.
set -u
[ -c /dev/ppp ] || mknod /dev/ppp c 108 0
echo "grace * hopper *" > /etc/ppp/chap-secrets
# sstpc gives up when the listener isn't up yet, as it isn't until the edge
# has enrolled and fetched its configuration: try again until ppp0 appears.
(
  for i in $(seq 1 40); do
    sstpc --log-stderr --cert-warn --user grace --password hopper 198.18.1.10:4443 \
      require-mschap-v2 refuse-eap refuse-pap refuse-chap refuse-mschap \
      noauth noipdefault nodefaultroute nodetach
    sleep 2
  done
) &
i=0
until ip addr show ppp0 2>/dev/null | grep -q 'inet '; do
  i=$((i + 1)); [ "$i" -gt 90 ] && { echo "ppp0 never came up"; exit 1; }
  sleep 1
done
ip route add 10.78.0.0/24 dev ppp0
i=0
until ping -c1 -W1 10.78.0.30 >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -gt 30 ] && { echo "never reached the inside"; exit 1; }
  sleep 1
done
i=1
until iperf3 -c 10.78.0.30 -p "$IPERF_PORT" -n 2M; do
  i=$((i + 1)); [ "$i" -gt 10 ] && { echo "iperf3 never finished"; exit 1; }
  sleep 2
done
touch /tmp/done
echo "sstp-client: done"
wait
