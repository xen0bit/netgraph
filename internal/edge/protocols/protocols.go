// Package protocols registers every production VPN protocol, and each one's
// post-quantum variant, for whatever runs an edge: netgraph-edge, and the
// server's own edge role (internal/local). TOY is left out on purpose: it is
// an insecure teaching example and must never carry anyone's traffic.
package protocols

import (
	_ "github.com/xen0bit/netgraph/vpn/amneziawg"
	_ "github.com/xen0bit/netgraph/vpn/anyconnect"
	_ "github.com/xen0bit/netgraph/vpn/anyconnect/pq"
	_ "github.com/xen0bit/netgraph/vpn/cisco"
	_ "github.com/xen0bit/netgraph/vpn/fortinet"
	_ "github.com/xen0bit/netgraph/vpn/fortinet/pq"
	_ "github.com/xen0bit/netgraph/vpn/gp"
	_ "github.com/xen0bit/netgraph/vpn/gp/pq"
	_ "github.com/xen0bit/netgraph/vpn/ikev2"
	_ "github.com/xen0bit/netgraph/vpn/ikev2/pq"
	_ "github.com/xen0bit/netgraph/vpn/l2tp"
	_ "github.com/xen0bit/netgraph/vpn/l2tpv3"
	_ "github.com/xen0bit/netgraph/vpn/masque"
	_ "github.com/xen0bit/netgraph/vpn/masque/pq"
	_ "github.com/xen0bit/netgraph/vpn/nebula"
	_ "github.com/xen0bit/netgraph/vpn/openvpn"
	_ "github.com/xen0bit/netgraph/vpn/openvpn/pq"
	_ "github.com/xen0bit/netgraph/vpn/pulse"
	_ "github.com/xen0bit/netgraph/vpn/pulse/pq"
	_ "github.com/xen0bit/netgraph/vpn/softether"
	_ "github.com/xen0bit/netgraph/vpn/softether/pq"
	_ "github.com/xen0bit/netgraph/vpn/ssh"
	_ "github.com/xen0bit/netgraph/vpn/ssh/pq"
	_ "github.com/xen0bit/netgraph/vpn/sstp"
	_ "github.com/xen0bit/netgraph/vpn/sstp/pq"
	_ "github.com/xen0bit/netgraph/vpn/wireguard"
)
