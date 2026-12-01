# netgraph

Passive visibility for a home or lab network, as a graph you can slice by
time.

A small sensor on your router watches the LAN and learns what it can
without being told: which devices are there (DHCP, mDNS/DNS-SD, NetBIOS,
LLMNR, SSDP/UPnP, LLDP, SNMP, ARP/NDP, reverse DNS, MAC vendors), what they look
up (DNS, with answers and TTLs), and what they talk to (connections with
bytes each way, TLS and QUIC server names, ALPN, JA4 fingerprints, HTTP
hosts and user agents). With a monitor-mode wireless interface it also sees
Wi-Fi networks and their clients, and can decrypt open, WEP, WPA and WPA2
traffic when the keys are supplied. It ships all of it to a netgraph
server, which keeps it in SQLite as **entities and relationships over
time**, and names the network and country of every remote address (from
iptoasn.com's table, built into release binaries).

For any window `t0 → t1` you can ask:

- which devices were on the network, and what they are called
- what each one looked up, and what those names resolved to (and for how long)
- which hosts each device **was already connected to** when the window opened,
  which it **connected to during** the window, and which connections **closed**
- how many connections were open at once, and how much data moved inside the
  window (connections straddling its edges count only their share)
- which ports, protocols and applications were used

You get the answers as tables, as a graph in the terminal, or in the web UI:
a map of the window that keeps its places, a Flight Recorder to scrub through
time, findings explained in words, a policy builder that tries a firewall
policy against what really happened, and an Ask box.

![The web UI's map of the demo network, with a device's details open](docs/images/web-details.png)

The same server manages the machines that report to it. `netgraph-client`
onboards a machine from one link (or a QR code) and runs the roles you give it
(a sensor, a host agent, a VPN edge, a VPN connection) from releases signed
offline, so the server chooses what a machine runs but can't author it. An
edge serves VPN listeners (AnyConnect, WireGuard, IKEv2, OpenVPN: sixteen
protocols in all) signed by the server, and each session is attributed to the identity its
handshake proved.

## Components

| Binary | Runs on | Does |
|---|---|---|
| `netgraph-sensor` | the router: any Linux, x86, ARM v5–v8, MIPS (softfloat), RISC-V, ppc64le | captures with pure-Go AF_PACKET, decodes (Ethernet or monitor-mode 802.11), ships compressed batches; about 8 MB, about 45 MiB of memory at 64k tracked connections |
| `netgraph` | any host: Linux, macOS, Windows | ingest, SQLite storage and correlation, `query`, `graph`, `tui`, the web UI, `import` for pcap files |
| `netgraph-agent` (optional) | laptops and servers: Linux, macOS, Windows | names the program behind each connection, so the graph draws device → program → destination; on Linux, opt-in nftables enforcement of host-wide deny rules |
| `netgraph-client` (optional) | any machine you add under Fleet | enrolls once, then runs the roles the server names (within what the machine allows) from signed releases, and updates itself |
| `netgraph-edge` (optional) | a Linux box at the network's edge | serves the VPN listeners the server signs for it, and reports each session with the identity it proved |

All are static binaries with no C dependencies.

## Quick start

**See it with demo data** (no capture needed):

```sh
make demo        # generates a home-network capture, imports it, serves http://127.0.0.1:8443
```

**On a router or Linux box** that forwards your LAN:

```sh
# on the server
export NETGRAPH_TOKEN=$(openssl rand -hex 32)
netgraph serve -db /var/lib/netgraph/netgraph.db -listen :8443

# on the router (needs CAP_NET_RAW)
NETGRAPH_TOKEN=... netgraph-sensor run -iface br-lan -server http://netgraph.lan:8443
```

**With Docker**, as a sidecar to a container you want to watch:

```sh
export NETGRAPH_TOKEN=$(openssl rand -hex 32)
docker compose -f deploy/compose/sidecar.yml up -d
```

Then open `http://<server>:8443/`. Home says what's reporting and what's new;
**Fleet → Add a machine** gives a link (and a QR code) that installs
`netgraph-client` with the roles you pick. Or use the terminal:

```sh
netgraph tui -server http://netgraph.lan:8443
netgraph query devices -from -24h
netgraph query flows -from '2026-10-25 14:00' -to '2026-10-25 15:00' -device alice-iphone
netgraph graph -from -1h -o window.svg
```

## Documentation

- [Deployment](docs/deployment.md): routers (OpenWrt, generic Linux),
  Docker (sidecar, host, server), packages, TLS and tokens, sizing.
- [Clients](docs/clients.md): `netgraph-client` on each machine runs the
  sensor, agent, edge or VPN connection the server asks for, from signed
  releases, and follows the server's upgrades.
- [Using netgraph](docs/usage.md): the CLI, the TUI and the web UI.
- [The web UI](docs/ui.md): how it's built, its rules, and how to work on it.
- [Edge](docs/edge.md): VPN listeners on `netgraph-edge`, VPN users, managed
  clients, and sessions attributed to who they proved to be.
- [Concepts](docs/concepts.md): the data model, how time windows work,
  how names and devices are correlated, and what netgraph cannot see.
- [Host agent](docs/agent.md): naming the programs behind connections, on
  Linux, macOS and Windows.
- [DNS server](docs/dns.md): optionally, be the network's DNS server,
  recording every lookup and refusing names blocklists and rules block.
- [HTTP API](docs/api.md): query endpoints and the sensor event format.
- [Development](docs/development.md): building, testing, fuzzing, the
  Docker lab, releases.

## Status

netgraph is new. Its tests replay synthetic captures built from real
protocol implementations, compare JA4 fingerprints against Wireshark's,
and run a home network in Docker containers with real daemons (dnsmasq,
avahi, Samba, lldpd, curl, quic-go). It has not yet run on a wide range
of real routers; reports are welcome.

## License

MIT
