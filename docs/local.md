# The server's own roles

A netgraph server can also be one of its own machines: it can capture its own
interfaces, name the programs behind its own connections, and run VPN
listeners, without a sidecar or an enrolled `netgraph-client`. Fleet →
Machines lists it first, marked **this server**. On its page you turn each
role on or off as you would for any machine.

Every role is off until a person turns it on, and only an admin can. Each
needs things from the machine. The page lists them for each role, ticked when
present and with the fix when not. A role whose requirements aren't met can't
be turned on, and nothing fails at startup because of it. A server in its
usual unprivileged container shows every role unavailable, with what to add.

| Role | Needs | Optional |
|---|---|---|
| Sensor | `CAP_NET_RAW`, an interface that's up | |
| Host agent | `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`, the host's PID namespace | `CAP_BPF`, `CAP_PERFMON` |
| Edge (VPN server) | `CAP_NET_ADMIN`, `CAP_NET_RAW`, `/dev/net/tun`, an ingest token | `nft` (access policies), `iptables` (`setup_nat`) |

**Docker:** use `ghcr.io/xen0bit/netgraph-full`, the server with the `ip`,
`iptables` and `nft` its edge runs (`deploy/compose/full.yml`). `cap_add` gives
a non-root user no effective capabilities, so that image runs as root. Drop
everything but what the roles you use need:

```yaml
  netgraph:
    image: ghcr.io/xen0bit/netgraph-full:latest
    cap_drop: [ALL]
    cap_add: [NET_RAW, NET_ADMIN]       # sensor; edge
    devices: ["/dev/net/tun:/dev/net/tun"] # edge
```

**systemd:** `AmbientCapabilities=CAP_NET_RAW` (and the others) in a drop-in
for `netgraph.service`.

## How it works

The roles run inside `netgraph serve`, using the same code as their own
binaries. They reach the server as a remote one does: over HTTP, through the
same routes, with the credential of the server's own client row. The
connection is an in-memory listener, not a port. So what the server's sensor
captures is ingested, attributed and shown exactly as a remote sensor's is. Its
edge is configured, signed, confirmed and kicked exactly as a remote edge is.

- The credential is minted each time the server starts and kept only as a
  hash. The previous run's stops working.
- The machine's name is `-local-name`, the hostname by default. The server
  refuses to take a name a machine was enrolled under: it then runs no roles
  itself, and says so in the log.
- `-local-roles` (default `all`: `sensor,agent,edge`) bounds what can be turned
  on, as a client's own `-roles` does; `none` turns all of this off.
- The row can't be re-enrolled or forgotten. Turn its roles off instead.

## The sensor

It captures the interfaces chosen on the machine's page, or by default the
interface holding the default route. It uses the sensor defaults (reverse DNS
on, 30-second active timeout), and the settings under Fleet → Sensors apply to
it as to any sensor. Changing its interfaces restarts it.

## The host agent

It names the programs behind this machine's connections, as `netgraph-agent`
does on Linux. It reads `/proc`, and also the kernel's connection events when
it has `CAP_BPF` and `CAP_PERFMON`, so short connections are named too. It sends
a program's name, not its arguments, unless "Command lines" is ticked. It never
touches the firewall: enforcement stays with the standalone agent's
`-enforce`. In a container it needs the host's PID namespace (`pid: host`) to
see anything but itself.

## The edge (VPN server)

Turn on the edge role, then write its listeners under Fleet → Edges. It runs
any protocol `netgraph-edge` does, all sixteen and their post-quantum variants
(`internal/edge/protocols`, which a test keeps complete): WireGuard, AmneziaWG,
IKEv2, Cisco IPsec, L2TP, L2TPv3, OpenVPN, AnyConnect, GlobalProtect, Fortinet,
Pulse, SSTP, SoftEther, MASQUE, Nebula and SSH. The
server's own machine is listed there under its name, as an enrolled machine's
edge is. Users, groups, managed clients, peers, kicks and access policies all
work as they do for a remote edge. Each version is signed with the server's
edge key, checked by its own edge before it runs, and confirmed within a minute,
or put back.

- **The edge key.** Without `-edge-key-file`, the server makes one on first
  start, `edge.key` (mode 0600) beside the database. That key also signs for
  remote edges, which no longer need a key set up by hand. A server under
  `-no-auth` makes none and runs no edge: an edge's configuration holds secrets.
- **Where it keeps state.** What the edge applied, and its credential for this
  run, live in `local/edge/` beside the database. Started again, the server runs
  what it ran until its controller signs something newer.
- **What it changes on the machine.** The same as `netgraph-edge`: TUNs, and
  for a listener with `setup_nat`, forwarding and tagged iptables rules
  NATting its subnet out of the WAN you name. A listener with an access policy
  gets its rules in the one nftables table the edge owns, `inet netgraph_edge`.
  Without `iptables` or `nft` the edge still runs, and refuses only the
  listeners that need them, saying why.

Sidecars, enrolled machines and their tokens keep working as before. Running a
role on the server doesn't change how anything else reports.
