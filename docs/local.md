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

**Docker:** `cap_add` gives a non-root user no effective capabilities. To give
the server any, run it as root with everything else dropped, as the sensor's
image does:

```yaml
  netgraph:
    image: ghcr.io/xen0bit/netgraph:latest
    user: "0:0"
    cap_drop: [ALL]
    cap_add: [NET_RAW]   # the sensor; add NET_ADMIN and devices: [/dev/net/tun] for an edge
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

Sidecars, enrolled machines and their tokens keep working as before. Running a
role on the server doesn't change how anything else reports.
