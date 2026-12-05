# netgraph-edge (preview)

`netgraph-edge` runs VPN listeners whose traffic reports itself. A sensor on
a router sees a VPN as one encrypted connection to the tunnel's endpoint. The
edge is the tunnel's endpoint, so it knows two things nothing else does:

- **who** each session is: the identity the protocol's handshake proved (a
  WireGuard public key, a username, a certificate's subject), the inner
  address it was given, and where it connected from; and
- **what** it did: the edge captures the inside of each tunnel with the
  sensor's own processor, so flows, DNS lookups, SNI, ALPN and fingerprints
  are recorded as a sensor would record them.

The server attributes each flow to the session that held its client address
when the flow began, on the edge that reported both.

```
wg-client ══ WireGuard ══► netgraph-edge ──► the inside network
                            │  session: gjMMARO…= holds 10.10.10.2/32, from 198.18.1.50
                            │  flows:   10.10.10.2 → 10.78.0.30:5201  1.7 MB
                            └──────────► netgraph serve  (ingest token, like a sensor)
```

The protocols come from `vpn/`, sixteen of them, each with a client and a
server (see [`vpn/README.md`](../vpn/README.md)). Any of them can run on an
edge. In this preview **WireGuard** (and AmneziaWG), **IKEv2**,
**AnyConnect**, **GlobalProtect**, **Fortinet**, **OpenVPN**, **SSTP** and
**Ivanti (Pulse)** report sessions, so their traffic is attributed to users.
Each is tested in `make edge.lab` against its real client: wireguard-go,
strongSwan, the OpenVPN reference client, sstpc, and openconnect speaking
AnyConnect, GlobalProtect, Fortinet and Pulse. The others are captured and
stored, and the edge says once, per protocol, that they are not attributed yet.

## Running it

An edge runs either what the server signs for it (a **controlled** edge, the
way to run one), or listener files on its own disk.

It needs `CAP_NET_ADMIN` (TUN devices, addresses, iptables, nftables),
`CAP_NET_RAW` (its capture of each TUN) and `/dev/net/tun`. It appears in the
sensor list under `-name`. A controlled edge ships its events with its own
credential, which the server accepts only under that edge's name. An edge
running listener files uses the **ingest token**, as a sensor does.

### Controlled by the server

The server signs with its controller key. Without `-edge-key-file` it makes
its own on first start, `edge.key` beside the database (never under `-no-auth`).
To keep the key elsewhere, make it and point the server at it:

```sh
netgraph edge keygen -out /etc/netgraph/edge.key      # prints the public key
netgraph serve … -edge-key-file /etc/netgraph/edge.key
```

The server can also be its own edge, with no `netgraph-edge` at all: see
[The server's own roles](local.md#the-edge-vpn-server).

For each edge, an admin issues an enrollment token, good for a day, and writes its listeners:

```sh
curl -X POST -H "Authorization: Bearer $ADMIN" https://netgraph.example:8443/api/v1/edges/branch-1/enrollment
#  {"edge":"branch-1","token":"…","controller_key":"netgraph-edge-controller-key:…"}
curl -X PUT -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
    https://netgraph.example:8443/api/v1/edges/branch-1/config -d @branch-1.json
```

`branch-1.json` is `{"listeners": [...]}`, each listener as below, except that
an option that takes a file (a certificate, a key, a users file) is given as the
file's **content** under `files`, never as a path:

```json
{"name": "ssl", "protocol": "anyconnect", "setup_nat": true, "wan": "eth1",
 "options": {"port": "443", "pool": "10.12.12.0/24", "user": "carol", "password": "…"},
 "files": {"cert": "-----BEGIN CERTIFICATE-----\n…", "key": "-----BEGIN PRIVATE KEY-----\n…"}}
```

On the edge, with the controller key and the token:

```sh
netgraph-edge run -server https://netgraph.example:8443 -name branch-1 \
    -controller-key /etc/netgraph-edge/controller.pub \
    -enroll-token-file /etc/netgraph-edge/enroll.token
```

The edge spends the token for its own credential (kept in `-state-dir`,
default `/var/lib/netgraph-edge`), then fetches its configuration every 30
seconds. It applies a version only if:
- the controller's key signed it,
- it is for this edge's name,
- it is newer than what the edge runs,
- every option is one its protocol declares,
- and no file option arrives as a path.

The files it carries are written under the state directory.

Each version is **commit-confirmed**. The edge applies it, then must confirm it
with the server within a minute. If it can't (say the new listeners broke its
own route to the server), it puts the previous version back by itself and
reports that once it's back in touch. It doesn't try that version again until
a newer one is pushed. `GET /api/v1/edges` shows each edge's confirmed version
and any listener that isn't running.

Re-issuing an edge's enrollment revokes its credential: that's how a lost or
stolen box is cut off. Configurations hold listener secrets, so only an admin
reads or writes them, and none of this works under `-no-auth`.

### Listener files

Without `-controller-key`, the edge reads `-listeners`
(default `/etc/netgraph-edge/listeners`).

Each JSON file in `-listeners` is one listener. `options` are exactly the
options `veepin serve <protocol>` takes (each protocol's page in
[`vpn/doc/usage`](../vpn/doc/usage) lists them). With `setup_nat`, the edge
addresses the TUN, enables forwarding and NATs the tunnel subnet out of `wan`
with iptables rules tagged with the listener's name, and removes them when the
listener stops.

```json
{
  "name": "office",
  "protocol": "wireguard",
  "setup_nat": true,
  "wan": "eth1",
  "options": {
    "private-key": "…",
    "address": "10.10.10.1/24",
    "listen-port": "51820",
    "peer-public-key": "…",
    "peer-allowed-ips": "10.10.10.2/32"
  }
}
```

`SIGHUP` re-reads the directory (a controlled edge's own, too). A new file starts a listener, a deleted one
stops it, and a changed one restarts only that listener.
Listener files hold keys: keep the directory `0700` and its files `0600`.

## Editing listeners

Under VPN → Listeners (or an edge's page under Fleet → Edges), **Edit listeners** opens an edge's configuration as one form
per listener: its name and protocol, whether it takes managed netgraph-clients,
NAT out of a WAN, a shared port and the names it takes there, its options as
`key = value` lines, and each file option's content (typed, pasted, or loaded
from a file). Users from the server and an access policy are under "Users and
access". The form says what the protocol can do (take managed clients, take
users, share a TLS port) and offers only what applies. **Edit as JSON** shows
the same configuration as the API takes it, for anything the form doesn't
cover; fields the form doesn't know are kept. **Sign and save** signs the next
version.

A machine's own page under Fleet → Machines connects its vpn role: pick an
edge, and it lists that edge's listeners that take the machine, what the
machine would get on each, and, for a shared port, the name to reach it at.

## What a session is

A session opens when a handshake proves an identity and closes when that
identity stops holding the tunnel. Each one records `auth`: how the identity
was proved.

| Protocol | Opens | Identity | Closes |
|---|---|---|---|
| WireGuard, AmneziaWG | a handshake while none is open | the peer's public key (`public-key`) | its keys pass reject-after-time (180 s) with no rekey, timed at its last authenticated packet; or the listener stops |
| AnyConnect | CONNECT assigns an address, after the password login | the username (`password`) | the tunnel's connection ends and the address returns to the pool |
| GlobalProtect | the login assigns an address | the username (`password`) | the tunnel ends, or a login that never brought one up expires (`expired`) |
| Fortinet | the login (and second factor, if configured) is granted | the username (`password`, or `password+totp`) | the tunnel ends, or its DTLS start fails |
| OpenVPN | the push reply assigns an address, after TLS verified the client certificate | the certificate's common name, or its whole subject (`certificate`) | the control channel ends (`disconnected`), or the client is silent past ping-restart (`unreachable`, timed at its last packet) |
| SSTP | the data path opens: MS-CHAPv2 proved the password and the crypto binding tied it to the TLS session | the username (`password`) | the connection ends |
| Ivanti (Pulse) | the gateway finishes configuring the client | the username (`password`) | the connection ends |
| Cisco IPsec | phase 2 completes, after XAuth proved the user and Mode-Config gave their address | the XAuth username (`password`) | the client deletes the IKE SA; or a client silent for 150 s (asked after 30 s with R-U-THERE) is ended (`unreachable`, timed at its last authenticated packet); or the listener stops |
| L2TP/IPsec | PPP's MS-CHAPv2 proved the user and IPCP brought their address up | the username (`password`) | PPP or the L2TP tunnel ends, or the client deletes the IKE SA |
| Nebula (lighthouse) | a handshake proves a host's certificate, which chains to the lighthouse's CAs and isn't on its `blocklist` | the certificate's name (`certificate`) | the host's tunnel goes idle (`expired`), stops answering probes (`unreachable`), or the host closes it |
| SSH | the client's first packet binds the tunnel address it chose, after SSH authentication | the password's user (`password`), or the key's SHA256 fingerprint (`public-key`) with its authorized_keys comment as the name | the connection or its tunnel channel ends |
| SoftEther | the login's challenge proves the password, and the session is given an address (`10.70.0.x`; veepin's server names it in the welcome, as the segment has no DHCP) | the username (`password`) | the connection ends |
| IKEv2 | IKE_AUTH assigns an address | the EAP username (`eap-mschapv2`), or the IKE identity a certificate matched (`certificate`) or the PSK covered (`psk`) | the peer's Delete ends the IKE SA and its lease goes back to the pool; or a peer silent through the liveness checks (`dpd-delay`, `dpd-timeout`: 30 s and 150 s by default) is ended (`unreachable`, timed at its last authenticated packet); or the listener stops. An IKE SA rekey moves the session with the lease |

`auth` says how far to trust `user`. Under a PSK every client shares one key,
so `user` is whatever IKE identity a key-holder chose to send. Under
`public-key`, `certificate` and `eap-mschapv2`, the client proved `user`
individually.

Every open session closes as `shutdown` when the edge stops. A flow is
attributed only to a session on the same edge, by address and time: a flow
seen by another sensor, a flow from before the session opened or after it
closed, and a flow from an address the session did not hold are not.

## VPN users

Users can be kept once, at the server, instead of in each listener. Manage them
under **VPN → Users** in the web UI, or through the API:

```sh
curl -X PUT -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
    https://netgraph.example:8443/api/v1/vpn/users/carol -d '{"password": "…", "groups": ["remote"]}'
```

A listener takes its users from the server with `"users_from"`, which names
users and `group:NAME`:

```json
{"name": "ssl", "protocol": "anyconnect", "users_from": ["group:remote", "dave"], …}
```

An access rule may also name `group:NAME`.

When the server signs a configuration, it writes the selected users into the
listener's users file and puts each group's members into the rules, so an edge
never learns what a group is. Adding, changing, disabling or deleting a user
re-signs every edge whose configuration refers to users, and the edge picks up
the new version within half a minute.

The server keeps only a **bcrypt verifier** for each user, never a password.
That works for protocols where the client sends the password and the server
checks it: AnyConnect, GlobalProtect, Fortinet, Ivanti and Cisco. MS-CHAPv2
computes its response from the password itself, so SSTP, L2TP and IKEv2's EAP
can't take users from the server; the server refuses `users_from` on them.
Their listeners keep their own users.

### Managed clients

`"managed_clients": true` on a listener lets [netgraph-clients](clients.md#the-vpn-role)
connect through it as well as its own users. Each client gets a credential
the server makes for it:
- a verifier added to the users file;
- a secret the edge holds, for SSTP, L2TP and SoftEther;
- a certificate, for IKEv2 and OpenVPN. The listener then trusts the server's
  VPN CA (added to `client-ca` or `ca`) next to its own, and refuses what the
  CA's revocation list names (`crl` or `crl-verify`, which the server fills in:
  leave it out). IKEv2 and OpenVPN listeners need a `cert` and `key` of their
  own for this.

A WireGuard or AmneziaWG listener with no peer yet runs and accepts nobody
until the server makes its first.

Each client is the user `<name>@client`, a name no VPN user may take. The server
refuses `managed_clients` on a protocol that can't tell one machine from
another.

## WireGuard profiles

The server can make a WireGuard peer for a person's device. Use **Peers** on
Fleet → Edges, or the API:

```sh
curl -X POST -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
    https://netgraph.example:8443/api/v1/edges/branch-1/peers \
    -d '{"listener": "office", "name": "carol-laptop", "endpoint": "vpn.example.com", "routes": ["10.0.0.0/8"]}'
```

The server:
- generates the peer's keys and a preshared key,
- gives it the next free address in the listener's `address` subnet,
- signs it into the edge's configuration,
- and answers with a client config (`[Interface]` and `[Peer]`) **once**.

It keeps the public key, the address and the preshared key, which the edge
needs too. It never keeps the private key.

A session from the peer is named after it (`carol-laptop` rather than its key),
and an access rule on its listener may name it. Deleting the peer signs it out
of the configuration.

## Access policy

A listener can say what each session may reach, by the user its handshake
proved. Add `access` to the listener in its configuration:

```json
"access": {
  "default": "deny",
  "rules": [
    {"action": "allow", "users": ["carol"], "to": ["10.78.0.30/32"], "ports": ["tcp/443", "icmp"]},
    {"action": "deny",  "users": ["*"],     "to": ["10.78.0.20/32"]},
    {"action": "allow", "users": ["*"],     "to": ["10.78.0.0/24"], "ports": ["udp/53"]}
  ]
}
```

Rules apply in order, the first match decides, and `default` decides the rest.
`users` are matched exactly as the protocol proved them (the `user` a session
shows: a username, a certificate's name, a WireGuard key), and `"*"` is every
session on the listener. `to` holds prefixes. `ports` holds `tcp/N`, `udp/N`,
`tcp/N-M` and `icmp`; leave it empty to match anything.

The edge enforces the policy in one nftables table it owns, `inet netgraph_edge`:
- Each listener gets a chain for the traffic its TUN forwards.
- Each rule matches source addresses from a set. The set holds the addresses of
  the sessions open now whose user the rule names: an address joins when its
  session opens and leaves when it closes.
- An address nobody proved holding gets `default`. That includes a session that
  has ended, and every client of a protocol that doesn't report sessions yet.
- The table is built only from parsed values, replaced whole, and removed when
  the edge stops.

What the policy doesn't cover:
- Traffic to the edge itself.
- Connections that were already established when a rule changed: they keep
  going, and only new ones meet the new rule.

## One port for several TLS listeners

AnyConnect, GlobalProtect, Fortinet, Pulse, SSTP and SoftEther listeners can
share a port, say 443, as well as serving their own:

```json
{"name": "ssl", "protocol": "anyconnect", "options": {"port": "8443"},
 "share": {"port": 443, "names": ["vpn.example.com"], "default": true}},
{"name": "sstp", "protocol": "sstp", "options": {"port": "4443"},
 "share": {"port": 443, "names": ["sstp.example.com"]}}
```

The edge binds the shared port and reads each connection's TLS ClientHello,
and nothing past it, for the name the client asks for (SNI). It hands the
connection, bytes and all, to the listener sharing that name, or to the port's
`default` if it asks for none of them; with no default, it closes it. The
listener terminates TLS with its own certificate and sees the client's own
address. Its own port still serves, and still carries its UDP companion (DTLS),
so give each listener its own `port`; nothing else may bind a shared one.

Clients choose a listener by host name, so each name must resolve to the edge
and be on that listener's certificate. A GlobalProtect portal names its gateway
without a port, which is 443: share 443 and the gateway is reachable.

## Disconnecting someone

An admin opens an open session under VPN and presses **Disconnect**
(`POST /api/v1/vpn/sessions/{id}/disconnect`). The server queues a kick for the
edge, which fetches it within five seconds, signed with the controller's key
like a bundle but under a domain of its own, for that edge, and good for five
minutes. It names the session by the edge's run and number for it and when it
opened, so it can't end a later session that took the same number. The edge
ends it the protocol's way: it closes the connection, deletes the IKE or ISAKMP
SA, reaps the OpenVPN client, or drops the WireGuard peer's keys. The session
then closes with reason `kicked`.

A kick changes no configuration. A client whose credential still stands can
connect again; to keep it out, disable the user or forget the machine.

## Reading it

- `GET /api/v1/vpn/sessions?from=&to=` lists the sessions that overlap the
  window, with the flows and bytes attributed to each (see
  [api.md](api.md)).
- `flows.vpn_session` and `connections.vpn_session` hold the attribution in
  the database.

Sessions follow the raw records for retention, and `db purge` removes them.
`db forget` works by MAC, and a VPN user has none, so it cannot find them yet.

## Not yet

This is the first slice of the edge (see AGENTS.md, "vpn/ and the edge"):

- Sessions for MASQUE (one token shared by every client) and L2TPv3 (no
  authentication): neither proves who is there.
- Sharing a port by anything but the name a client asks for: two TLS
  listeners on one name, or a client that sends none, need ports of their own.
- QR codes for anything but a WireGuard profile and a client's onboarding link.
