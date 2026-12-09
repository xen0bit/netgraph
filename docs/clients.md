# Clients: one loader for every machine

`netgraph-client` is a small program you install once on each machine that
reports to a netgraph server: a router, a server, a laptop. Enrolled with the
server, it asks what to run there and runs it:

| Role | Runs | Where |
|---|---|---|
| `sensor` | `netgraph-sensor`: captures traffic | Linux (routers included: MIPS, ARMv5) |
| `agent` | `netgraph-agent`: names the program behind each connection | Linux, macOS, Windows |
| `edge` | `netgraph-edge`: the VPN listeners signed under Fleet → Edges | Linux |
| `vpn` | `veepin`: connects the machine through an edge's WireGuard listener | Linux, macOS |

The server itself can take the sensor, agent and edge roles too, without a
client: see [The server's own roles](local.md).

When the server is upgraded, its clients follow: they run the release the
server offers, and a new release that doesn't stay up is put back by itself.
The standalone binaries, with the shared ingest and agent tokens, keep working:
nothing has to move to clients.

## What the server can and can't do to a machine

Two limits, one on each side, and neither is the server's to lift:

- **Only what the release key signed.** Each release has a manifest
  (`release.json`) of every archive's name and SHA-256, signed in CI with the
  project's release key. Its public half is built into `netgraph` and
  `netgraph-client`. The server keeps releases and chooses which one its
  clients run, but every archive is checked against the signed manifest
  before it runs. A server that's been taken over can offer an old signed
  release, but can't give a machine a binary of its own. A client also refuses
  a release older than the one it runs.
- **Only the roles the machine allows.** `netgraph-client run -roles
  sensor,agent` is the machine's own list. The server may ask for fewer roles
  (Fleet → Machines), never more. This matters most for `vpn`, which changes the
  machine's routes, and for an agent's `-enforce`, which the server can't turn
  on: extra flags for a role are the machine's (`-agent-flags`), not the
  server's.

What the server sends otherwise is data: which roles, which release, and for
`vpn`, the WireGuard peer it made. Nothing in it names a command or a path.

## Adding a machine

1. On the server, run with a store of releases, and fetch the release it was
   built from:

   ```sh
   netgraph serve … -dist-dir /var/lib/netgraph/dist
   netgraph dist fetch -version v0.3.0 -dir /var/lib/netgraph/dist
   ```

   `fetch` checks the manifest's signature and every archive's SHA-256, and
   keeps only the archives clients run. For a server with no way out, `netgraph
   dist import -dir /var/lib/netgraph/dist ./v0.3.0/` takes the same files from
   a directory (`release.json`, `release.json.sig` and the archives, as the
   GitHub release has them), checked the same way.

2. Under **Fleet → Machines**, an admin adds the machine with its roles, and the
   [site](deployment.md#sites) it's at, if there's more than one. The page
   shows a one-time **onboarding link**, good for a day, the commands to use it,
   and the link as a QR code, for a phone to carry it to a machine with a browser.

3. On the machine, one command:

   ```sh
   curl -fsSL https://netgraph.example:8443/e/<token> | sudo sh       # Linux, macOS
   irm https://netgraph.example:8443/e/<token>/install.ps1 | iex      # Windows, elevated
   ```

   Opened in a browser, the link is a page with these commands and a `docker run`
   line. The installer does these steps:
   - finds the `netgraph-client` archive for the machine's platform, including
     ARM variants and MIPS byte order, in the release the server offers;
   - checks it against the SHA-256 in that release's signed manifest;
   - enrolls the machine under the name it was added as;
   - writes `/etc/netgraph/client.conf`, with the ticked roles as the machine's
     `-roles`;
   - installs and starts a service: systemd, OpenRC, OpenWrt's procd, launchd,
     or a Windows service.

   The binary goes where the client can update itself
   (`/var/lib/netgraph-client/bin`, `/usr/lib/netgraph-client` on OpenWrt,
   `/usr/local/libexec/netgraph-client`, `%ProgramData%\netgraph-client\bin`).
   Set `NETGRAPH_CLIENT_ROLES` to allow fewer roles than were ticked, and
   `NETGRAPH_CA_FILE` for a server with a private CA (`sudo env NAME=value sh`
   passes them through sudo).

   **What you're trusting.** The installer is the one thing a machine runs
   that the release key didn't sign: the server writes it. It's a fixed
   template built into `netgraph`, filled only with checked values (the
   server's URL, the token, the name, the roles), and nothing configurable
   changes it. Read it first with `curl -fsSL …/e/<token>/install.sh -o
   install.sh`. The archive's SHA-256 comes from the same server, so it guards
   against a broken download, not against the server. From its first run on,
   the client takes only what the release key signed. If you'd rather not run
   anything the server wrote, use the package or the release's archive, and
   the link:

   ```sh
   netgraph-client enroll https://netgraph.example:8443/e/<token>
   netgraph-client run -roles sensor -sensor-flags "-iface br-lan"
   ```

   `enroll` spends the token for the machine's own credential, kept in
   `-state-dir` (`/var/lib/netgraph-client` on Linux, mode 0600). `run` should
   be a service: the deb, rpm and apk packages install one
   (`netgraph-client.service`), which reads `/etc/netgraph/client.conf`:
   `NETGRAPH_CLIENT_ROLES=sensor` and `NETGRAPH_CLIENT_SENSOR_FLAGS=-iface
   br-lan`, the environment's names for `-roles` and `-sensor-flags`. The
   older form, `enroll -server URL -name NAME -token TOKEN`, still works.

   Behind a reverse proxy that terminates TLS, give `serve -public-url
   https://netgraph.example` (or trust the proxy with `-trusted-proxy`, whose
   `X-Forwarded-Proto` then counts) so the link and its installers name the
   server by the URL clients reach.

### In a container

`ghcr.io/xen0bit/netgraph-client` is the loader alone. Roles still come from
the server's signed release, so the image changes only when the loader does.
It doesn't update itself: pull a new tag instead. Given the server and the token in its environment, its
first start enrolls, and later starts use the credential kept in its volume:

```sh
NETGRAPH_SERVER=https://netgraph.example:8443 NETGRAPH_ENROLL_TOKEN=… \
NETGRAPH_CLIENT_ROLES=sensor,agent docker compose -f deploy/compose/client.yml up -d
```

`deploy/compose/client.yml` lists what each role needs from the host (its
network and PIDs, capabilities, `/dev/net/tun`), so you can drop what the roles
you allow don't use. `netgraph-client run` does the same outside a container:
with `NETGRAPH_SERVER` and `NETGRAPH_ENROLL_TOKEN` set (and
`NETGRAPH_CLIENT_NAME`, if the machine was added under another name than its
hostname), a machine that isn't enrolled enrolls first.

Clients need authentication: a server under `-no-auth` refuses to enroll any.
Behind a private CA, give `enroll` the `-ca-file`; `run` uses the one it kept.

## How a client runs

Every five minutes, and at start, the client reports what it runs and what it
allows, and the server answers with its roles and the release to run them
from. When that changes what it runs, it reports again within seconds, so
Fleet shows a role running as soon as it is. A change made on the server
reaches the client within seconds too: between polls the client holds a
request open (`GET /api/v1/client/wait`), which the server answers as soon as
something that client should run changed: its roles, its VPN, a listener, or
the client being forgotten. The answer is a doorbell and carries nothing: the
client then asks for its manifest, as it would at a poll. A server without it
leaves the client to its five-minute poll. For each role the client:

- fetches the archive for its own platform (an ARMv5 router gets the v5 build)
  from the server;
- checks it against the signed manifest;
- runs the binary.

On Linux, binaries run from memory (a sealed `memfd`): a sensor run by the
client still writes nothing to a router's flash, apart from the client's
credential. On macOS and Windows, they're kept in `-state-dir/bin` while they
run.

Each role runs as this client: it reports under the client's name, with the
client's credential, passed in the environment, never on a command line. A
sensor or an agent can't report as another machine, and forgetting the client
revokes the credential at once.

A new release replaces the old one role by role. If it exits within a minute,
the client puts the previous release back and doesn't try that one again
until it restarts. A role that stops later is restarted.

## Watching them

Each report says how every role is doing:
- the release it runs;
- when it last started;
- how many times it has restarted;
- why it last stopped, in its own last line on stderr (bounded, and kept as text).

Fleet → Machines shows this on each machine's page. A client that keeps
restarting a role shows as *Restarting*, and one with no report in fifteen
minutes (three polls) shows as *Quiet*.

With notification channels (`serve -notify-file`), the server says each of
these once, when it starts and when it ends: a client gone quiet and back, and
a role that keeps stopping (three restarts, the last within ten minutes) and
then settles. A role's words reach a channel only made inert: no markup, no
mentions.

## The client updates itself

`netgraph-client` follows the server too. When the release the server offers
is newer than the client, the client fetches its own archive from it, checked
against the signed manifest like a role's, and makes sure the new binary runs
here and says it's the version the manifest names. Only then does it replace
itself. It keeps the binary it replaced next to it (`netgraph-client.prev`) and
restarts as the new one, with the same PID under a service manager.

The new client settles once it has stayed up for a minute and the server has
answered it. Until then it isn't trusted, and the previous one is put back if:

- the new client is started more than three times without settling; or
- it runs ten minutes without an answer from the server that the previous one
  could reach.

A version that was put back isn't tried again. The record of all this is
`self-update.json` in `-state-dir`.

A client never updates itself to an older release than it is, or from a
development build. It also doesn't update itself when it's off
(`-self-update=false`, `NETGRAPH_CLIENT_SELF_UPDATE=false`) or when its binary's
directory isn't writable. The deb, rpm and apk packages turn it off, since
their package manager owns `/usr/bin`. The same goes for an image, whose tag is
what updates it.

## The VPN role

A client allowed `vpn` connects its machine through one of an edge's listeners,
the one an admin picks on its page under Fleet → Machines. Any protocol whose
listener can tell one machine from another works: the listener has
`"managed_clients": true` in its configuration (WireGuard and AmneziaWG
listeners always take them). The server makes and keeps what the protocol needs, and the client
connects as `<name>@client`:

| Protocols | The machine proves itself with | What the server keeps |
|---|---|---|
| WireGuard | its own key; the server makes a peer for its public half | the peer and its preshared key |
| Nebula | a certificate the server's Nebula CA signs for its own X25519 key, naming an address from the top of the lighthouse's network | the certificate; the Nebula CA |
| AmneziaWG | the same, with the listener's disguise (`type-*`, `pad-*`) in its profile | the peer and its preshared key |
| IKEv2, OpenVPN | a certificate the server's VPN CA signs for a key the client made | the certificate; the CA |
| AnyConnect, GlobalProtect, Fortinet, Pulse, Cisco | a random secret the server made for it | a bcrypt verifier |
| SSTP, L2TP, SoftEther | a random secret the server made for it | the secret, which the edge needs |

- **Private keys never leave the machine.** That covers the WireGuard key and
  the certificate's key, whose request is all the server sees.
- **Verifier secrets:** a secret kept as a verifier is sent once. A client that
  reports it doesn't hold it gets a new one, and the old one stops working.
- **Secrets the edge holds:** MS-CHAPv2 (SSTP, L2TP) and SoftEther's challenge
  compute the answer from the secret itself, so the edge has to hold it. The
  server keeps it, as it keeps a WireGuard preshared key: random, made for one
  machine, and deleted with it. A person's password is never kept this way.
- **Certificates last three days** and are renewed while the client polls. A
  machine forgotten, disconnected, or reporting a new key has its certificate
  revoked: the VPN CA signs a revocation list naming it, and the edge gets it
  with the bundle it's re-signed with, so it stops working at once, as every
  other credential does.
- **Verifying the edge:** the client checks it against the listener's own
  certificate, or, for L2TP and Cisco, the group key their protocols share.

MASQUE (one token shared by every client), L2TPv3 (no authentication) and SSH
(its clients choose their own tunnel address) aren't offered to managed
clients.

The connection routes only the listener's subnet, or the routes the admin
named: it's never full-tunnel unless the routes say `0.0.0.0/0`. It reconnects
when anything it connects with changes, such as a renewed certificate or a new
secret. Its sessions show under VPN → Sessions like any other, as
`<name>@client`, which an access rule may name. Disconnecting or forgetting the
client removes it from the edge.

## Releases and the release key

CI signs each release after goreleaser builds it, with `netgraph release sign`,
and attaches `release.json` and `release.json.sig` to the GitHub release. The
private key is the `NETGRAPH_RELEASE_KEY` secret and is never on a server.

- `netgraph release verify -dir DIR` checks a downloaded release.
- `netgraph release keygen -out FILE` makes a new key. To rotate keys, build
  the new public key in alongside the old one (`internal/release/key.go`)
  before any release is signed with it.

## On the server

| | |
|---|---|
| `serve -dist-dir DIR` | where releases are kept; without it, clients enroll but have nothing to run |
| `netgraph dist fetch -version V` | download and check release V |
| `netgraph dist import -dir DIR SRC` | the same, from files carried in |
| `netgraph dist list` | the releases kept |

The server offers its own version if it has it, and otherwise the newest it
keeps. Fleet → Machines says which, and which machines are on another.

### Nebula

A Nebula listener is a lighthouse with its own `ca`, `cert` and `key`. With
`"managed_clients": true` it also trusts the server's Nebula CA, and each
machine gets a certificate for its own key, named `<name>@client`, with an
address taken from the top of the lighthouse's network down: keep a person's
own hosts at the bottom. The client's routes beyond the overlay go through the
lighthouse (`unsafe-routes`), so the lighthouse's certificate must name those
networks (Nebula's unsafe networks). A machine forgotten, disconnected or
re-keyed has its certificate's fingerprint on the lighthouse's `blocklist`.
