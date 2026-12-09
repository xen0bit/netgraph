# AGENTS.md — working on netgraph

Read `docs/development.md` for the layout, builds and tests, and
`docs/concepts.md` for what the data means. The rules below are the ones
that are easy to break.

## Invariants

- **The sensor stays small and portable.** `cmd/netgraph-sensor` must not
  import SQLite, d2, the TUI libraries, `gopacket/layers` or anything under
  `vpn/`; `cmd/netgraph-sensor/deps_test.go` checks all of them. It must build
  for every target in `SENSOR_TARGETS` (MIPS softfloat, ARMv5 included):
  run `make cross`.
- **Everything is `CGO_ENABLED=0`.** The target lists live in the
  Makefile, `.goreleaser.yaml` and the CI `cross` job. Change all three
  together. The one exception is the NetworkManager editor plugin in `vpn/nm`
  (its own Go module, with a GTK `.so` in C); its D-Bus service is still CGO-free.
- **Windows are half-open `[from, to)`.** A connection belongs to a
  window if a record overlaps it. Bytes straddling an edge are prorated;
  states are `carried` (opened before `from`), `opened`, plus `closed`.
  DNS answers are valid for `[ts, ts+ttl]`.
- **Flow records span at most `store.MaxRecordSpan`** (10 min; ingest
  splits longer ones). Window queries over `flows` depend on it to bound
  `t_end` on both sides (`flowsWindow`). Queries over `connections` read
  totals and prorate only edge-crossing connections (`connBytes`).
- **Replays are deterministic.** The flow table walks its LRU list, never
  a map, and DNS timeouts are sorted: replaying a capture twice gives
  identical events (`TestReplayDeterministic`). Active lookups — reverse
  DNS, channel hopping — are live-capture only.
- **Other sources run on the server** (`internal/sources`): decoders bound what they read
  and have `Fuzz*` targets, as the sensor's do, and UDP exports need an allow-list. Conntrack is the exception, since only the router's
  kernel knows it: `internal/conntrack` runs in the sensor, off by default.
- **The host agent is not the sensor.** `cmd/netgraph-agent` is optional (Linux, macOS, Windows);
  nothing else depends on it. It sends a program's name, not its arguments, unless `-cmdlines`,
  and runs nothing the server names. Each platform's parsers build everywhere, have `Fuzz*`
  targets, and are tested on Linux CI. A program is matched to a sensor's connection by
  protocol, both addresses and ports, while it was open: never guessed from a name or a time alone.
  An ICMP echo's identifier is its port (the sensor records it as the pinger's), and an unbound
  socket's source address is the one the agent's routing table gives. Its optional BPF programs
  (`internal/agent/linux/bpf`, `-events=bpf`) only read, report only the agent's own network
  namespace, read no payload past a UDP or ICMP header, and are rebuilt with `make bpf` and
  checked in: the agent builds without clang. A process named by an event is read from `/proc`
  only if its start time matches the kernel's.
- **The server runs a role itself only when a person turns it on** (`internal/local`,
  `docs/local.md`). Its own machine is a client row marked `local`, with a credential minted
  each run and kept as a hash. Its roles run the roles' own code in-process and reach the
  server only over HTTP, through an in-memory listener, with that credential, so ingest,
  attribution and an edge's signing take the one path a remote role takes. Every role is off by
  default, only an admin turns one on, `-local-roles` bounds them, and one whose requirements
  the probe can't find can't be turned on: the probe's hints are fixed text. The row can't be
  enrolled or forgotten, and never takes a name a machine was enrolled under.
- **The sensor persists nothing.** It writes no file: no database, spool,
  cache or keyring on disk. Its only inputs from disk are the token and CA
  files it is pointed at. (The kernel's connection table comes over netlink.)
  Run by `netgraph-client` on Linux, it runs from a sealed memfd, and the
  client's credential is the one file.
- **The server can't do much to a sensor.** `wire.SensorConfig` is a short list of bounded
  settings, held in memory only: nothing in it may run anything, name a path, or change where
  data goes. To a standalone sensor or agent, upgrades are prompted, never performed.
- **The server chooses what a client runs, but can't author it** (`cmd/netgraph-client`,
  `internal/release`, `internal/dist`). A client runs only binaries from a release whose
  manifest the release key signed, each checked against the manifest's SHA-256 before it runs,
  and never a release older than it runs. The key's public half is built in
  (`internal/release/key.go`), and its private half is CI's secret, never on a server. A client
  runs only the roles its machine allows (`-roles`): the server may ask for fewer, never more,
  and sends data (roles, a release, a VPN peer), never a command, a path or a role's flags. Its
  doorbell (`/api/v1/client/wait`) carries no data: it only makes the client ask for its manifest now. A
  new release that exits within a minute is put back by itself. The client updates itself the
  same way (`selfupdate.go`): only to a newer signed release, after the new binary runs here and
  names the manifest's version, keeping `<binary>.prev` and `self-update.json` until it settles
  and putting the previous one back if it doesn't. Each role reports with the
  client's own credential, under its own name only. Forgetting the client revokes it, and the
  client imports nothing of the server's or of `vpn/` (`cmd/netgraph-client/deps_test.go`).
  **One exception, deliberately:** an onboarding link (`/e/<token>`, `internal/api/onboard.go`)
  serves an installer the server wrote, piped to `sh` or `iex`. It stays a fixed template
  embedded in the binary, filled only with values checked against a safe alphabet; nothing a
  person configures may change it, and it serves no binary but the client archive the release
  key signed (checked against the manifest's SHA-256). Everything after it is signed again.
- **Wi-Fi keys are configured on the server; decryption happens on the
  sensor, in pure Go.** `netgraph serve -wifi-key-file` holds the
  passphrases, derives PMKs (`internal/wifi`), and serves only PMKs and WEP
  keys on `GET /api/v1/wifi/keys` — with the ingest token, never under
  `-no-auth`. The sensor keeps them in memory and derives PTKs there. Keys
  flow one way: no key leaves the sensor (not the PMK, PTK, GTK or a
  MIC), and `wifi` events never carry one. What a sensor does send, for a
  restarted or additional sensor to re-derive keys from its own PMK: a
  `wifi_key` event's handshake **nonces** (ANonce/SNonce, broadcast in the
  clear), stored in `wifi_handshakes`; and a `wifi_gtk` event's group key
  **as the AP sent it, still wrapped with the client's KEK**, plus that
  handshake's nonces, stored in `wifi_group_keys`. Never ship an unwrapped
  GTK. The key file is never copied into the database.
  WPA3/SAE, OWE and 802.1X need a supplied PMK, and nothing installs unless the
  handshake's MIC proves it; never fake a handshake result.
- **Decoders are pure functions over bytes from the network**, which is
  attacker-controlled: bound every length, never loop on input, and give
  each a `Fuzz*` target. The processor also recovers from panics, but a
  panic is still a bug.
- **The web UI renders text only through JSX** (`web/app`, `docs/ui.md`). Hostnames, user
  agents and UPnP strings come from the LAN: no raw-HTML sink, native dialog, inline style
  (the CSP refuses them) or eval, and storage only through `core/storage.ts`
  (`web/rules_test.go`). The map's canvas text is not markup; its DOM parts use `textContent`.
- **The map keeps its places** (`web/app/map/`). A node with a known
  position never moves unless a person moves it or asks to re-arrange: new
  nodes give way. Don't add a layout step that shifts what is already placed.
- **The DNS server answers only who it may, and refuses only what's named.** `internal/dnsserver`
  runs only with `serve -dns-listen` or when an admin turns it on (`cmd/netgraph/dnsmanage.go`); it answers clients in `-dns-allow` (default the private
  ranges, never the internet: others get a rate-limited REFUSED), refuses only names an enabled
  blocklist or a person's DNS rule matched (no default blocking), and never touches a firewall.
  Requests are bytes off the network: bound them and keep `FuzzHandle` passing. Upstream URLs
  are read from a file or the environment, or set by an admin in the web UI (`server_settings`,
  write-only: no route returns one), and shown and logged by scheme and host only. `-dns-listen`,
  when set, configures it entirely; otherwise it's off until an admin turns it on.
- **netgraph never touches a firewall** — with two opt-in exceptions. `internal/policy` only reads and writes text.
  The optional host agent (`netgraph-agent -enforce=nftables -apply`) may change its own host's
  firewall, and only in one table it owns and replaces whole: it drops only what an explicit,
  host-wide deny rule matched (never a default, never a rule for one program, never the server's
  address), dry-runs unless `-apply`, and removes its table on exit. An export
  is built from what's parsed or reduced to a safe alphabet, so a hostname can't add a rule, and
  anything it can't express is commented out and warned about: a dropped deny is a hole.
  The second is the edge, `netgraph-edge` or the server's own edge role (`internal/local`, the same
  code), whose listeners with `"setup_nat"` address their TUN, enable
  forwarding and NAT the tunnel subnet out of the named WAN, with iptables rules tagged with the
  listener's name and removed when it stops (`vpn/internal/hostnet`, through the supervisor); and
  whose listeners with an `access` policy are enforced in one nftables table it owns, `inet
  netgraph_edge`, replaced whole (`internal/edge/access.go`). That table filters only what a
  listener's TUN forwards, from rule sets holding the addresses of open sessions whose proved user a
  rule names; it is built only from parsed prefixes, port numbers and interface names, and removed
  when no listener has a policy and when the edge stops. The edge installs nothing else: a policy
  can't name a chain, a table or a command.
- **The archive follows erasure.** `internal/archive` holds what retention would delete, and
  `db forget` and `db purge` rewrite it, finding it from the database (`archive_location`). Retention
  only deletes what's safely in a file. Its rows carry no database ids, as those rows will be gone:
  a row's site goes in as its name, and only outside the default.
- **Every table has an erasure decision** in `tableErasure`
  (`internal/store/erasure_tables_test.go`): a new one fails that test until
  it's added to `db forget`, `db purge` and the disk guard as it needs.
- **Secrets stay out of what's logged.** Channel and broker URLs hold tokens: `Name()`
  and errors never repeat one (an http client's error quotes its URL), and they're
  read from files or the environment, not flags. Text off the network stays inert in
  a chat message or an email header.
- **AI gets read-only tools.** `internal/tools.Backend` has no method that writes, so
  neither MCP nor the LLM mode can change anything; keep it that way. A model's
  statement with no real tool call behind it is dropped (`llm.finish`). LLM use is off
  unless configured, and asked for per question, and a model off the network warns first.
- **Every route but ingest, the host agent's, an edge's and a client's own goes through `Server.require`** (the
  agent's use `requireAgent` and their own token, off when it's unset, or a client's credential with
  the agent role; an edge's check its own credential, `edgeAuth`, and a client's `clientAuth`, and
  neither runs under `-no-auth`) with the least role it
  needs: reads are `RoleViewer`, changes `RoleOperator`. Until an operator or admin token
  exists, the read token does everything, so upgrading never changes who can do what. A
  proxy's user header counts only from `-trusted-proxy` addresses, and cookie-borne
  changes must pass `sameOrigin`.
- **d2 keys are always quoted** (`graph.quote`): an unquoted
  `example.com` or address is parsed as nested containers.
- **A device's type is a judgement.** `internal/classify` is a pure function over
  strings a device chose to send: bound what it reads, keep `FuzzClassify` passing,
  and return the reasons with the verdict. A person's answer beats it. Suggestions,
  such as linking a private MAC to a known device, change nothing until answered.
- **Sites keep their address spaces apart** (`docs/concepts.md#sites`). Outside the default
  site, a key for what's unique only within a network (a private, link-local or CGNAT address; a
  locally administered MAC) is `<base>@<site id>` (`model.ScopedKey`); at the default site, and
  for public addresses, names and vendors' MACs, keys never change. The rows' address columns hold
  the same key, so never compare one with a bare address: parse it (`model.ParseIPKey`). A row's
  site is the one its sensor was at when it was ingested: reassigning never rewrites history. Only
  a person places a reporter at a site; its `-site` is a suggestion and never creates one.
- **A second copy is hidden only on a link a person made** (`internal/store/links.go`,
  `docs/concepts.md#links`). Two records are one connection only between linked sensors, with
  the same protocol and ends and first seen within `linkSkew`; the copy kept is fixed by
  `linkRank` (it saw the client's MAC, then it's at the client's site, then the lower sensor id),
  never by which arrived first. A copy that isn't kept leaves nothing behind but its names, added
  to the kept one; one it displaces is taken out whole, minutes included.
- **Correlation is by evidence.** Devices are found by the MAC that sent
  the packets. mDNS records go to the device holding their address, not
  the sender. DNS names prefer the lookup the connection's own SNI/Host
  names. Keep it that way: the lab caught each of these going wrong.

## vpn/ and the edge

`vpn/` is veepin, merged with its history: sixteen VPN protocols, client and
server. `vpn/AGENTS.md` holds the protocol rules (both roles, interop against a
real peer, parsers return subslices, a peer's address moves only on an
authenticated packet) and applies inside `vpn/`. It imports only the standard
library and `golang.org/x/{crypto,net,sys}` (`vpn/deps_test.go`). Outside
`vpn/`, it's reached through `internal/edge` (its production protocols through
`internal/edge/protocols`), by `cmd/netgraph-edge` and by the server, whose own
edge role (`internal/local`) runs the same code. Neither links `vpn/toy`
(`cmd/netgraph-edge/deps_test.go`, `cmd/netgraph/deps_test.go`). The sensor and
the client never link `vpn/`.

**`netgraph-edge` attributes by evidence, as the store does.** A server
reports a session (`client.SessionReporter`) only once its handshake has proved
an identity, under that identity, with the inner prefixes it holds. The store
attributes a flow to a session only on the edge that reported it, by address and
time (`[start, end)`, at the flow interval's start). It never guesses from a
name, and never attributes across sensors. A protocol that doesn't report sessions is
captured but not attributed, and the edge says so once.

**An edge with a controller runs only what its controller signed for it**
(`internal/edgeconf`, `internal/edge/controller.go`). The server signs each
version with its Ed25519 key (`serve -edge-key-file`, or `edge.key` it makes
beside the database, never under `-no-auth`); the server's own edge checks it
the same way; the edge verifies it
against the controller key it was given (`-controller-key`), for its own name,
newer than what it runs, before it parses or writes anything. A bundle names
listeners and nothing else: no commands, and no paths. The one other thing the
controller signs for an edge is a kick (`edgeconf.Kick`): end one open session, named by
the edge's run, its number for it and when it opened, under a signing domain of its own,
for that edge, expiring in minutes. A listener's `share` puts it on a port the edge binds
and demultiplexes by the ClientHello's server name (`internal/edge/share.go`, bounded,
`FuzzReadClientHello`) without terminating TLS: each listener keeps its own certificate
and sees the client's address. A kick changes no configuration and runs nothing; the
protocol ends the session, and every veepin server registers how
(`SetSessionEnder`, `vpn/kick_test.go`). A protocol option that
takes a file arrives as the file's content, and the edge refuses one sent as a
path (`CheckOptions`, against each protocol's declared options). Each version is
commit-confirmed: an edge that can't confirm it with the controller within a
minute puts the previous one back by itself, and doesn't try that version
again. An edge proves itself with its own credential, got once for a one-time
enrollment token; re-enrolling revokes it. Configurations hold listener secrets:
only an admin reads or writes them, the store keeps credentials as hashes, and
none of it is archived or logged. An edge without `-controller-key` still reads
listener files from its own disk.

**VPN users are kept as verifiers, and groups never reach an edge.** The
server stores a bcrypt verifier per user, never a password, so only protocols
that check a password the client sends can take users from it (`users_from`);
it refuses MS-CHAPv2 ones. It expands `users_from` and `group:NAME` into the
bundle when it signs, and re-signs every edge that refers to users when one
changes. No route returns a verifier. **Managed clients** (`internal/api/clientvpn.go`): a listener marked
`managed_clients` takes netgraph-clients as `<name>@client`, each with a credential made for that
machine: a verifier for a secret sent once, a certificate the server's VPN CA signs for the
client's own key (72 h, and revoked on the CA's signed list when the machine is forgotten,
disconnected or re-keyed: the list changes only when what it names does), a Nebula certificate the
server's Nebula CA signs (`internal/nebulacert`, byte-exact with nebula-cert's; revoked by fingerprint
on the lighthouse's blocklist), or a WireGuard or AmneziaWG peer. MS-CHAPv2
and SoftEther listeners need the secret itself, so the server keeps that one, random and for one
machine, as it keeps a preshared key; never a person's password. Signing runs inside the edge's
write and only reads, so the CA and its list are made before it (`ensureVPNCA`, `ensureVPNCRL`).

**Nothing past TLS and a protocol's own handshake is reachable before
authentication.** A TLS protocol answers only its login (and the static pages a stock
client needs to reach it), and holds no address or session until the login succeeds:
`TestNothingPastTheLoginWithoutAuthenticating` (anyconnect, gp, fortinet),
`TestServerDropsIPBeforeAuthentication` (sstp), and pulse and softether allocate only after
their own auth. Every password check goes through `userdb.Check`, which spends a bcrypt
verification on an unknown user too, so a refusal doesn't say which names exist. AI stays
read-only over all of it.

## Checks before a commit

```sh
gofmt -l .        # must print nothing
make lint test    # vet (default, lab and browser tags), golangci-lint, tests with -race
make test32       # when touching decoders or packet paths (32-bit/softfloat)
make fuzz         # when touching a decoder (slow: FUZZTIME, 20s by default)
make cross        # when touching dependencies or the sensor
make browser      # when touching the web UI
make web.check    # when touching the web UI (bun: types and unit tests; make lint runs it)
make lab          # when touching capture, decoding, ingest, queries or the web UI
make vpn.interop VPN_RUN='<cells>'  # when touching vpn/ protocols (Docker)
make edge.lab     # when touching the edge, vpn/ sessions or their ingest (Docker)
make e2e.lab      # when touching onboarding, netgraph-client, or the Fleet UI (Docker, Chrome)
```

`make test` also runs `go test ./vpn/...` a second time without `-race`, for
vpn/'s allocation guards. `make fuzz` covers vpn/'s ~75 targets too: use
`FUZZPKGS=./internal/...` or `./vpn/...` to fuzz only what you touched.
