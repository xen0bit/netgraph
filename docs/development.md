# Development

## Layout

| Path | |
|---|---|
| `cmd/netgraph-sensor` | the router agent. Must never import SQLite, d2, the TUI libraries or `vpn/`: `deps_test.go` enforces it (modernc SQLite does not build for MIPS, d2 adds ~20 MB) |
| `cmd/netgraph` | server, CLI, TUI |
| `cmd/netgraph-agent` | the optional host agent (Linux, macOS, Windows): one file of setup per platform |
| `cmd/netgraph-edge`, `internal/edge` | VPN listeners (from `vpn/`) whose sessions and tunnel traffic report to the server ([edge.md](edge.md)) |
| `cmd/netgraph-client`, `internal/clientproto` | the loader: enrolled with a server, runs the roles it's asked for, within `-roles`, from signed releases ([clients.md](clients.md)) |
| `internal/release`, `internal/dist` | release manifests, the release key and signatures; the server's store of releases (`serve -dist-dir`, `netgraph dist`) |
| `internal/agent` | the agent protocol, runner and shared socket handling; `linux`, `darwin` and `windows` scanners (their parsers build and are tested on every platform), `enforce` (nftables) |
| `internal/wire` | event schema, batch codec, shipper (spool, retry) |
| `internal/decode` | protocol parsers: DNS/mDNS/LLMNR/NBNS, DHCPv4/v6, ARP/NDP, LLDP, SSDP, HTTP, TLS ClientHello + JA4, QUIC Initial |
| `internal/flow` | the flow table and interval export |
| `internal/capture` | AF_PACKET (pure Go, TPACKET_V3), pcap/pcapng, radiotap/802.11 link types |
| `internal/sensor` | frame parsing, dispatch, DNS matching, dedupe, runners |
| `internal/archive` | the long-term archive's files: writing, reading, and erasing from them |
| `internal/conntrack` | the kernel connection table, over netlink, as flow records (`-conntrack`) |
| `internal/sources` | what runs on the server: NetFlow, IPFIX, sFlow, DNS logs, lease files |
| `internal/local` | the roles the server runs itself, on its own machine, when a person turns them on |
| `internal/dnsserver` | the optional DNS server (`serve -dns-listen`): forwards, caches, records and refuses what blocklists and DNS rules name |
| `internal/rdns` | bounded background reverse-DNS lookups at observation time |
| `internal/wifi` | 802.11/radiotap parsing, WEP/WPA/WPA2 key derivation and decryption, channel hopping |
| `internal/store` | SQLite schema, ingest and correlation, queries, retention |
| `internal/graph`, `internal/graph/d2render` | graph assembly and d2 rendering |
| `internal/api`, `internal/apiclient` | HTTP server and client (`model.Backend`) |
| `internal/model` | API types |
| `internal/tui` | the terminal UI |
| `internal/oui` | the embedded IEEE MAC registry (`make oui.update`) |
| `internal/testutil` | scripted pcap scenarios built with real implementations |
| `web/` | the browser UI: `app/` (TypeScript and Preact, `docs/ui.md`), bundled with bun into `dist/` by `make web.build` |
| `test/lab` | the Docker lab |
| `test/edge` | the edge lab: a real WireGuard client through `netgraph-edge` (`make edge.lab`) |
| `test/e2e` | end to end through the web UI: onboarding links, a listener, a VPN, a session, forgetting (`make e2e.lab`) |
| `vpn/` | veepin: sixteen VPN protocols, client and server, in pure Go, the `netgraph-edge` data plane. Its own `AGENTS.md`, `README.md` and `doc/`; Docker interop cells in `vpn/tests/interop` (`make vpn.interop`); `vpn/nm` is a separate module (the NetworkManager plugin) |
| `deploy/`, `packaging/` | Dockerfiles, compose files, systemd units, OpenWrt init |

## Building

```sh
make build         # bin/netgraph (no embedded UI), bin/netgraph-sensor and bin/netgraph-agent
make build-full    # bin/netgraph with the web UI and ASN table embedded (needs Go, bun, gzip and curl)
make web.check     # the new web UI's types and unit tests (bun)
make asn.fetch     # download the ASN table builds embed, if missing (make asn.update: again)
make cross         # compile every release target
make demo          # demo capture, database and server on 127.0.0.1:8443
```

Release builds embed two things a plain `go build` or `go install`
leaves out, each behind a build tag: the web UI (`embed_web`, from
`web/dist`) and the ASN table (`embed_asn`, from
`internal/asn/ip2asn-combined.tsv.gz`, which `make asn.fetch` downloads
and git ignores). `deploy/Dockerfile` embeds the table only when it is
already in the build context, so the lab never downloads it.

Everything is `CGO_ENABLED=0`. Before adding a dependency, check that
`make cross` still passes and that the sensor still builds for `mipsle`.
The target lists live in the Makefile, `.goreleaser.yaml` and CI's
`cross` job. Change all three together.

## Testing

```sh
make test          # unit and integration tests, -race
make test32        # packet/decoder tests as a 32-bit process (MIPS/ARMv5 paths)
make lint          # gofmt, go vet (all tag sets), golangci-lint
make fuzz          # every Fuzz target for FUZZTIME (20s)
make browser       # the web UI's journeys in a local headless Chrome, no Docker ($NETGRAPH_CHROME)
make lab           # the Docker lab (below)
make e2e.lab       # end to end through the web UI, against a release it signs (Docker, Chrome)
NETGRAPH_SCALE=1 go test -run TestScale -v ./internal/store/   # load test with timings
```

The tests replay captures built by `internal/testutil`: a scripted home
network whose ClientHellos come from `crypto/tls` and whose QUIC Initials
are sealed with the RFC 9001 keys, so the sensor, the store, the API and
the TUI are tested end to end against exact expectations.
`internal/sensor/testdata/curl-clienthello.pcap` pins JA4 against values
Wireshark 4.6 computed. `go run ./internal/testutil/genpcap out.pcap`
writes the scenario for manual use.

`internal/wifi` pins AES-CCM against RFC 3610 packet vector #1 and the WPA
PMK against the 802.11i passphrase vector, then checks CCMP/GCMP/TKIP/WEP
round-trips, fragmented-MSDU reassembly and a complete EAPOL 4-way
handshake. The GCMP KATs are the published 802.11ad/11ac vectors; the
GCMP decryptor also has a fuzz target. `make fuzz` covers the
radiotap/802.11 parsers; a panic on a malformed frame is a bug, not an
expected drop. The sensor tests split a DNS-over-TCP message across
segments (including out of order) and reassemble IPv4/IPv6 fragments before
decoding them.

### The Docker lab

`test/lab/compose.yml` is a home network with no route to the internet:
a router running dnsmasq (DHCP, DNS) with the sensor in its network
namespace, an avahi printer, a Samba NAS, an SSDP TV, lldpd, a web server
speaking TLS, HTTP/3 and HTTP behind the router, and a laptop that runs
`udhcpc`, `dig`, `curl` and a quic-go client on a script, including a
90-second connection that spans several windows.

`make lab` (`go test -tags lab ./test/lab`) builds the images, waits for
the script, and then:

- checks devices, names, fingerprints, DNS, connections and window states
  through the API;
- runs `tshark` on the lab's own capture and checks every TLS and QUIC JA4
  against netgraph's;
- replays that capture into a fresh database and checks it learns the
  same names;
- drives the web UI in headless Chrome (the map, details
  panel, every table);
- runs `deploy/compose/sidecar.yml` as written, with the lab's images.

`NETGRAPH_LAB_KEEP=1` leaves the lab running (server on
`127.0.0.1:18443`, read token `lab-read-token`). `NETGRAPH_SHOTS=dir`
keeps the browser screenshots.

### What CI runs

A pull request runs only what its change can affect. `internal/ci/affected`
reads the diff against the PR's base and the package graph. A package is
affected if a file in it changed, or if it or its tests import one that did.
From that it decides which binaries are affected, and which slow jobs have an
input the change touched:

- **Tests:** only the affected packages, on the pinned Go only.
- **Cross-builds:** only the affected binaries, on every target each ships to.
- **Labs:** `test/lab` for sensor, store, API and web changes; `test/edge` for
  the edge, the server side of it, and the interop images its clients come from.
- **Browser, agent, BPF, Docker images and the release dry run:** only when
  their own inputs changed.
- **vpn/ interop:** only the shards of the protocols a change reaches. Shared
  vpn/ code (the data plane, the client and server framework, shared crypto,
  the harness) runs every shard. A peer's fixtures (`vpn/tests/interop/<peer>/`)
  run only the shards that mount them.

A change to `go.mod`, `go.sum`, the Makefile, `.golangci.yml`, `ci.yml` or the
tool itself runs everything, as do pushes to main, the weekly schedule and
manual runs. So a mistake in the mapping can quiet a pull request, but never
main. To see what a change would run:

```sh
go run ./internal/ci/affected -base main
```

## Releasing

Tag `vX.Y.Z` and push. The release workflow runs the tests, builds every
target with goreleaser (archives, deb/rpm/apk, multi-arch images on GHCR),
signs the checksums with cosign (keyless) and attaches SBOMs. CI runs the
same pipeline as a snapshot on every pull request.

The opt-in scale fixture also has a graph benchmark, useful when changing
anomaly or graph queries:

```sh
NETGRAPH_SCALE=1 NETGRAPH_SCALE_DB=/tmp/scale.db go test -run TestScale -v ./internal/store
NETGRAPH_SCALE_DB=/tmp/scale.db go test -run '^$' -bench ScaleGraph ./internal/store
```
