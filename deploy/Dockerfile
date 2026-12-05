# Multi-stage build for the images, from source:
#
#   docker build -f deploy/Dockerfile --target sensor -t netgraph-sensor .
#   docker build -f deploy/Dockerfile --target server -t netgraph .
#   docker build -f deploy/Dockerfile --target full -t netgraph-full .
#   docker build -f deploy/Dockerfile --target agent -t netgraph-agent .
#   docker build -f deploy/Dockerfile --target edge -t netgraph-edge .
#   docker build -f deploy/Dockerfile --target client -t netgraph-client .
#
# Released images are built by goreleaser from its own binaries instead
# (deploy/goreleaser.Dockerfile); this file is for local use and test/lab.

# The web UI is bundled with bun.
FROM oven/bun:1.4.4-alpine AS web
WORKDIR /web
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile
COPY web/ ./
RUN bun run build

FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
COPY --from=web /web/dist web/dist
ARG VERSION=dev
ENV CGO_ENABLED=0
# The ASN table is embedded when the context has one (make asn.fetch first);
# this build does not download it, so the lab stays offline.
RUN tags=embed_web; [ -s internal/asn/ip2asn-combined.tsv.gz ] && [ -s internal/asn/ip2asn.date ] && tags=$tags,embed_asn; \
    go build -trimpath -ldflags "-s -w -X github.com/xen0bit/netgraph/internal/buildinfo.Version=${VERSION}" \
        -o /out/netgraph-sensor ./cmd/netgraph-sensor \
 && go build -trimpath -tags $tags -ldflags "-s -w -X github.com/xen0bit/netgraph/internal/buildinfo.Version=${VERSION}" \
        -o /out/netgraph ./cmd/netgraph \
 && go build -trimpath -ldflags "-s -w -X github.com/xen0bit/netgraph/internal/buildinfo.Version=${VERSION}" \
        -o /out/netgraph-agent ./cmd/netgraph-agent \
 && go build -trimpath -ldflags "-s -w -X github.com/xen0bit/netgraph/internal/buildinfo.Version=${VERSION}" \
        -o /out/netgraph-edge ./cmd/netgraph-edge \
 && go build -trimpath -ldflags "-s -w -X github.com/xen0bit/netgraph/internal/buildinfo.Version=${VERSION}" \
        -o /out/netgraph-client ./cmd/netgraph-client \
 && mkdir -p /out/data

# The sensor needs CAP_NET_RAW (cap_add: [NET_RAW]) and nothing else. It runs
# as root inside the container only so the capability applies without file
# caps; it holds no other privileges and writes nothing to disk.
FROM gcr.io/distroless/static-debian12 AS sensor
COPY --from=build /out/netgraph-sensor /usr/bin/netgraph-sensor
ENTRYPOINT ["/usr/bin/netgraph-sensor"]
CMD ["run"]

FROM gcr.io/distroless/static-debian12:nonroot AS server
COPY --from=build /out/netgraph /usr/bin/netgraph
# Owned by nonroot, so a fresh named volume mounted here is writable.
COPY --from=build --chown=65532:65532 /out/data /data
VOLUME /data
EXPOSE 8443
ENTRYPOINT ["/usr/bin/netgraph"]
CMD ["serve", "-db", "/data/netgraph.db", "-listen", ":8443"]

# The server with what the roles it runs itself exec (ip, iptables, nft,
# sysctl), for running it as a sensor, agent or edge from the web UI
# (docs/local.md). It runs as root so the capabilities it's given (cap_add)
# apply; give it only those: cap_drop: [ALL], and deploy/compose/full.yml.
FROM debian:bookworm-slim AS full
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iptables nftables procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/netgraph /usr/bin/netgraph
COPY --from=build /out/data /data
VOLUME /data
EXPOSE 8443
ENTRYPOINT ["/usr/bin/netgraph"]
CMD ["serve", "-db", "/data/netgraph.db", "-listen", ":8443"]

# The host agent reads the host's /proc, so it runs with the host's PID and
# network namespaces (pid: host, network_mode: host) and CAP_SYS_PTRACE plus
# CAP_DAC_READ_SEARCH to read other users' /proc/<pid>/fd; deploy/compose/
# agent.yml has the rest. Alpine, not distroless, for nft: -enforce=nftables
# runs it (and needs CAP_NET_ADMIN too).
FROM alpine:3.22 AS agent
RUN apk add --no-cache nftables
COPY --from=build /out/netgraph-agent /usr/bin/netgraph-agent
ENTRYPOINT ["/usr/bin/netgraph-agent"]

# The edge runs VPN listeners: it opens TUNs and, for a listener with
# "setup_nat", addresses them and installs tagged iptables rules; a listener's
# access policy is its own nftables table. So it needs CAP_NET_ADMIN,
# CAP_NET_RAW (its own capture of each TUN) and /dev/net/tun. Debian, not
# distroless, for the ip, iptables, nft and sysctl it runs.
FROM debian:bookworm-slim AS edge
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iptables nftables procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/netgraph-edge /usr/bin/netgraph-edge
ENTRYPOINT ["/usr/bin/netgraph-edge"]
CMD ["run"]

# netgraph-client: the loader, which runs whichever roles the server asks of
# this machine (sensor, agent, edge, vpn), fetched from the server's signed
# release, never baked in. Between them the roles exec ip, iptables, nft and
# sysctl, so Debian. It doesn't update itself: the image's tag is what
# updates the loader. deploy/compose/client.yml has what each role needs.
FROM debian:bookworm-slim AS client
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iptables nftables procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/netgraph-client /usr/bin/netgraph-client
ENV NETGRAPH_CLIENT_SELF_UPDATE=false
VOLUME /var/lib/netgraph-client
ENTRYPOINT ["/usr/bin/netgraph-client"]
CMD ["run"]
