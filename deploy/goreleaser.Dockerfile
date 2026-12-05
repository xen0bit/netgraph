# Used by goreleaser's dockers_v2: it stages each platform's binaries under
# $TARGETPLATFORM/, so this only copies the prebuilt binary in.
FROM gcr.io/distroless/static-debian12:nonroot AS server
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/netgraph /usr/bin/netgraph
# Owned by nonroot, so a fresh named volume mounted here is writable.
WORKDIR /data
USER 65532:65532
VOLUME /data
EXPOSE 8443
ENTRYPOINT ["/usr/bin/netgraph"]
CMD ["serve", "-db", "/data/netgraph.db", "-listen", ":8443"]

# The server with the tools its own roles exec: see deploy/Dockerfile.
FROM debian:bookworm-slim AS full
ARG TARGETPLATFORM
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iptables nftables procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY $TARGETPLATFORM/netgraph /usr/bin/netgraph
WORKDIR /data
VOLUME /data
EXPOSE 8443
ENTRYPOINT ["/usr/bin/netgraph"]
CMD ["serve", "-db", "/data/netgraph.db", "-listen", ":8443"]

FROM gcr.io/distroless/static-debian12 AS sensor
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/netgraph-sensor /usr/bin/netgraph-sensor
ENTRYPOINT ["/usr/bin/netgraph-sensor"]
CMD ["run"]

# The host agent: see deploy/Dockerfile and deploy/compose/agent.yml.
FROM alpine:3.22 AS agent
ARG TARGETPLATFORM
RUN apk add --no-cache nftables
COPY $TARGETPLATFORM/netgraph-agent /usr/bin/netgraph-agent
ENTRYPOINT ["/usr/bin/netgraph-agent"]

# The loader: see deploy/Dockerfile and deploy/compose/client.yml.
FROM debian:bookworm-slim AS client
ARG TARGETPLATFORM
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iptables nftables procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY $TARGETPLATFORM/netgraph-client /usr/bin/netgraph-client
ENV NETGRAPH_CLIENT_SELF_UPDATE=false
VOLUME /var/lib/netgraph-client
ENTRYPOINT ["/usr/bin/netgraph-client"]
CMD ["run"]
