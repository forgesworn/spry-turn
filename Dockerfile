# syntax=docker/dockerfile:1
# Base images are pinned by digest; update the tag and digest together.
FROM rust:1.100.0-slim-trixie@sha256:6f14b2b4b278ec0d50aa1d69541c304ce0f95e0f6268487aa9924af1c2e9aebe AS build
WORKDIR /src
COPY . .
RUN cargo build --locked --release --workspace --features tls --bins

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 spry \
    && useradd --uid 10001 --gid spry --home-dir /data --no-create-home spry \
    && install -d -o spry -g spry -m 0700 /data /data/tls
COPY --from=build /src/target/release/spry-turn /usr/local/bin/spry-turn
COPY --from=build /src/target/release/spry-node /usr/local/bin/spry-node
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY LICENSE NOTICE THIRD_PARTY_LICENSES.txt /usr/share/doc/spry-turn/
LABEL org.opencontainers.image.licenses=MIT \
      org.opencontainers.image.source=https://github.com/forgesworn/spry-turn \
      org.opencontainers.image.description="Standalone owner-operated Spry pairing and STUN/TURN service"
ENV SPRY_RELAY_BINARY=/usr/local/bin/spry-turn \
    SPRY_STATE_FILE=/data/pairings.json
USER spry
WORKDIR /data
# The pairing service answers HTTP on loopback only (port 3744) unless
# SPRY_HTTP_BIND and SPRY_HTTP_TRUSTED_PROXIES are set, so it is not listed
# here; publish it deliberately. See docs/standalone.md.
EXPOSE 3478/tcp 3478/udp 5349/tcp
EXPOSE 49160-49191/udp
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh", "/usr/local/bin/spry-node"]
