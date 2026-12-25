# Getting started

This guide runs a local standalone server. It does not expose a public
relay or require a hosted service. See [operations](operations.md) before
configuring an independently operated instance.

## Obtain the source

The source is public and MIT-licensed. Clone it without a GitHub account:

```sh
git clone https://github.com/forgesworn/spry-turn.git
cd spry-turn
```

Source is the portable installation path. Cargo and npm publication are
disabled. The public v0.5.9 GitHub prerelease carries both executables
(`spry-turn` and `spry-node`) for macOS arm64, Windows x64 (unsigned) and
Linux x64 and arm64, the Android library, the exact source,
`release-manifest.json` and `SHA256SUMS`; see
[the release artefacts](embedding.md#what-is-in-a-release). Fetch and verify
it in an empty directory:

```sh
gh release download v0.5.9 --repo forgesworn/spry-turn
shasum -a 256 -c SHA256SUMS
```

Every artefact from v0.4.3 onwards also carries a build provenance
attestation; check one with
`gh attestation verify <file> --repo forgesworn/spry-turn`. Releases up to
v0.4.2 have checksums only.

[Download v0.5.9](https://github.com/forgesworn/spry-turn/releases/tag/v0.5.9).
WASM is a source build.
The older [v0.5.8](https://github.com/forgesworn/spry-turn/releases/tag/v0.5.8),
[v0.5.7](https://github.com/forgesworn/spry-turn/releases/tag/v0.5.7),
[v0.5.6](https://github.com/forgesworn/spry-turn/releases/tag/v0.5.6),
[v0.5.5](https://github.com/forgesworn/spry-turn/releases/tag/v0.5.5),
[v0.5.4](https://github.com/forgesworn/spry-turn/releases/tag/v0.5.4),
[v0.5.3](https://github.com/forgesworn/spry-turn/releases/tag/v0.5.3),
[v0.5.2](https://github.com/forgesworn/spry-turn/releases/tag/v0.5.2),
[v0.5.1](https://github.com/forgesworn/spry-turn/releases/tag/v0.5.1),
[v0.5.0](https://github.com/forgesworn/spry-turn/releases/tag/v0.5.0),
[v0.4.5](https://github.com/forgesworn/spry-turn/releases/tag/v0.4.5),
[v0.4.4](https://github.com/forgesworn/spry-turn/releases/tag/v0.4.4),
[v0.4.3](https://github.com/forgesworn/spry-turn/releases/tag/v0.4.3),
[v0.4.2](https://github.com/forgesworn/spry-turn/releases/tag/v0.4.2),
[v0.4.1](https://github.com/forgesworn/spry-turn/releases/tag/v0.4.1),
[v0.4.0](https://github.com/forgesworn/spry-turn/releases/tag/v0.4.0)
(the first workflow-built release),
[v0.3.0](https://github.com/forgesworn/spry-turn/releases/tag/v0.3.0)
(macOS ARM64 `spry-turn` only) and
[v0.2.1](https://github.com/forgesworn/spry-turn/releases/tag/v0.2.1) (macOS/Linux
ARM64 and WASM) releases retain their original archives; those do not contain
the newer options. Existing archives and tags retain their original bytes.
A release does not establish production or physical-device acceptance.

Rust 1.87 or newer is declared; Rust 1.94.1 and 1.96 were used for the
initial verification and native M4 measurements. Current CI uses the version
pinned in `rust-toolchain.toml` on Linux and macOS. Python 3, Node 24,
OpenSSL and Chromium are test tools, not server runtime dependencies.

## Build and start

```sh
cargo build --locked --release
export SPRY_TURN_SECRET="$(openssl rand -hex 32)"
./target/release/spry-turn serve
```

The process binds UDP and TCP at `127.0.0.1:3478`. Keep this terminal running;
stop it with Ctrl-C. The secret must contain at least 32 bytes. This example
generates a fresh one; a real operator must store and supply their chosen
secret consistently across restarts and credential generation.

The server blocks loopback peers by default, even when its listener is
local. The following explicit local-test mode allows two local ICE clients
to send traffic through it:

```sh
./target/release/spry-turn serve --allow-loopback-peers
```

Stop the first server before starting the second command on the same port.
Loopback-peer testing is restricted to a loopback-only listener and is
unnecessary for normal public-address peers.

## Generate client credentials

Use the same secret in a separate shell or generate the credential before
starting the server:

```sh
./target/release/spry-turn credential --ttl 3600 --label client
```

The command emits JSON with `username` and `credential`. TTL is 1–86,400
seconds. Labels are 1–64 ASCII letters, digits, hyphens or underscores.
Use an opaque transport label rather than a room name or identity.

Give the client that short-lived pair through an operator-controlled
channel. The client must never receive `SPRY_TURN_SECRET`. Credential output
is sensitive; do not paste it into an issue, log or committed fixture.
See [integration](integration.md) for ICE configuration.

## Optional TLS

```sh
cargo build --locked --release --features tls
./target/release/spry-turn serve --tls-listen 127.0.0.1:5349 \
  --tls-cert certificate.pem --tls-key private-key.pem
```

Provide your own PEM files and client-trusted certificate. The TLS listener
is additional to the UDP/TCP listener. The server does not renew
certificates. It reads the files again when a renewal replaces them, so no
restart is needed: see [the operator guide](operations.md#peer-policy-and-tls).

## Check the installation

```sh
./target/release/spry-turn --version
./target/release/spry-turn --help
python3 tests/interop.py --tls
```

The socket suite starts its own loopback server instances, generated secret
and temporary TLS fixtures, then removes them. Build with `--features tls`
before using `--tls`. Browser and WASM validation commands are in
[contributing](../CONTRIBUTING.md).

If allocation succeeds but media does not arrive, check peer policy, UDP
relay reachability and credentials before changing client transports.
The [operations guide](operations.md) explains the current firewall and
relay-port limitations.
