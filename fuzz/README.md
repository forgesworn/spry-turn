# Coverage-guided qualification

This development-only crate uses libFuzzer with AddressSanitizer. The release
server and WASM module do not depend on it. There are seven targets:

| Target | What it exercises |
|---|---|
| `wire` | Borrowed STUN attributes, integrity verification, malformed ChannelData and stream lengths, address codecs, credentials and stateless nonces. |
| `portmap` | PCP and NAT-PMP gateway replies, SSDP search replies, UPnP device descriptions and SOAP bodies, the bounded XML and URL parsers, the saved mapping record and platform routing tables. |
| `link` | Nostr events, public adverts, peer and standard cards, pairing links and NIP-44 payloads. |
| `policy` | The peer address policy for any address, option and set of live relay ports, compared with a separate table of special-purpose ranges. |
| `relay` | Authenticated Allocate, Refresh, CreatePermission and ChannelBind, Send indications, ChannelData, peer replies, lease expiry and failing credentials, in any order four clients could send them. |
| `stream` | TCP stream framing for a client without credentials: STUN messages and ChannelData cut at any byte, compared with a reference reading of the same stream. |
| `access` | Pairing, grants, device registration, vouching, credentials and signed request proofs in the access authority, as its HTTP host calls it. |

Structured round trips keep valid-message branches reachable alongside
malformed input mutation. `link` and `access` sign their own events with
generated keys, and `relay` signs requests with generated credentials, so the
rules behind a signature check are reached.

The first three targets and `policy` are pure functions of their input. The
other three hold state and check what must stay true after every step:

- `relay` drives the relay's own request handler through entry points in
  `src/turn/fuzzing.rs`, which exist only in a cargo-fuzz build. After each
  operation the relay's quota and port bookkeeping must agree with its
  allocations, every stored peer must be one the policy admits, and a payload
  may reach a peer or a client only when a permission covers it and only at
  the address it was sent to. Replies and payloads travel over real loopback
  sockets the target owns. Peers come from a fixed list of those sockets, live
  relay addresses and addresses the policy refuses, so nothing leaves the host.
- `stream` uses only the public API over one loopback TCP connection. The
  relay must answer exactly the requests a plain reading of the stream finds,
  in order, however the stream is cut, and close the connection exactly when
  that reading meets a frame no client may send.
- `access` replays the values only a running authority knows (pairing codes,
  pairing ids and grant tokens) into later requests. Owner-only paths must
  answer the owner alone, a credential must be the one the relay accepts and
  must not outlive its limits, and a request proof must be accepted once.

Run from the repository root with cargo-fuzz and a compatible nightly installed:

```sh
python3 tests/fuzz.py --toolchain nightly --seconds 300 --seed 7411
python3 tests/fuzz.py --toolchain nightly --target relay --seconds 300
```

For campaigns of many minutes add `--rss-limit-mb 2048`: the fuzzer process
itself grows with its corpus and the sanitiser's quarantine, and a 20-minute
`portmap` run reached the default 768 MB with no input at fault (the reported
input replayed alone in 38 MB).

`--target` defaults to `wire`. Each target keeps its own corpus, log and
artefact directory and records the hashes of the sources it covers.

The wrapper explicitly reuses this checkout's `target/`; do not set a new
`CARGO_TARGET_DIR`. It checks the isolated `fuzz/Cargo.lock`, seeds generated
fixtures, bounds execution and memory, and writes `.local/fuzz/receipt.json`.
Coverage, features, executed inputs and crash counts come from the actual
libFuzzer run. The detailed log, evolved corpus and any failure artefacts stay
under ignored `.local/fuzz/`. Preserve crash inputs for investigation; remove
task-owned generated data after recorded successful runs.

CI runs every target for 30 seconds on each change, and the `fuzz` workflow
runs each for ten minutes weekly, taking its seed from the run number. A
fuzzer's log can quote an input that crashes a relay, and CI logs, artefacts
and caches are readable by others, so neither workflow prints, uploads or
keeps anything the fuzzer wrote. A failure names the target and the seed;
repeat it locally with the same `--seed`. `relay` and `stream` use real
sockets and fresh random values, so a repeat follows the same path closely,
not exactly. When the fuzzer never started, for example over a stale
`fuzz/Cargo.lock`, the wrapper prints the end of the build log instead.

These targets run in one process on loopback. `relay` has no TCP or TLS
clients and no public peers, `stream` has no allocation and so relays no
ChannelData, and none of them exercises the event loop's timing, the routing
lookup for the host's own addresses, real routers or Nostr relays. They do
not prove full RFC conformance or replace independent security review.
