# Rust and WASM API reference

Version 0.5.8. Source is authoritative; there is no published crates.io,
docs.rs or npm package. Authorised users can generate local Rust API pages
with `cargo doc --locked --all-features --no-deps`.

## Cargo features

| Feature | Behaviour |
|---|---|
| `runtime` | Native Mio sockets and OS randomness; by itself it does not enable TURN |
| `turn` | STUN/TURN wire codec, credential helpers and nonce logic |
| `direct-index` | Native runtime and TURN, with generation-tagged readiness slots |
| `connected-udp` | `direct-index` plus concrete-IPv4 connected-socket optimisation |
| `tls` | Native runtime, TURN and optional rustls TLS client listener |
| `wasm` | TURN helpers and wasm-bindgen; the exported arena is WASM-only |

Defaults are `runtime`, `turn` and `connected-udp`. Use
`--no-default-features --features runtime,turn` for the portable native
path, `--no-default-features --features turn --lib` for codec/auth only,
or `--no-default-features --features wasm --lib` for a WASM module. The
WASM build must exclude the native defaults.

## Native configuration

Source: [src/turn.rs](../src/turn.rs).

`Config::local(secret: Vec<u8>) -> Config` sets these defaults:

| Field | Default and purpose |
|---|---|
| `listen` | `127.0.0.1:3478`, shared UDP/TCP listening address |
| `local_listen` | `None`; optional loopback-only UDP/TCP listener (`127.0.0.1:<port>` or `[::1]:<port>`) for same-host clients when `listen` binds a tunnel or translated interface |
| `relay_ip` | `127.0.0.1`, local bind address of UDP peer sockets |
| `relay_port_range` | `None` for OS ephemeral ports, or `Some((first, last))` for an inclusive nonzero UDP relay range with no fallback |
| `relay_port_mappings` | `None`; optional 1–1024 exact `RelayPortMapping` local/public UDP pairs, excluding range mode; see [mapped ports](mapped-ports.md) |
| `advertised_ip` | `None`; optional NAT-visible relay IP of the same address family |
| `realm` | `spry-turn`, long-term authentication realm |
| `secret` | Caller supplied, at least 32 bytes |
| `allow_loopback_peers` | `false`; explicit loopback testing |
| `max_allocations` | `1024`, total logical allocation limit |
| `max_per_user` | `8`, per-username allocation limit |
| `max_connections` | `256`, TCP/TLS connections; one source may hold at most half of them (at least one) without an allocation |
| `max_allocation_lifetime` | `3600` seconds, positive maximum lease returned by Allocate/Refresh; the username's earlier expiry still wins |
| `bytes_per_second` | `67108864`, aggregate byte rate per allocation across both directions |
| `aggregate_bytes_per_second` | `None`; `Some(rate)` (non-zero) also limits payload bytes per second across every allocation together, after the per-allocation limit |
| `credential_authorizer` | `None`; an optional `CredentialAuthorizer` callback for live host-owned username admission. Denial refuses Allocate/Refresh and payload forwarding and removes existing allocations. The callback must be bounded, prompt and deny when its state is unavailable |
| `tls` | `None`; with `tls`, an optional address and `Arc<rustls::ServerConfig>`. `tls::CertificateFiles::load_renewing(certificate, key)` builds one from PEM files that serves a renewed certificate without a restart, checking the files when a connection arrives; `tls::CertificateFiles::load` returns the files as well, for a host that calls `refresh()` from its own loop |

`Server::bind(config)` validates configuration and binds listeners. Realm
must contain 1–128 bytes, relay bind IP must be concrete and numeric limits
must be positive. A configured relay range requires `1 <= first <= last`;
port exhaustion produces TURN 508 without widening the range. The CLI additionally restricts loopback-peer opt-in to a
loopback-only listener; embedding hosts must enforce the same policy.

| Method | Result |
|---|---|
| `Server::bind(config: Config)` | `io::Result<Server>` |
| `server.local_addr()` | `io::Result<SocketAddr>` |
| `server.local_client_addr()` | `io::Result<Option<SocketAddr>>`; loopback listener address when `local_listen` is configured |
| `server.poll_once(timeout: Duration)` | `io::Result<()>`; processes readiness and expiry work |
| `server.waker()` | `WakeHandle` (`Clone + Send + Sync`); `handle.wake()` interrupts a blocked `poll_once` call immediately |
| `server.disable_standalone_binding()` | Declines unauthenticated standalone STUN Binding requests with 403 and no mapped address; authenticated allocations and ICE checks are unaffected |
| `server.watch_policy_changes(changed: Arc<AtomicBool>)` | Opt in to scanning idle allocations on a policy change or a 50 ms deadline. Give each server its own flag and call `changed.store(true, Ordering::Release)` after publishing changes to the callback's shared state. The server clears the flag before each notified scan. |
| `server.stats()` | Copy of `limits::Stats` aggregate counters |
| `server.relay_metrics()` | Copy of `turn::RelayMetrics`: UDP/stream allocation gauges, open streams, per-transport forwarded payload bytes, forwarded/dropped packets, stream errors, separate connection/allocation capacity refusals and request refusals by budget |
| `server.allocation_count()` | Current number of allocations |
| `server.last_remote_allocation()` | Unix seconds of the newest allocation from a non-local client address (`turn::remote_client`), or `None`; the time only, never the address |
| `turn::unix_time()` | Current epoch seconds |

The library starts no threads. A host must keep polling and drop `Server`
when it wants to close listeners and allocations. `Stats` contains
`forwarded_packets`, `forwarded_bytes` and `dropped_packets`; these are
process-local counters, not a remote monitoring or billing API.

Without a change flag, a configured authoriser keeps its original per-poll
scan. Both modes check the live authoriser for payloads and authenticated
requests. The flag does not itself wake a blocked poll; pair it with
`server.waker()` (`WakeHandle::wake`) to interrupt a blocked `poll_once`
immediately on a policy or peer update. When active allocations or
connections exist, the relay caps its wait at the next sweep or scan
deadline; an idle server with no live allocations or connections waits
for the caller's full timeout. A continuously busy UDP or accept socket
yields after 32 attempts, including rejected traffic. The next poll
resumes outstanding work without waiting for another event.

### Private node observation

Private nodes cap allocation leases at 30 seconds. This is independent of the
five-minute login limit: a healthy client refreshes its allocation while that
login remains valid. An abandoned NAT path then releases its relay port within
30 seconds plus the expiry sweep, allowing replacement connections to use the
same bounded port range. The normal service keeps its existing lease defaults.
Refresh with lifetime zero still deallocates immediately. Expired stream
allocations are removed by the existing sweep and their idle connections close.

WebRTC's [TURN refresh scheduler](https://webrtc.googlesource.com/src.git/+/945e5178cdc2ad9e8450c188f288ed6e56919ae0/p2p/base/turn_port.cc)
uses half the advertised lifetime below two minutes, giving this profile a
15-second native refresh interval. No room key or new admission is involved.

In the private-node profile, `POST /v1/node/status` requires the existing
paired authority and signed HTTP proof. It adds `metrics` to the legacy
status fields. The keeper's unauthenticated `GET /v1/status` omits metrics.
The ordinary service includes a `paired` boolean for owner-page feedback, and a
`liveRevocation` boolean that says whether
[live revocation](standalone.md#stop-forwarding-when-access-is-removed) is on.
No participant addresses, usernames, pairing identifiers, room identifiers or
content appear.

`metrics` is `null` until the relay has produced a sample. Version 1 contains
`v`, a random per-start `epoch`, monotonic `elapsedMillis`, sample
`ageMillis`, `udpAllocations`, `streamAllocations`, `streamConnections`,
`udpForwardedBytes`, `streamForwardedBytes`, `forwardedPackets`,
`droppedPackets`, `streamErrors`, `refusedStreams`, `allocationQuotaRefusals`,
`userQuotaRefusals` and `relayBindFailures`. Counters start at
zero on relay start; gauges describe the sample. A consumer must reject
stale observations and reset rate calculations after an outage, epoch
change, non-increasing elapsed time or counter decrease.

The default signed body is `{"v":1,"pairing":"<pairing-id>"}`. Add
`"metricsVersion":2` to request a sample with `metrics.v` equal to 2.
It adds `verifiedRequestRefusals` and `unverifiedRequestRefusals`, which
count drops under the [two request budgets](operations.md#resource-controls).
The version selector applies only to status. The lease request is unchanged.

Forwarded bytes count accepted payload in both directions, excluding
STUN/TURN/TLS headers. Stream bytes count payload accepted into the output
queue; they do not prove delivery or measure billable network usage. The
stream bucket includes TCP and TLS, including TLS terminated by a host
proxy; it cannot distinguish those transports or listener ports.
`streamErrors` counts fatal relay stream framing, queue and socket errors;
normal EOF and revocation do not count. `refusedStreams` counts connection
refusals at the total limit or at a source's limit for connections without an allocation. `allocationQuotaRefusals` counts authenticated Allocate
requests refused at the whole-server allocation limit; `userQuotaRefusals`
counts those refused at the username limit after passing that server limit.
Both return TURN 486. `relayBindFailures` counts relay socket bind failures,
including exhausted bounded port ranges or mappings, which return TURN 508.
Retransmitting a successful Allocate on its allocated client tuple does not
count as a new allocation or refusal. Repeated refused requests each count.
Expired leases are reclaimed before checking new allocation capacity, even
between periodic sweeps; live leases are never displaced to make room.
These are relay observations, not a count of failed
calls or failures at an external TLS terminator.

## Wire and authentication helpers

Sources: [src/wire.rs](../src/wire.rs), [src/auth.rs](../src/auth.rs).

- `wire::Message::parse(&[u8]) -> Option<Message<'_>>`: borrowed STUN parser,
  with `method`, `class` and transaction ID; attributes remain borrowed.
- `message.attr(type)`, `number(type)` and `address(type)`: read attributes.
- `message.verify(key) -> bool`: verify message integrity.
- `wire::Builder::new(method, class, transaction)`: construct a STUN packet;
  `attr`, `number`, `address`, then `finish(key)` produce owned bytes.
- `wire::channel(&[u8]) -> Option<(u16, &[u8])>`: borrowed ChannelData parser.
- `wire::frame_len(&[u8]) -> Option<usize>`: obtain the declared stream frame
  length, including channel padding. Fewer than four bytes return `None`;
  an invalid leading type returns `Some(0)`. The caller must wait for that
  many bytes and validate the complete packet separately.
- `auth::credential(secret, username) -> String`: TURN REST password.
- `auth::key(username, realm, password) -> [u8; 16]`: long-term integrity key.
- `auth::expires(username) -> Option<u64>`: parse the expiry prefix.
- `auth::Nonces`: issue and validate time-, IP- and realm-bound nonces;
  `check()` is a cheaper keyed test that a nonce was issued for an address
  and has not expired, used to classify requests, and `valid()` is the
  authoritative one. `new()` uses OS randomness when `runtime` is enabled.

Parsing and integrity verification do not themselves grant a peer
permission, allocate a relay or enforce the application's membership.
For normal server use, let `Server` own the TURN state machine.

## Room-grant paths

Source: [crates/spry-access/src/lib.rs](../crates/spry-access/src/lib.rs).

The `spry-node` service and `spry:` control channel pass these `POST`
bodies to `Authority::handle` after the usual signed-request check, body
limit and per-source and per-key rate limits. `Authority::handle` and
`handle_limited` return `Result<Value, Refusal>`, where
`Refusal(status, message, code)` carries an optional code (`From<Refused>`
converts a plain refusal). Every refusal is `{"error":"<message>"}` with the
status shown, plus `"code"` when it has one, so a refusal with a code reads
`{"error":"<message>","code":"<code>"}`. The `error` text is unchanged and
deployed apps match it exactly; a client that wants to tell refusals apart
reads `code` and treats a missing one as unknown. A node older than the codes
sends none.

| Code | Status and `error` | Raised by |
|---|---|---|
| `pairing-unknown` | 403 "Approval required." | `/v1/pairings/remove-self` and `/v1/grants/remove` when the signer does not hold the named pairing |
| `pairing-unknown` | 403 "Spry is no longer paired. Pair it again." | `/v1/grants` for a pairing the signer does not hold |
| `grant-other-pairing` | 403 "Approval required." | `/v1/grants/remove` naming a grant that belongs to another pairing |
| `grants-full` | 429 "Spry is already helping too many calls." | `/v1/grants` for a new grant when the node holds 64 |

Every other refusal, including the owner's `/v1/pairings/remove` 403, has no
code. A grant that is already gone is not refused: `/v1/grants/remove`
answers `{"removed":true}`.

| Path | Signer | Body | Success |
|---|---|---|---|
| `/v1/grants` | Paired app | `{"pairing","scope"}` | `{"v":1,"endpoint","token","expiresAt"}`; one grant per pairing and scope, renewed in place |
| `/v1/grants/remove` | Paired app | `{"pairing","grant"}` | `{"removed":true}`; drops the grant and its registered keys. Also a `spry:` control path |
| `/v1/grants/devices` | The pairing that owns the grant | `{"v":1,"pairing","grant","add":[...],"remove":[...],"seal":true,"revision":N}` | `{"v":1,"sealed":bool,"enforced":bool,"devices":N}` |
| `/v1/grants/vouch` | A confirmed key on the grant | `{"v":1,"grant","add":[...]}` | `{"v":1,"added":N}` |
| `/v1/credentials` | Any key, or a registered key when enforced | `{"grant"}` | TURN `urls`, `username`, `credential`, `expiresAt` (at most 5 minutes) and `accessExpiresAt` |

`/v1/grants/devices` and `/v1/grants/vouch` refuse any field not shown and
any `v` other than 1 (400 "Invalid request."). Keys are distinct lowercase
64-hex x-only public keys that are valid curve points.

- `/v1/grants/devices`: at most 32 keys in each of `add` and `remove`, no key
  in both; `seal` optional; `revision` an integer up to 2^53 - 1 that must
  exceed the last one accepted for the grant in the past 90 seconds (else
  409 "Out of date. Try again."). A signer that does not hold the named
  pairing, or a grant of another pairing, gets 403 "Approval required.";
  an unknown or expired grant gets 403 "Call access has expired.". An added
  key becomes a confirmed entry with a 30-day lease, replacing a vouched
  entry for it. A removed key loses its entry and its device slot at once.
  `seal: true` seals the grant for good; `false` never unseals. Changes apply
  all or nothing: a request refused for capacity also drops its removals
  and its seal. Clients should therefore send removals, and a seal, in a
  request of their own rather than with adds.
- `/v1/grants/vouch`: one to four keys. The signer must hold a confirmed,
  unexpired entry, else 403 "Call access has expired.". A key already listed
  is left as it is; any other gains a vouched entry that lapses 24 hours
  later, is never renewed by use and cannot vouch. Every named key counts
  against the caps, listed or not, and `added` is the number of keys named,
  so the answer does not reveal which keys were listed. At most 8 vouched
  entries per grant at once, 8 vouches per signer per grant per 24 hours
  and 64 signers tracked per grant; these and the grant, pairing and node
  limits below all refuse with 429 "Spry is busy. Try again shortly.". A
  vouch never evicts.
- `/v1/credentials`: an enforced grant refuses a key without an unexpired
  entry with 403 "Call access has expired.", the same refusal as an expired
  grant, before counting it against the 32 concurrent device slots. A
  confirmed entry's lease renews to 30 days on use once fewer than 29 days
  remain. Keeper-controlled and supervised relays, and standalone relays with
  live revocation, check issued usernames against live grants. They limit login expiry to the device's authorisation,
  including a non-renewing vouch. Removing a device or its grant invalidates
  its cached logins before the success reply.

A grant is enforced when `Config::seal` is `Required`, or when it is `Auto`
(the default) and the grant is sealed. `Off` stores registrations and
vouches but never enforces them. `spry-node` reads this from
`SPRY_ROOM_SEAL` (`auto`, `required` or `off`) once at startup.

A grant holds at most 64 registered keys, the grants of one pairing at most
512 together (half the node) and the node at most 1024. Adding to a full
grant evicts the confirmed entry with no live device slot that was used
least recently since start; with none to evict it refuses with 429 "This
call has reached its device limit.". Over the pairing's share or the node
limit it refuses with 429 "Spry is already helping too many calls.". Registered keys persist
in the state file as `"sealed":true` and `"members":[["<key>",<lease end>,
<vouched>]]` on each grant; the file stays version 1 and within its 131072
byte limit, and an older binary loads it with every grant unsealed.

## Supervised pairing and standard cards

`Authority::trust_pairing(key, now)` makes `key` the node's only pairing,
for a host that runs `spry-node supervised` and holds that key. Call it after
`restore`. The id is derived from the node secret and the key, so it is the
same after a restart; any other pairing, its grants and pending claim codes
are removed in the same saved write. A key that is not a lowercase x-only
curve point gets 400 "Invalid pairing key.".

`spry_link::standard::StandardCard` signs and verifies the kind 24183
`spry-standard-v1` card a supervised node adds as `node` to `/v1/grants` and
`/v1/credentials` answers. It has no address field. `PeerCard::verify`
refuses it and `StandardCard::verify` refuses a peer card. See
[supervised standard mode](supervised-mode.md#the-spry-standard-v1-node-card).

## WASM build

```sh
rustup target add wasm32-unknown-unknown
cargo build --locked --release --target wasm32-unknown-unknown \
  --no-default-features --features wasm --lib
wasm-bindgen --target web --out-dir .local/wasm --out-name spry_turn \
  target/wasm32-unknown-unknown/release/spry_turn.wasm
node tests/wasm.mjs
```

Use wasm-bindgen CLI 0.2.129 to match the pinned crate. Install that
specific CLI version if needed; the server does not depend on the CLI at
runtime. The generated package contains `.wasm`, JavaScript and TypeScript
declarations. See [integration](integration.md#browser-wasm-packet-codec).

Source: [src/wasm.rs](../src/wasm.rs).

| JavaScript API | Meaning |
|---|---|
| `new PacketArena(capacity)` | Allocate 20–65,536 bytes once |
| `arena.ptr()` / `arena.capacity()` | Location and length for a borrowed `Uint8Array` |
| `arena.valid_stun(len)` | Validate a STUN packet in the arena |
| `arena.stun_method(len)` / `stun_class(len)` | Parsed value, or `-1` |
| `arena.verify_integrity(len, key)` | Verify an in-arena STUN packet |
| `arena.frame_channel(number, payloadLen)` | Write a ChannelData header; payload starts at offset 4 |
| `arena.channel_number(len)` / `channel_payload_len(len)` | Parsed value, or `-1` |
| `arena.free()` | Release the arena; invalidate all borrowed views |
| `rest_credential(secret, username)` | Trusted operator credential helper |

Channel numbers accepted by this initial codec are `0x4000`–`0x4fff`.
The caller owns networking, channel allocation and session authorisation.
Do not retain views across WASM memory growth or past `arena.free()`.
Credential helpers are not for placing a server secret into a public client.
