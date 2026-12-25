# Standalone Spry and reusable libraries

Spry is a standalone ForgeSworn product. Its libraries and service are usable
without Archipelago. Other ForgeSworn products consume the same libraries;
Archipelago packages that product for its node owners.

| Component | Responsibility |
|---|---|
| `spry-turn` | Bounded packet forwarding, TURN authentication and protocol codecs; native library and standalone relay executable |
| `spry-access` | Owner-authorised pairing, scoped grants, short-lived credentials and private state; no network runtime |
| `spry-link` | Signed encrypted control messages, peer cards, packet frames and expiring scoped routes; no sockets or runtime |
| `spry-service` | Optional HTTP, Nostr and OS-ULA host adapters and standalone `spry-node` executable; supplied UI assets and explicit owner configuration |
| Archipelago package | Installation, node-supplied owner identities, host certificates, permissions and an optional dashboard signing provider |
| Calling application | Pairing consent, room membership, media keys, credential renewal and call controls |

The relay never imports the access service or Archipelago. The service uses
the access library and supervises the separate native relay executable.
Hosts can also embed the relay directly. Shared library configuration has no
hard-coded KithMoot origin allowlist; each host supplies its intended calling
application and any extra permitted origins. The standalone UI uses the
owner's existing NIP-07 signing extension. Archipelago can supply its own
signing-provider assets through the host adapter.

Build both standalone executables:

```sh
cargo build --locked --release --workspace --features tls
```

## Keeper-controlled node profile

Set `SPRY_PAIRING_KEY` to the supervising grant desk's signing public key,
alongside `SPRY_ROOM_SEAL=required` and public mode off. This opt-in standard
profile uses the same packet library in process so revocation changes the
running relay's admission policy directly. It accepts only the desk's
deterministic pre-trusted pairing; owner claim codes, extra pairings and
member vouching are refused. The normal standalone, private and supervised
profiles retain their existing behaviour when the setting is absent.

On this profile the client listeners decline standalone STUN Binding
requests with a 403 error and no mapped address. A health check can verify
that refusal. The node remains reachable for the TURN login exchange.
Authorised clients obtain their mapped address during allocation and
exchange ICE checks through the relay. Do not configure this listener
as a separate STUN service.

The desk uses the existing signed grant creation, device registration and
grant removal paths. In this profile a device registration that adds keys
also supplies `expiration`, taken from their keeper-signed grant. Batch
keys with the same expiration together. The live policy and the returned
TURN login both stop at that deadline, even if the desk never runs again.
The field is a node-profile extension; ordinary registrations are unchanged.
It also sends signed `POST /v1/node/lease` with
`{"v":1,"pairing":"<pairing-id>"}` after reconciling its current ledger,
and renews that lease before 15 seconds elapse. No logins work before the
first lease. Losing the lease refuses new credentials and ends existing
allocations; renewing a lapsed lease cannot revive old cached credentials.
The desk must reconcile again before renewing after an interruption.

Each issued username is fresh randomness, bound in memory to its grant and
signing device; a later mint cannot revive a revoked cached username.
Removing a device or grant updates that live allowlist before the API
acknowledgement. Allocate and Refresh reject cached logins as well as new
credential requests. Every payload path checks the same policy, and the
relay polls it at most 50 ms apart to free idle revoked allocations. Revoking
one room does not rotate the common secret or end another room's calls.
Restarting the service starts with no issued usernames or desk lease.

The profile's unauthenticated `GET /v1/status` returns readiness, lease
state, allocation count and forwarded byte count, with no address, room id,
key or login. Signed `POST /v1/node/status`, with the same body as the lease
request, adds [aggregate metrics](api.md#private-node-observation).
Include `"metricsVersion":2` for request refusals split by address
verification. Issued username state has a
16,384-entry cap; reaching it refuses further issuance rather than evicting
live logins.

`SPRY_AGGREGATE_BYTES_PER_SECOND` optionally caps payload traffic over all
allocations together, from 1 to 67,108,864 bytes per second, while the
per-allocation cap remains. It is available to ordinary standard profiles
too; unset retains their previous unlimited aggregate. The standalone relay
also accepts `--aggregate-bytes-per-second`.

`SPRY_TLS_443=true` adds `turns:turn.<node-host>:443?transport=tcp` to the
issued URL list. It only advertises the front door: the operator must supply
the certificate and configure the TLS front to route that hostname to Spry's
TCP listener. The node clients must support the fourth URL before using it.
No firewall, certificate or public deployment is created by this setting.
`SPRY_TLS_CERT_FILE` and `SPRY_TLS_KEY_FILE` can name the node's own certificate
files instead of the existing `/data/tls/fullchain.pem` and
`/data/tls/privkey.pem` defaults. Supply both together; explicit missing files
refuse startup. This supports a plain Linux installation with its own data
directory as well as the existing container layout.

These are backend controls, not qualification of a complete hosted node.
Shelter integration, client support and real cross-network/device acceptance
remain separate gates. No Archipelago UI is changed here.

## Container image

Build the standalone pairing service and relay together:

```sh
docker build -t localhost/spry-standalone:dev .
docker run --rm --entrypoint /usr/local/bin/spry-turn localhost/spry-standalone:dev --version
```

The runtime executes as uid 10001. `SPRY_STATE_FILE` defaults to
`/data/pairings.json` and `SPRY_RELAY_BINARY` points beside the service's two
binaries. `SPRY_TURN_SECRET` can be supplied directly or mounted read-only at
`/run/secrets/spry_turn_secret`; the entrypoint exports it without placing the
value in the image or its inspected environment. Mount persistent state and
operator certificates explicitly. The service still requires its HTTPS reverse
proxy, reachable relay address and owner configuration described below. Building
an image does not expose or deploy it.

By default `spry-node` accepts HTTP only on loopback, inside the container as
anywhere else. A published port (`-p 3744:3744`) therefore does not reach it:
the connection is reset. Run the container with host networking, or run the
HTTPS reverse proxy in the container's own network namespace, so that the proxy
reaches `127.0.0.1:3744`. Nothing changes unless you set the two variables
below.

To reach the HTTP service from a reverse proxy on another container or host,
bind it to a non-loopback address and name the proxies that may connect:

| Variable | Meaning |
|---|---|
| `SPRY_HTTP_BIND` | Address to listen on. Defaults to `127.0.0.1`. Use `0.0.0.0` (or `::`) inside a container whose address is not known in advance. |
| `SPRY_HTTP_TRUSTED_PROXIES` | Comma-separated IP addresses and CIDR ranges of the reverse proxies. Required when `SPRY_HTTP_BIND` is not loopback, and refused when it is. |

Startup is refused if a non-loopback bind has no list. The list must name
proxies, not networks: `0.0.0.0/0`, `::/0`, unspecified addresses and ranges
wider than `/8` (IPv4) or `/32` (IPv6) are refused. A connection from any
address outside the list is closed before a request is read. Only a listed
proxy is believed about the caller: the rate limiter then keys on the
right-most `X-Forwarded-For` entry, the one that proxy appended, and falls
back to the proxy's own address if the header is missing or unreadable.
Earlier entries are ignored.

```sh
docker run --rm --network app-net \
  -e SPRY_HTTP_BIND=0.0.0.0 \
  -e SPRY_HTTP_TRUSTED_PROXIES=192.0.2.0/24 \
  localhost/spry-standalone:dev
```

The image still does not `EXPOSE` port 3744, and publishing it is your
decision. You remain responsible for terminating TLS at the proxy and for
controlling who can reach the proxy, and the proxy must append the client's
address to `X-Forwarded-For`. Keep the container's network private to the
proxy; the trusted list stops other peers from being served, but it does not
replace network-level access control. List the proxy's own address where you
can, not the whole container network: with a published port, the container
runtime can present outside connections as coming from the network's gateway
address, and a range that includes the gateway would then trust them.

The container workflow also publishes `ghcr.io/forgesworn/spry-standalone` for
amd64 and arm64. A `v*` release tag publishes that version and `latest`; each
commit to `main` publishes `edge` and a tag named after the full commit.
Before this arrangement `latest` was pushed from `main`, so it holds
unreleased changes until the next release tag replaces it. Deploy by digest.
Images published from this arrangement onwards carry a build provenance
attestation; earlier ones do not. Check where an image was built before
running it:

```sh
gh attestation verify oci://ghcr.io/forgesworn/spry-standalone:edge --repo forgesworn/spry-turn
```

The attestation shows which workflow run and commit produced the image. It is
not a code signature, a security review or evidence about any deployment.

## Linux CI artefact

The existing verify workflow is configured to build both TLS-enabled standalone
executables on `ubuntu-24.04`, after which its existing Rust, interop, stress and
browser checks must pass before packaging. Successful Linux verify jobs upload
`spry-standalone-linux-x86_64-<commit>` to GitHub Actions for three days. This is
a CI artefact, not a formal Linux release, container image or running service;
the v0.3.0 release downloads retain their original bytes. Other workflow jobs,
operator deployment and network/device acceptance remain separate gates.

The download contains a tarball and its SHA-256 sidecar. Verify that checksum,
extract the tarball, then run `sha256sum -c SHA256SUMS` inside its directory.
Check `provenance.json` against the intended workflow run and Git commit before
executing either file in `bin/`. It records binary and lockfile hashes, compiler,
ELF architecture/interpreter, required system libraries and direct GLIBC symbol
requirements. System libraries are not bundled; their dependencies also need
to be present. No universal Linux compatibility is claimed. Checksums establish
content integrity, not an independent signature or release approval.

`source.tar.gz` is an exact `git archive` of the recorded commit, accompanied by
`Cargo.lock`, the MIT licence, RFC notice, the existing workspace-wide dependency
licences and operator guides. Workspace and Cargo paths are remapped during the
Linux build; packaging refuses binaries retaining those build paths. The
packager starts no service and supplies no endpoint, configuration or secret.

For the pairing service, supply `SPRY_PUBLIC_URL` (its HTTPS origin),
`SPRY_OWNER_KEYS` (comma-separated owner public keys), `SPRY_TURN_SECRET`
(at least 32 bytes) and `SPRY_RELAY_IP` (the relay's reachable IPv4 address).
Set `SPRY_STATE_FILE` to a private persistent file and, if needed,
`SPRY_KITHMOOT_URL` to the intended calling application's HTTPS URL.
`SPRY_ALLOWED_ORIGINS` explicitly adds HTTPS origins for other clients.
`SPRY_ROOM_SEAL` (`auto`, the default, `required` or `off`; any other value
refuses startup) decides when a room grant admits only the signing keys its
paired app registered: once that app seals the grant, on every grant, or
never. It applies to both profiles; see the
[API reference](api.md#room-grant-paths).
An operator who wants to serve anyone can turn on [public mode](public-mode.md)
in this standard profile; it is off by default and has no default relays.
A host application that runs Spry as its own child process, for its
owner's rooms only, uses [supervised standard mode](supervised-mode.md)
instead: no HTTP listener, room grants over `spry:` control only, sealed,
with every address and port supplied by the supervisor.

`spry-node` listens on loopback HTTP port 3744 behind the operator's HTTPS
reverse proxy (or, with `SPRY_HTTP_TRUSTED_PROXIES`, on another address; see
[Container image](#container-image)). That proxy must append or set `X-Forwarded-For`: requests
are rate-limited per caller before authentication, keyed on the right-most
entry (IPv6 grouped by /64), and without the header every caller shares the
proxy's one allowance. That table tracks 256 callers a minute; when it is
full, or one caller has spent its allowance, a request that claims an owner's
or paired app's key still goes on to have its signature checked, up to 3,000
such requests a minute in total. Authenticated requests also have a per-key
limit, in which owners and paired apps always keep a place. `spry-node` finds
`spry-turn` beside itself; `SPRY_RELAY_BINARY`
overrides that location. Standard TURN listeners and the bounded peer range
are described in the [operator guide](operations.md). A small host can lower
the relay's allocation, per-credential and TCP connection caps and its
per-allocation rate with `SPRY_MAX_ALLOCATIONS`,
`SPRY_MAX_ALLOCATIONS_PER_USER`, `SPRY_MAX_TCP_CONNECTIONS` and
`SPRY_BYTES_PER_SECOND`; see [public mode](public-mode.md#separate-standard-profiles-on-one-host). Optional certificate
files for the relay reside under `/data/tls`; an external host adapter can
instead terminate TURN TLS. Setting `SPRY_TLS_GATE=true` advertises that
host's configured TLS transport and does not start or configure a TLS proxy.
A shared SNI proxy can route `turns:turn.HOST:443` to Spry's direct TLS listener
while using a certificate only for that TURN hostname. Set
`SPRY_TLS_ADVERTISE_DIRECT=false` there so credentials omit the otherwise
mismatched direct `turns:HOST:PORT` URL; the listener and TLS/443 advertisement
remain active. The default `true` preserves the dedicated-host URLs.

No Archipelago daemon, node identity store, dashboard, container runtime or
FIPS installation is required for this standalone path. A reachable relay
and valid HTTPS still require operator configuration. The optional private-node profile below connects paired nodes over an existing
OS mesh route. It does not create that route or configure a router.

Networking integrations belong behind optional adapters. An Archipelago
adapter uses its existing mesh and host facilities; reusable improvements to
those facilities can be proposed upstream. Other hosts can supply a different
transport without importing Archipelago into Spry's forwarding or access
libraries.

Within Archipelago, the app manager owns package installation and lifecycle,
the existing identity/signing layer approves owner operations, the app gate
owns its HTTPS integration, and the networking layer owns mesh connectivity.
Those are the integration points for the relevant library or thin adapter.
Each library retains its own narrow purpose and independent build; installing
the package does not transfer those host responsibilities into Spry.

Git dependencies use a reviewed full commit SHA; see the
[access library](../crates/spry-access/README.md) and
[native embedding guide](integration.md#embed-the-native-rust-server).
No new package registry publication is implied by these libraries.

## Private-node profile

For a Linux host with an existing IPv6 ULA route to the other nodes, set
`SPRY_PEER_INTERFACE` to that interface name, or set `SPRY_PEER_BIND` to its
explicit `[ULA]:3745` address. Keep `SPRY_RELAY_IP` as the concrete local IPv4
client listener, and set `SPRY_CLIENT_HOST` if clients use a different local
hostname. `SPRY_OWNER_URL` is the HTTPS owner UI origin. The host admits TCP
3745 on its private mesh interface; Spry requires no extra capabilities.

The service embeds the native forwarding library in this profile. Its
virtual relay addresses belong to 127.64.0.0/10, with UDP ports 49160–49191.
They are carried across authenticated peer links and must never be exposed
as arbitrary loopback proxies. Each node only accepts signed, unexpired peer
cards registered by one of its paired apps. Revoking that pairing withdraws
its routes. The core rejects host services, LAN addresses and arbitrary
Internet destinations in this profile.

Choose **Pair with KithMoot**. While the handoff is outstanding, the owner page
checks for KithMoot's claim, then clears the one-use link and reports
**KithMoot paired successfully**. The owner signing provider supplies the person's
existing read/write Nostr relays; standalone hosts may explicitly configure
`SPRY_CONTROL_RELAYS` as a JSON array instead. Spry verifies connectivity before
issuing the pairing link and persists that selection for restarts. No extra
relay account, default directory or publisher-operated call server is added.
Control messages contain opaque access scopes and signed peer cards, without
room secrets or media keys. Media packets travel between nodes over their OS
route; Nostr carries control and the calling application's own signalling.

Only the explicitly paired node may return local client TURN addresses.
Foreign room adverts are verified offline and registered with that node;
clients must not contact foreign private endpoints or automatically open the
relays advertised by them. Everyone in a private-only call needs access to
their own paired node. A public TURN host remains an alternative for guests
without a reachable private node.

`SPRY_SOCKS_PROXY` optionally selects a SOCKS5 proxy for outbound control,
including remote DNS. A configured proxy has no direct-connect fallback.
`SPRY_CONTROL_CA_FILE` optionally adds a bounded PEM CA bundle to normal TLS
trust for explicitly selected control relays. Certificate and hostname
validation remain enabled. `SPRY_LOCAL_TEST=true` is for generated fixtures, including a private IPv4 interface reachable from a task-owned Android emulator;
never enable it in a deployed node.

## Owner statistics and access administration

### Check access to a standalone HTTPS relay

When a paired device shows an eight-digit code in KithMoot Room privacy,
open your own Spry page, choose **Confirm owner access**, enter the code
and approve the signature. Return to KithMoot and choose **Check confirmation**.
Only use a code you started on your own device. The check leaves existing
calls, grants and pairings alone. It records that Spry accepted an owner
action. It cannot establish who operates the host or what they log.

The standard HTTPS service advertises `ownerCheck` through `/v1/status`.
The following three requests use the existing signed HTTP transport.

1. A paired app posts `pairing`, a fresh 32-byte lowercase hex `challenge`
   and `action` set to `start` to `/v1/pairings/check-owner`. Spry returns
   `v` equal to 1, the challenge, an eight-digit `code` string and
   `expiresAt` in Unix seconds.
2. A separately configured owner signs a POST to `/v1/owner/confirm` with
   just `code`. The reply contains only `confirmed` set to true.
3. The paired app repeats step 1 with the same challenge and `action` set
   to `check`. A boolean `confirmed` replaces the code in the reply. A
   successful read consumes it. A pending check may be retried manually.

With live revocation enabled, **Test owner revocation** uses `start-probe`
in step 1. The response adds a random `grant` for one temporary client key.
It expires with the code, cannot renew and stays out of saved state and the
owner's list of ordinary grants. KithMoot tests that the login works before
showing the code. Step 2 revokes only this temporary grant and removes its
forwarding permissions before returning. After step 3 the client checks that
Spry refuses both a new login and reuse of the original login before expiry.
A timeout leaves the result unverified.

One in-memory check per pairing lasts up to 115 seconds. The temporary
test login uses the same deadline. This leaves five seconds for differences
between clocks within the app’s two-minute limit. If the code fails to
appear, check that the time on both devices is correct. Replacement,
unpairing or restarting Spry invalidates it. Closing the view in KithMoot
discards the local result. Never put request bodies or codes in logs.

### Count requests in a disposable local test

For a local test of the embedded relay, build the node with
`cargo build --locked --release -p spry-service --features fixture-counts --bin spry-node`.
The ordinary build omits these counters. Use the test build only with
disposable accounts. The harness must drain the child’s standard output
throughout the test.

The standalone test harness sets `SPRY_LOCAL_TEST=true`,
`SPRY_LIVE_REVOCATION=true` and `SPRY_FIXTURE_COUNTS=1` on a loopback or
private IPv4 listener. The relay writes a line starting with
`spry-fixture-counts ` followed by an array of four cumulative totals at
startup and whenever they change. The order is UDP Binding, stream
Binding, UDP Allocate and stream Allocate. The counts include validly
framed requests before admission, including retries. A relayed packet
containing an inner check does not count as a request to this service.

Start with four zeros and require a positive control on the same listener.
Discard a run if the stream is missing, stops or resets. No client
address, login, message or group is in these totals. Neither the public
status nor the private metrics API changes. A listener can report only
requests sent to that listener.

### Stop forwarding when access is removed

A standalone HTTPS pairing service can set `SPRY_LIVE_REVOCATION=true`.
Enable it before starting a new service, or arrange a maintenance window
to restart an existing one. Restarting interrupts active calls and file
transfers. Keep the existing private state file. Use a dedicated relay
listener and secret. Leave public mode off and leave `SPRY_PAIRING_KEY`
unset. The service refuses this option in public, external grant desk and
private mesh configurations. The supervised profile has separate controls.

With the option on, the standard relay runs inside `spry-node`. The owner
page shows the effect under **Manage paired devices**. An app can still
create a paired grant in the usual way. Removing the grant stops future
issuance and invalidates its already issued logins, including active
allocations. Removing a pairing applies this to every grant under it. A
fresh grant cannot reactivate an old login. A restart forgets all issued
logins. Packets already in transit can still arrive. Revocation cannot
erase received data or exclude a member from the application itself. An app
that withdraws a grant also ends its own calls that use it. Removing one
device ends its logins only when the grant
[enforces its device list](api.md#room-grant-paths).

Only logins issued by this service work while the option is on. The relay
refuses one made with `spry-turn credential`. The service holds at most
16,384 unexpired logins across all pairings and refuses new ones with 429
beyond that. Removing the grant responsible frees its share.

To check it, start a call or a file transfer between two of your own devices,
with both set to connect only through the relay. A direct connection is not
affected. Then remove the pairing. The transfer should stop and the relay
should refuse a new one. The `liveRevocation` field in `GET /v1/status`
reports only that the option is on.

With the option on, `spry-node` exits if its relay cannot start, for example
because the port is in use or `SPRY_RELAY_IP` is not a public address and
`SPRY_PUBLIC_IP` is unset. The relay and the pairing service share one process,
so a crash stops both, and they share its file descriptor limit. Allow for the
[relay's descriptors](operations.md) when raising the allocation or connection
limits.

KithMoot's **Test relay access**, in a disposable private group, makes the
same check with its own temporary grant. Only a working connection before
revocation and an explicit rejection afterwards demonstrate what the tested
connection did. Neither identifies the host operator. Never send a pairing, a
login or an owner code to an assistant.

With the option off or unset, standard standalone deployments keep their
separate relay process. They refuse new credentials for a removed grant
but a previously issued login may keep working until expiry.

### Statistics and grants

Signed-owner `POST /v1/owner/stats` requests report active allocations,
configured limits, connected mesh peers, aggregate forwarded/dropped counters
and the counter start time in the private-node profile. Public mode returns
`available: false`: its relay is a separate process and the service does not
invent statistics for it. Counters reset when the embedded relay restarts.

`POST /v1/owner/grants/list` returns opaque grant identifiers, pairing IDs,
current access expiry and the number of devices issued credentials in the last
ten minutes. It does not return room scopes, bearer grants or device keys.
`POST /v1/owner/grants/remove` revokes one opaque grant and persists that
revocation. Recent credential devices are not call attendance. Revocation stops
credential renewal. Standard standalone deployments without
[live revocation](#stop-forwarding-when-access-is-removed) can retain
existing allocations until their five-minute credentials expire.

Run the independent packet test with `python3 tests/mesh.py --binary <Linux
mesh-node example> --output .local/mesh.json`. `tests/home-flow.mjs` additionally
drives actual standalone pairing screens and a built KithMoot PWA across
separate Linux containers, using generated audio/video and relay-only ICE.
Its receipt records the precise network and browser limits. Neither local
test substitutes for physical phones, the installed Archipelago bundle or
independent home broadband/NAT acceptance.

The [three-node browser receipt](evidence/spry-private-nodes-browser-20261024.json)
records actual pairing, relay-only 1:1/group media, reload and fresh audio/video
progress after 330 seconds. The [packet receipt](evidence/spry-private-nodes-packets-20261024.json)
separately records UDP/TCP forwarding and withdrawal on an isolated network
with no external connectivity. Both name their exact fixture limits.

The [creator-offline browser receipt](evidence/spry-creator-offline-browser-20261024.json)
adds a fresh call after the room creator's browser closes and their actual
Spry container stops. Both remaining clients reload and start relay-only
audio/video, then continue receiving fresh media after 330 seconds. Run
`tests/home-flow.mjs` with `--kithmoot <checkout> --node-binary <Linux spry-node>
--output .local/creator-offline.json --nodes 3 --standing-seconds 330
--offline-creator true` to reproduce it. The generated signalling relay stays
available independently of the creator. This checks application behaviour
and credential renewal; the receipt retains the same browser/network limits.

A mesh whose routing needs an identity lookup can supply `SPRY_PEER_NAME`,
`SPRY_PEER_RESOLVER` (a loopback DNS socket) and `SPRY_PEER_ZONE`. The optional
adapter queries only that zone, binds the DNS response to its question and
transaction, and requires the returned AAAA address to equal the signed ULA.
It never substitutes an arbitrary DNS destination. Archipelago supplies the
seeded public mesh name and its existing FIPS resolver; Spry imports no mesh
SDK. The [FIPS/NAT packet receipt](evidence/spry-fips-two-nats-20261024.json)
checks this adapter with two simulated home NATs, an isolated WAN and a
separate fixture mesh anchor. Spry containers retain no extra capabilities;
TUN and forwarding permissions belong to the fixture's host/network layer.

Reproduce that packet check with Docker and a Linux `mesh-node` example
matching the Docker engine's CPU architecture. Fetch the released FIPS
0.4.1 archive and verify it before extraction:

```sh
mkdir -p .local/fips-fixture
gh release download v0.4.1 --repo jmcorgan/fips \
  --pattern checksums-linux.txt --pattern fips-0.4.1-linux-aarch64.tar.gz \
  --dir .local/fips-fixture
(cd .local/fips-fixture && \
  grep '  fips-0.4.1-linux-aarch64.tar.gz$' checksums-linux.txt | sha256sum -c - && \
  tar -xzf fips-0.4.1-linux-aarch64.tar.gz --strip-components=1)
docker build -f tests/fixtures/fips/Dockerfile -t spry-fips-fixture:0.4.1 tests/fixtures/fips
cargo build --locked --target aarch64-unknown-linux-gnu \
  --example mesh-node -p spry-service
python3 tests/fips-mesh.py \
  --binary target/aarch64-unknown-linux-gnu/debug/examples/mesh-node \
  --fips-dir .local/fips-fixture --output .local/fips-two-nats.json
```

On x86-64 Linux use the `linux-x86_64` archive and
`x86_64-unknown-linux-gnu` Rust target instead. Cross-compiling requires a
Linux linker and sysroot (for example an installed `cargo-zigbuild`); on
macOS replace `cargo build` above with `cargo zigbuild`. Keep the existing
worktree's target directory. The fixture removes its containers, networks
and binary snapshot on exit. Remove downloaded binaries, archives and the
task-owned fixture image after retaining the required receipt privately.

Node device credential responses include `issuedAt` alongside `expiresAt`.
The issued lifetime remains at most 300 seconds. Clients may accommodate a
small authenticated server clock difference while separately capping cached
credential use at 300 seconds of monotonic time. Missing issuance timestamps
retain the older strict local-clock bound. This does not extend credentials
or change the normal installation address policy.
