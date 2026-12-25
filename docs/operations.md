# Independent operator guide

The supported first step is a local standalone server. Public deployment,
sustained hostile-network use and production replacement of coturn remain
unqualified. This guide describes current controls and limits so an owner
can evaluate an instance deliberately.

## Addresses and reachability

The default listener is loopback only. `--listen IP:PORT` chooses the UDP
and TCP listening address. Without `--relay-ip`, the CLI uses the listener
IP for peer sockets. A wildcard listener such as `0.0.0.0:3478` requires an
explicit, concrete `--relay-ip`.

`--public-ip` changes the advertised relay IP for operator-managed NAT;
it does not configure a router, discover a mapping, open firewall ports or
solve carrier-grade NAT. Its address family must match the relay family.
Use one relay family per instance; dual allocations are not implemented.

Client listener reachability alone is insufficient. `--relay-ports FIRST:LAST`
selects an inclusive UDP peer-relay range, for example `49160:49191`. Both
ports must be nonzero and the first must not exceed the last. With this
option, allocations bind only within that range. Occupied host ports are
skipped; exhaustion returns an authenticated TURN 508 response and never
falls back to an ephemeral port. Released ports can be allocated again.
The range is not reserved at startup. Allow headroom for occupied ports,
and keep other services out of the selected range. Narrow ranges limit
available allocations even when `--max-allocations` is higher.

Without the option, peer sockets retain OS-assigned ephemeral ports for
backwards compatibility. A public package must choose a bounded range
explicitly. These bounds apply to UDP peer-relay allocations, separately
from the UDP/TCP client listener, optional TLS listener and optimised
client-facing sockets. A single-port range is supported; it does not
implement EVEN-PORT or reservation tokens.

## Public endpoint deployment plan

Public operation is still unqualified. The deploying operator owns each
step below; installing software must not open or publish a service silently.

| Item | Operator configuration and readback |
|---|---|
| Client listeners | Allow inbound UDP/TCP only on the chosen `--listen` port and TCP on the chosen TLS port; use concrete bind addresses or a deliberate wildcard listener with concrete `--relay-ip` |
| Relay sockets | Choose `--relay-ports FIRST:LAST`; allow inbound peer UDP on that range at the host and provider firewall, with required outbound UDP and return traffic |
| NAT | If used, configure one-to-one address translation and preserve relay ports; `--public-ip` changes the advertised address only |
| Certificate | Supply a currently valid chain trusted by the intended clients, with the DNS name used in their `turns:` URI covered by the certificate; keep its private key on the operator node |
| Renewal | Arrange issuance and renewal, and replace both files together; the relay reads changed files again within seconds and needs no restart |
| Readiness | Check authenticated Allocate, permitted bidirectional traffic and trusted TLS from an independent network, including a client with UDP blocked; a listening TCP socket is insufficient |
| Retention | Read back process-manager, container, host, crash-dump and hosting-provider logging; lack of a payload/access-log writer in Spry does not disable these |

TURN over TCP/TLS still uses UDP between relay and peer. Opening only a TLS
port is insufficient. Restrict unrelated inbound services and preserve the
default private-peer restrictions. This is a plan, not an applied firewall,
certificate-renewal implementation or public-network acceptance result.
Port bounds are exposure/resource controls; they do not settle who provides
an underlying communications service or establish a legal exemption.

## Credentials

Supply `SPRY_TURN_SECRET` privately through the operator's process manager
or shell. Use an unpredictable value containing at least 32 bytes. It must
be the same value used by the credential command or trusted generator.
There is no remote credential API or static user database.

Credential usernames begin with epoch expiry seconds and an opaque label;
the password uses the coturn-compatible shared-secret HMAC scheme. The CLI
accepts a TTL of 1–86,400 seconds. Keep clocks accurate. Applications must
obtain replacement credentials before expiry and implement their own
renewal/reconnect policy; extending a username does not extend an already
issued credential. In-flight credential expiry and network recovery need
qualification in the target application.

There is no rolling dual-secret mechanism. A restart loses allocation
state, and changing the secret invalidates previously issued credentials.
Plan operator-driven rotation and client recovery; never distribute the
shared secret to calling clients.

## Resource controls

| CLI option | Default | Scope |
|---|---:|---|
| `--max-allocations` | 1024 | Total logical allocations |
| `--max-per-user` | 8 | Allocations per credential username |
| `--max-connections` | 256 | Accepted TCP/TLS connections |
| `--bytes-per-second` | 67108864 | Aggregate byte rate per allocation across both directions |

The `spry-node` standard profile starts the relay with 32 allocations, 8 per
credential, 64 connections and 1000000 bytes per second. An operator can configure
the first three with `SPRY_MAX_ALLOCATIONS`, `SPRY_MAX_ALLOCATIONS_PER_USER` and
`SPRY_MAX_TCP_CONNECTIONS` (decimal integers from 1 to 512, 64 and 512 respectively; the
per-credential cap may not exceed the total), and set the rate with
`SPRY_BYTES_PER_SECOND`. Invalid values refuse startup. The private-node
profile does not read these settings. See
[public mode](public-mode.md#separate-standard-profiles-on-one-host).

The server additionally bounds peer entries, stream queues and control
request rate in code. It has no per-room or application membership policy.

Control requests draw on three budgets, which bound the integrity checks
they can cause:

- A client that already holds an allocation first draws on its own budget of
  10 a second (burst 30), so its refreshes and permissions do not depend on
  what other sources send.
- TCP and TLS connections, loopback, and UDP requests that carry a nonce this
  relay issued to that address within the last 10 minutes share one budget of
  2,000 a second (burst 6,000). Each address has an allowance of 20 a
  second (burst 40) within it. The allowance is soft: an address over it may
  still use whatever the budget holds above 2,000 requests, so one address
  on its own can use the whole refill. When the budget runs low, addresses
  within their allowance keep priority: refill restores the 2,000 reserve
  before an address over its allowance can draw again.
- Every other UDP request, which includes a client's first request to a
  relay, shares a separate budget of 2,000 a second (burst 2,000). Each
  address, or IPv6 /64, may use at most 20 a second (burst 100) of it. A
  client needs such a request each time it starts without a nonce for its
  address, then holds the nonce for 10 minutes. A browser sends several for
  every new TURN port it opens (one port per peer connection, per network and
  per ICE restart): its first Allocate, retransmits, and STUN Binding
  requests from the same port, which never carry a nonce. Renewals therefore
  arrive in bursts, and several devices behind one
  address share the allowance. Clients that offer TCP or TLS as well as UDP
  are not affected by the UDP budget when they use those transports.

IPv4-mapped IPv6 addresses count as IPv4, and other IPv6 addresses are
grouped by /64. Per-address allowances live in two fixed tables of 4,096
slots each, allocated at startup: addresses that hash to the same slot share
an allowance, and memory does not grow with the number of addresses seen.
Requests refused by these budgets are dropped without a reply and counted by
the library's `relay_metrics()` as `unverified_request_refusals` and
`verified_request_refusals`. A keeper can also request
[version 2 metrics](api.md#private-node-observation) on signed status calls.
Public status omits these counters.
Relayed payload, ChannelData and Send indications use none of these
budgets. The challenge a relay sends in reply
to a request without credentials is 88 bytes plus the realm, rounded up to a
multiple of four, so a short realm keeps it small. One address can therefore
draw at most 20 challenges a second (burst 100), about 2 kB a second with the
default realm, however many source ports it uses.

UDP must reach the relay with client source addresses preserved, for
example by using host networking. Behind a forwarder that rewrites every
source to one address, all new UDP clients share one address's allowance for
unconfirmed sources, and clients are also told the wrong reflexive address.

Where the relay does not see real client addresses, clients share an
address and so share its allowances. This applies to a UDP proxy, to some
container runtimes' published ports, to a large shared NAT, and to clients
behind a TCP or SNI proxy, which all appear as the proxy's address. In
particular, all new UDP clients behind one such address share the
per-address allowance for requests without a nonce: 20 a second, burst 100.
Clients that already hold a nonce are not held to it.

A TCP/TLS connection without an allocation is closed after 15 seconds, and
`--max-connections` is shared by every source. One source may also hold at
most half of `--max-connections` (rounded down, at least one) connections
that have no allocation. A connection stops counting once it holds an
allocation, and counts again if that allocation ends while the stream stays
open. IPv6 sources are grouped by /64 and IPv4-mapped addresses count as
IPv4. A new connection from a source at its limit is refused in the same way
as at the total limit, and counted in `refusedStreams`; connections already
open are not closed. Several sources together can still reach the total
limit, which also applies. Clients that reach the relay through one address,
such as a TLS-terminating proxy on the same host or a shared NAT, count as
one source.

The allocation limit does not reserve memory or raise the process's file
descriptor limit. Authentication and stream setup also consume resources.
Connections allocate application input and output buffers when data arrives.
An idle connection still needs socket and connection state, plus TLS state
where applicable.

Each busy UDP listener, connected client socket, allocation socket or
accept queue yields after 32 attempts. Rejected traffic also uses this
allowance. The relay resumes unfinished work on the next poll so quiet
clients and expiry checks can progress during a sustained burst.

TCP/TLS input is parsed between reads: a burst of valid frames can exceed
the 128 KiB input limit in total without requiring a larger queue. Each
stream gets at most 64 frames, 16 read attempts and 128 KiB of read work per
poll turn; TLS counts both encrypted input and decoded plaintext. Unfinished
work resumes on the next poll without waiting for a new readiness edge.
The 64 KiB frame limit and 128 KiB output queue limit still apply. These
bounds prevent one busy stream from monopolising stream dispatch; they are
not a bandwidth or end-to-end latency guarantee.

Relayed UDP payloads reserve 1 KiB within the stream output cap for ordinary
control replies. If a complete ChannelData frame or Data indication cannot
fit, the new datagram is dropped and counted without closing the allocation
or altering queued frames. Forwarded counters exclude those dropped bytes.
Control traffic that exceeds the full output cap still closes the stream.

On a concrete IPv4 listener the default optimisation uses one client-facing
connected UDP socket plus one peer-facing relay socket per UDP allocation.
Budget at least those descriptors, listeners, stream connections and host
headroom. Wildcard, IPv6 and unavailable optimisation sockets use the
portable path. To select that path explicitly:

```sh
cargo build --locked --release --no-default-features --features runtime,turn
```

Process RSS omits kernel socket buffers. Use host-level measurements before
drawing total-memory or maximum-capacity conclusions. The benchmark
runner's descriptor limit applies only to its own child processes.

## Peer policy and TLS

Private, loopback, link-local and multicast peers are blocked by default.
An IPv6 instance relays only to global unicast addresses (`2000::/3`), and
within that refuses `2001::/23` (including Teredo), the documentation range
`2001:db8::/32`, 6to4 `2002::/16`, and `3ff0::/12`, which holds the
documentation range `3fff::/20` and has no other assignment. This also refuses IPv4-mapped and IPv4-compatible
addresses and the NAT64 prefixes `64:ff9b::/96` and `64:ff9b:1::/48`, which a
translator would turn into IPv4 destinations. A network-specific NAT64 prefix
inside an operator's own global range cannot be recognised: do not give an
IPv6 relay host a route through one.
The CLI's `--allow-loopback-peers` exists for generated local tests and
requires a loopback-only listener. It is not a public deployment option.
Do not relax peer restrictions to work around a reachability problem.
Two allocations on the same relay reach each other by their advertised
addresses without the router: see [Mapped ports](mapped-ports.md).

A host with several public addresses, which is ordinary with IPv6, has
addresses that are neither its relay address nor in a refused range. A peer
there would let a client with valid credentials reach the host's own UDP
services from a local source address. CreatePermission and ChannelBind
therefore refuse, with 403, any public address the host would deliver to
itself. The relay asks the system's routing table once for each new address
in such a request and sends nothing to do so. If the lookup itself cannot be
made, for instance because the process has no descriptor left, the address is
refused. The relay and advertised addresses are not looked up: they stay
reachable on live allocations' ports only. There is no option to turn this
off. The check sees the host the relay
runs on: a relay in a container with its own network namespace does not see
the addresses of the machine around it.

TLS requires `--features tls`, an explicit listener and operator-provided
PEM certificate/key files. Use a certificate trusted by the intended
clients. The relay does not renew a certificate, but it serves a renewed one
without a restart: `spry-turn serve` compares both files' size and
modification time every five seconds and reads them again when either has
changed, and the embedded relay of `spry-node` does the same when a
connection arrives. Connections that start afterwards get the new
certificate; open ones and their allocations are untouched. Files that are
missing, unreadable or do not match each other are refused, the previous
certificate stays in use, and `spry-turn serve` says so once on stderr. Replace
the two files together, for example by writing new files and renaming them
into place, so that the relay is not left waiting between one file and the
other. Local browser tests
bypass trust for their generated certificate and do not qualify public PKI.

TLS protects client-to-relay transport. It does not turn arbitrary forwarded
payloads into end-to-end encrypted media; the endpoint protocol owns that.

## Lifecycle and observability

The CLI runs in the foreground and emits startup/errors to stderr. It has
no daemonisation, HTTP health endpoint, admin UI, per-client access log or
recording feature. An embedding host can read aggregate `Server::stats()`
and `allocation_count()`; no remote metrics exporter is included.

`spry-turn serve --stats-interval SECONDS` (1 to 86,400, off by default)
writes one line to stderr at that interval: `spry-turn stats ` followed by a
JSON object holding the counters of `relay_metrics()`. They are totals and
gauges for the whole relay. The line contains no address, username, peer or
payload, and nothing is written between intervals.

Use the operator's process supervision and restrictive environment/file
permissions. Stop a local instance with Ctrl-C. Restart closes existing
allocations; graceful drain and live configuration reload are not present.
See [security](../SECURITY.md), [qualification](../GOALS.md) and the
[transport position](legal/transport-position.md) for the remaining boundaries.
