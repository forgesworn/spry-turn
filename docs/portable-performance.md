# Portable relay comparison, 20 December 2026

At **512 allocations with live access checks** on an M4 Max, CPU time per
verified forward fell by **47.5% for UDP and 43.3% for TCP**. Median paired
delivery rates rose 42.4% and 55.3% respectively. Each of the eight pairs
delivered more packets per second with less CPU per packet and lower p99
round-trip time. These are generated loopback workloads. They cannot
establish a call limit or a general improvement in jitter.

The first comparison and the follow-up used the same 0.5.3 baseline and
loader. The follow-up also changes TLS storage and writes. The M4 results
below cover the updated code unless marked otherwise. The earlier M1
results remain separate.

## What changed

- The keeper and supervised relay now publish login changes to the forwarding
  loop. It checks each payload and authenticated request against the live
  authoriser. Idle allocations are scanned after a notification or on a
  50 ms deadline. A host supplying a callback without a change flag keeps
  the original per-poll scan.
- Transport gauges update on allocation and removal. Reading them costs
  the same regardless of the number of active allocations.
- Newly accepted streams have zero application buffer capacity until first
  use. The previous pair of 4 KiB reservations cost 4 MiB of capacity across
  512 idle connections. Socket, connection and TLS state still consume memory.
- In the follow-up, only TLS connections allocate a rustls connection.
  The optional field in a TCP table entry went from 1,168 to 8 bytes on
  this arm64 build. A TLS connection pays for a separate allocation.
  When no plaintext is waiting, rustls accepts replies directly and Spry
  queues only the suffix it could not accept. The queue limits still apply.
- A busy UDP or accept socket yields after 32 attempts. Pending work resumes
  on the next poll even if the operating system sends no new readiness event.
- No assembly, new dependency, protocol change or higher resource limit is
  required by the forwarding loop.

## M4 Max results

Each number is the median of the percentage changes within matched pairs.
CPU is server CPU time per verified forward. RSS is server resident memory
while allocations remain open. RTT is the round-trip time during load.
Higher delivery rates and lower CPU, RSS and RTT are preferable. Controls
ran the same baseline executable twice. Each profile used four pairs,
except the 16-client TLS rows with eight. The links for these TLS rows
open the first of four blocks.

| Client transport and host | Allocations | Bytes × window | Packets/s | CPU | RSS | RTT p50 | RTT p99 |
|---|---:|---:|---:|---:|---:|---:|---:|
| [UDP, live policy](evidence/portable-20261220/m4/streams/udp-512-policy.json) | 512 | 160 × 1 | +42.4% | −47.5% | +1.2% | −39.8% | −23.7% |
| [TCP, live policy](evidence/portable-20261220/m4/streams/tcp-512-policy.json) | 512 | 160 × 1 | +55.3% | −43.3% | −44.9% | −26.8% | −25.5% |
| [UDP, live policy](evidence/portable-20261220/m4/smaller/udp-128-policy.json) | 128 | 160 × 1 | +19.0% | −21.5% | +2.4% | −18.4% | −11.6% |
| [TCP, live policy](evidence/portable-20261220/m4/smaller/tcp-128-policy.json) | 128 | 1200 × 8 | +1.9% | −2.1% | −22.2% | −0.1% | −13.3% |
| [TCP, standalone](evidence/portable-20261220/m4/streams/tcp-512.json) | 512 | 1200 × 1 | +1.2% | −1.2% | −35.5% | +0.3% | +1.6% |
| [TCP, standalone](evidence/portable-20261220/m4/smaller/tcp-128.json) | 128 | 160 × 1 | +7.3% | −6.5% | −26.2% | −8.8% | −3.0% |
| [UDP, standalone](evidence/portable-20261220/m4/smaller/udp-128.json) | 128 | 1200 × 8 | +4.2% | −4.1% | −1.2% | −3.8% | −1.7% |
| [TLS, standalone](evidence/portable-20261220/m4/streams/tls-256.json) | 256 | 1200 × 1 | −0.7% | −0.1% | −20.1% | +1.9% | +2.0% |
| [TLS, standalone](evidence/portable-20261220/m4/final-tls/tls-16-1-candidate.json) | 16 | 160 × 1 | +0.3% | −0.2% | −4.2% | 0.0% | +0.7% |
| [TLS, control](evidence/portable-20261220/m4/final-tls/tls-16-1-parent.json) | 16 | 160 × 1 | +0.2% | −0.5% | +1.1% | −0.6% | −2.1% |
| [TCP, live policy control](evidence/portable-20261220/m4/smaller/tcp-128-control.json) | 128 | 1200 × 8 | +1.0% | −1.2% | +3.7% | −0.5% | −0.6% |
| [UDP, standalone control](evidence/portable-20261220/m4/smaller/udp-128-control.json) | 128 | 1200 × 8 | −1.7% | +1.7% | +1.2% | −0.8% | −0.4% |

At 512 live-policy allocations the median loaded RSS readings were 10.21
and 5.62 MiB for TCP and 3.95 and 3.98 MiB for UDP. At 256 standalone TLS
allocations they were 12.54 and 9.99 MiB. RSS excludes kernel socket memory.
These absolute medians can differ from the within-pair ratios.

The 29.3% TLS slowdown in the original busy M1 comparison did not repeat
on the M4. Even the [initial candidate](evidence/portable-20261220/m4/initial-tls/tls-16-1-candidate.json)
measured +0.4% median delivery rate alongside a
[control](evidence/portable-20261220/m4/initial-tls/tls-16-1-parent.json)
of 0.0%. The updated build's first two pairs were 31.9% and 27.2% slower,
and the other six ranged from −5.2% to +8.6%. All eight used less memory.
There is no clear TLS throughput win or evidence that the storage changes
fixed the earlier timing result.

The same arm64 executables ran on both Macs. Their SHA-256 hashes were
checked before and after the M4 run. The M4 had 16 logical CPUs. The
[host samples](evidence/portable-20261220/m4/host.json) record the second
CPU reading from `top -l 2 -s 1 -n 0` before each comparison file and
at the end of the main run. Idle CPU ranged from 40.6% to 83.4% with
a median of 77.9%. Other workloads continued throughout.

### Paced traffic on the M4

Each row covers four pairs. For each allocation, the loader recorded the
absolute difference between consecutive RTTs. The p99 of those changes
includes client scheduling, the echo and both relay directions. It cannot
measure one-way RTP jitter. A missed slot means the loader started at
least one interval late. It still sent and checked the packet. The last
column shows whether every run missed at most 1% of slots.

| Transport and allocations | Round trips/s | RTT p99 | RTT change p99 | Late baseline | Late candidate | Within 1% |
|---|---:|---:|---:|---:|---:|---|
| [UDP 2, live policy](evidence/portable-20261220/m4/paced/udp-policy-final.json) | 100 | −29.0% | −30.9% | 3/3200 | 1/3200 | Yes |
| [TLS 2](evidence/portable-20261220/m4/paced/tls-plain-final.json) | 100 | +15.3% | +29.9% | 2/3200 | 3/3200 | Yes |
| [TLS 2, control](evidence/portable-20261220/m4/paced/tls-plain-parent.json) | 100 | +2.1% | −7.5% | 0/3200 | 2/3200 | Yes |
| [TLS 2, repeat](evidence/portable-20261220/m4/tls-repeat/tls-2-1-final.json) | 100 | +1.5% | +20.4% | 6/3200 | 9/3200 | Yes |
| [TLS 2, repeat control](evidence/portable-20261220/m4/tls-repeat/tls-2-1-parent.json) | 100 | +29.5% | +42.0% | 7/3200 | 15/3200 | No |
| [UDP 8, live policy](evidence/portable-20261220/m4/smaller/udp-8-paced.json) | 400 | −25.7% | −31.3% | 360/9600 | 251/9600 | No |
| [TLS 16](evidence/portable-20261220/m4/streams/tls-16-paced.json) | 400 | −24.8% | −24.8% | 437/9600 | 351/9600 | No |
| [UDP 32, live policy](evidence/portable-20261220/m4/smaller/udp-32-paced.json) | 2000 | +6.1% | +5.2% | 34/32000 | 2028/32000 | No |
| [UDP 32, repeat](evidence/portable-20261220/m4/udp-repeat/udp-32-1-final.json) | 2000 | −11.5% | −18.8% | 1687/32000 | 1538/32000 | No |
| [UDP 32, repeat control](evidence/portable-20261220/m4/udp-repeat/udp-32-1-parent.json) | 2000 | +43.5% | +35.0% | 931/32000 | 2028/32000 | No |

With two allocations at 50 round trips/s each, round-trip variation fell
for UDP and rose for TLS on both TLS comparisons. The repeated control
varied more than either TLS result. Treat the TLS increase as unresolved.
At 2,000 round trips/s, one candidate run accounted for 1,986 of the initial
2,028 late sends. The repeat interleaved comparison and control in two
blocks, with the control first in block two. Both missed too many slots
to attribute that delay to the relay. Links for repeats open block one.

## Initial M1 comparison

Each percentage is the median of eight within-pair changes from the baseline
across two independent passes. Both used byte-identical binaries for each
role. The first link in each row opens the first pass. The second opens
the repeat.
Higher delivery rates and lower CPU, resident memory (RSS) and round-trip
times (RTT) are desirable. CPU is measured per verified packet forwarded.
RSS is measured while all allocations are still open. The two controls ran
the **same baseline executable** on both sides.

| Client transport and host | Allocations | Bytes × window | Packets/s | CPU | RSS | RTT p50 | RTT p99 |
|---|---:|---:|---:|---:|---:|---:|---:|
| [UDP, live policy](evidence/portable-20261220/udp-512-policy.json) · [repeat](evidence/portable-20261220/repeat/udp-512-policy.json) | 512 | 160 × 1 | +58.7% | −58.2% | −3.6% | −47.9% | −57.8% |
| [TCP, live policy](evidence/portable-20261220/tcp-512-policy.json) · [repeat](evidence/portable-20261220/repeat/tcp-512-policy.json) | 512 | 160 × 1 | +51.5% | −55.3% | −36.9% | −45.1% | −16.7% |
| [UDP, live policy](evidence/portable-20261220/udp-128-policy.json) · [repeat](evidence/portable-20261220/repeat/udp-128-policy.json) | 128 | 160 × 1 | +9.2% | −27.5% | 0.0% | −11.4% | −0.1% |
| [TCP, live policy](evidence/portable-20261220/tcp-128-policy.json) · [repeat](evidence/portable-20261220/repeat/tcp-128-policy.json) | 128 | 1200 × 8 | −11.9% | −4.2% | −19.7% | +4.9% | +41.2% |
| [TCP, standalone](evidence/portable-20261220/tcp-128.json) · [repeat](evidence/portable-20261220/repeat/tcp-128.json) | 128 | 160 × 1 | +0.7% | +1.1% | −23.7% | +2.9% | +4.6% |
| [UDP, standalone](evidence/portable-20261220/udp-128.json) · [repeat](evidence/portable-20261220/repeat/udp-128.json) | 128 | 1200 × 8 | −15.9% | +4.7% | 0.0% | −5.2% | +61.4% |
| [TLS, standalone](evidence/portable-20261220/tls-16.json) · [repeat](evidence/portable-20261220/repeat/tls-16.json) | 16 | 160 × 1 | −29.3% | +14.3% | −1.3% | +30.3% | +55.0% |
| [TCP, live policy control](evidence/portable-20261220/tcp-128-control.json) · [repeat](evidence/portable-20261220/repeat/tcp-128-control.json) | 128 | 1200 × 8 | −22.1% | +12.6% | −1.1% | +11.1% | +75.2% |
| [UDP, standalone control](evidence/portable-20261220/udp-128-control.json) · [repeat](evidence/portable-20261220/repeat/udp-128-control.json) | 128 | 1200 × 8 | −1.0% | +6.2% | 0.0% | +8.2% | +22.9% |

At 512 allocations, the two passes measured UDP throughput gains of 63.6%
and 48.9% and TCP gains of 58.4% and 34.3%. CPU cost per packet fell by
48.5–64.6% across the eight UDP pairs and 42.8–61.1% across the eight TCP
pairs. TCP loaded RSS fell in all eight pairs. UDP peak sampled RSS rose
4.4% on the median despite a lower loaded reading.

The host was busy. One-minute load averages sampled around the runs ranged
from 11.4 to 30.0. The same TCP candidate with 128 allocations ranged from
22,862 to 233,589 packets/s. The same-build TCP control showed an apparent
22.1% slowdown. Standalone UDP throughput moved from −41.9% on the first
pass to +35.3% on the repeat. These controls illustrate variability without
ruling out regressions.

### Checking the earlier TLS slowdown

The 16-client TLS workload delivered 28.3% fewer packets per second in the
first pass and 29.3% fewer on repeat. It was slower in seven of eight pairs.
A separate [shorter comparison](evidence/portable-20261220/tls-16-short.json)
used eight pairs with a one-second and 5,000 round-trip floor. It showed
6.6% lower throughput and 5.8% higher CPU per forward. Its
[same-build control](evidence/portable-20261220/tls-16-short-control.json)
showed a 9.3% apparent throughput gain.

The [interleaved repeat](evidence/portable-20261220/initial-tls/tls-16-1-candidate.json)
and [control](evidence/portable-20261220/initial-tls/tls-16-1-parent.json) used the
same executable hashes and the original three-second and 50,000 round-trip
floors. Each block contained two comparisons and two identical-baseline
pairs. Blocks one and three started with the comparison, two and four
with the control. The candidate's median throughput change was +3.1%
and CPU per forward changed by +0.2%. RTT p99 rose 38.2%. The control
alone produced +22.7% throughput and −31.1% RTT p99. The initial slowdown
did not repeat consistently. These results cannot exclude a regression.

### Paced UDP and variation

A single worker used an absolute send schedule and window one. For each
allocation the loader recorded the absolute difference between consecutive
RTTs. The p99 of those changes includes client and echo scheduling and both
relay directions. It cannot measure one-way RTP jitter.

| Live policy, 160 bytes | Target round trips/s | CPU | RTT p99 | RTT change p99 | Missed slots, baseline | Missed slots, candidate |
|---|---:|---:|---:|---:|---:|---:|
| [8 allocations](evidence/portable-20261220/udp-8-paced.json) · [repeat](evidence/portable-20261220/repeat/udp-8-paced.json) | 400 | −3.0% | +42.6% | +71.4% | 821 / 19,200 | 1,405 / 19,200 |
| [32 allocations](evidence/portable-20261220/udp-32-paced.json) · [repeat](evidence/portable-20261220/repeat/udp-32-paced.json) | 2,000 | −9.8% | −19.4% | −23.9% | 28,362 / 64,000 | 28,388 / 64,000 |

A slot counts as missed when dispatch was at least one interval late.
The loader still sent and verified each packet. Both profiles missed too
many deadlines for a reliable fixed-rate comparison. The raw records
include schedule-to-completion p99 and dispatch lateness.

## Stream follow-up

Four short exploratory comparisons
isolated the storage and write changes against the initial candidate. Each
used four pairs, 1,200-byte packets, window one, at least one second and
6,000 round trips. [Moving TLS state out of the table](evidence/portable-20261220/pilots/candidate-boxed-tcp-512.json) reduced loaded RSS
in all four plain TCP pairs at 512 allocations, with a median change of
−9.0%. TCP throughput fell 38.6% in that short trial. At 256 TLS
allocations the [same storage change](evidence/portable-20261220/pilots/candidate-boxed-tls-256.json) raised loaded RSS by 3.7%. The
[direct write](evidence/portable-20261220/pilots/candidate-direct-tls-256.json) on its own reduced loaded RSS by 2.3%. [Together](evidence/portable-20261220/pilots/candidate-both-tls-256.json) they raised
loaded RSS by 2.6% and reduced peak sampled RSS by 4.3%. Some runs ended
before the first latency sample. These exploratory builds precede final
formatting. Use the longer comparisons against 0.5.3 for the current code.

### M1 after both changes

These are the medians of four pairs for each larger population and eight
for each 16-client TLS comparison. Each used a window of one. The TLS
links open the first of the four interleaved blocks for that arm.

| Client transport and host | Allocations | Bytes | Packets/s | CPU | RSS | RTT p50 | RTT p99 |
|---|---:|---:|---:|---:|---:|---:|---:|
| [UDP, live policy](evidence/portable-20261220/final/udp-512-policy.json) | 512 | 160 | +112.0% | −60.3% | +2.0% | −45.8% | −53.7% |
| [TCP, live policy](evidence/portable-20261220/final/tcp-512-policy.json) | 512 | 160 | +63.4% | −54.6% | −52.3% | −21.0% | −6.6% |
| [TCP, standalone](evidence/portable-20261220/final/tcp-512.json) | 512 | 1200 | +54.6% | +2.3% | −36.8% | −37.4% | −81.1% |
| [TLS, standalone](evidence/portable-20261220/final/tls-256.json) | 256 | 1200 | +2.1% | −1.3% | −19.3% | +7.9% | +25.1% |
| [TLS, standalone](evidence/portable-20261220/final/tls-check/tls-16-1-candidate.json) | 16 | 160 | +6.5% | −5.4% | −4.5% | −8.7% | −0.1% |
| [TLS, identical baseline](evidence/portable-20261220/final/tls-check/tls-16-1-parent.json) | 16 | 160 | −13.6% | +4.9% | +2.2% | +6.8% | +18.1% |

The host was still busy. One UDP pair measured +541% throughput, and
individual TLS throughput changes at 16 clients ranged from −15% to
+183%. The measured CPU cost per forward fell in every live-policy pair,
and every 512-client TCP or 256-client TLS pair had lower loaded RSS.
The [paced TLS run](evidence/portable-20261220/final/tls-16-paced.json)
missed 2,213 of 9,600 sends on the baseline and 1,719 on the candidate at
400 round trips/s. These misses preclude a fixed-rate timing claim.

## Reproduce

Use the v0.5.4 checkout with its Git history. The baseline is
`836332bf714eb4a878fb89737cad0fb3943a50b0`. The measured revision is
`d5d5985ed83b928827dc274b406833098e92d484`, before the release version bump. The measurement harness uses POSIX process accounting
on macOS or Linux, Python 3, Git, tar, OpenSSL and a native Rust toolchain.
The relay itself has no new platform requirements.

```sh
python3 -B scripts/portable-matrix.py --recorded --tls-check --output .local/final-tls
python3 -B scripts/portable-matrix.py --recorded --stream-check --output .local/final-streams
python3 -B scripts/portable-matrix.py --recorded --smaller --output .local/smaller
python3 -B scripts/portable-matrix.py --recorded --low-rate --output .local/low-rate
python3 -B scripts/portable-matrix.py --recorded --paced-check --output .local/paced-check
python3 -B scripts/compare-pair.py summary .local/paced-check/udp-32-*-final.json
python3 -B scripts/compare-pair.py summary .local/final-tls/*-candidate.json
python3 -B scripts/compare-pair.py summary .local/final-tls/*-parent.json
python3 -B scripts/portable-matrix.py --initial --output .local/portable-run
python3 -B scripts/portable-matrix.py --initial --output .local/portable-repeat
python3 -B scripts/portable-matrix.py --initial --short-tls --output .local/portable-short-tls
python3 -B scripts/portable-matrix.py --initial --tls-check --output .local/initial-tls
python3 -B scripts/compare-pair.py summary .local/portable-run/tcp-512-policy.json .local/portable-repeat/tcp-512-policy.json
cargo test --locked -p spry-turn --features tls --lib
cargo test --locked -p spry-service --lib node_profile
cargo test --locked -p spry-service --test supervised a_supervised_node_answers_room_grants
```

The [matrix runner](../scripts/portable-matrix.py) refuses to overwrite an
existing output directory. The optional `--initial` flag applies a
[small patch](evidence/portable-20261220/initial.patch) to the temporary
release sources only and checks the result against the original source
hash. Use `--recorded` for the final measured version. Omit both source
flags to compare the working tree with the baseline. The runner prepares
both source trees in temporary storage, reuses the checkout's Cargo target
and builds both relays with locked release settings and TLS. An initial
reproduction attempt stopped before measurement when Cargo reused one
executable for both revisions. Fresh extraction times force each rebuild.
The runner still refuses identical parent and candidate binaries. The baseline host
uses the same [loopback fixture](../examples/profile_server.rs) with the
new notification call omitted. Source IDs hash the Cargo manifest and lock,
sorted relay Rust sources excluding test modules, the respective fixture
and the common [loader](../examples/load.rs). Binary hashes and
architectures are in each receipt. Rust 1.94.1 on Apple M1 macOS arm64
built all the executables without CPU-specific tuning flags. The M4 ran
the same builds from temporary storage. Its smaller workload group
omitted the 512-client and TLS rows already covered by the other groups.

The live-policy fixture uses generated usernames, a read-locked map, expiry
checks and a metrics read after each poll. It isolates forwarding with a
stable policy. It excludes signalling, credential issuance, membership
changes and network impairment. In particular the baseline measures the
cost of an existing embedding authoriser. Supervised 0.5.3 itself lacked
immediate revocation.

The [comparison script](../scripts/compare-pair.py) alternates AB, BA, AB,
BA. The main closed-loop profiles use four workers for at least three
seconds and at least 50,000 round trips. The 512-allocation live-policy
and 256-allocation TLS profiles use a floor of 30,000. Loaded RTT
samples every 64th packet per allocation. Paced runs observe every trip.
Each worker retains at most 4,096 samples per distribution. The client
leg uses the indicated transport and the peer leg uses UDP. The server's
CPU time includes startup, allocation, warm-up, probes and inspection.
Its denominator includes verified forwards in both directions during
warm-up, the 2,000 preliminary round trips and measured traffic. Process
RSS excludes kernel socket memory. Peak RSS is sampled at 50 ms intervals.

The `summary` command checks the delivery counts, pair order, TLS
negotiation, build identities and workload before pooling the ratios.
It reports unavailable percentages for missing latency samples or zero
denominators. A paced comparison is diagnostic if any run misses more
than 1% of its slots, the threshold used in the sparse TCP qualification.

Across the initial matrices, controls, pilots and follow-ups, 568 socket
runs verified 126,788,234 forwards including warm-up and probes. The M4
accounted for 72,262,250 of them across 224 runs. No loader recorded a
sequence or payload error. Loopback delivery cannot
establish WAN behaviour or performance on Windows, Linux or Android.

## Reliability checks

The separate [stress run](evidence/portable-20261220/stress.json) made
7,897 allocations over 987 churn rounds with eight relay ports. It checked
credential expiry and replacement, slow clients, a seeded loss and delay
proxy, and recovery after 10,000 control requests. Open descriptors returned
to nine. The 60-second churn phase is too short to establish long-term
memory stability. Run it after the matrix with a fresh output path.
The [updated build](evidence/portable-20261220/final/stress.json) passed
a 15-second churn phase with 2,129 allocations and returned to nine
descriptors. Both stress runs include deliberate packet loss in the
impaired-network phase, separate from the throughput counts above.

```sh
python3 -B tests/stress.py --tls --seconds 60 --output .local/portable-stress.json
python3 -B tests/interop.py --tls
python3 -B tests/browser.py --tls --relay-ports 49160:49191
```

The supervised integration test uses two rooms on one device. It verifies
traffic before removal, rejection of the cached login and reuse of the
released port while the second room still forwards. Unit tests cover
same-second device readmission, vouch expiry, the login cap and removal
during a router mapping change. The socket tests also exercise a quiet
stream alongside a busy UDP listener and peer returns after a forced yield.

## Platform checks

| Target | Local evidence |
|---|---|
| macOS arm64 | 348 all-feature Rust tests passed, one host-route test ignored. Minimal and TLS-only suites passed. All 42 independent socket tests passed. Chromium relayed generated audio, video and data over UDP, TCP and TLS. |
| Linux x86-64 and arm64 | Both TLS-enabled executables cross-built with Cargo Zigbuild. |
| Windows x64 | Both TLS-enabled executables cross-built for the GNU target. The MSVC release target still needs its native CI run. |
| Android arm64-v8a and x86_64 | The release-FFI build with NDK 27.1.12297006 passed C and JNI export, dependency and 16 KiB alignment checks on both ABIs. |
| WebAssembly | The codec ran in Node and reused one million packets without memory growth. |

One Python fixture test for a child that writes a partial startup line took
4.81 seconds on the busy M1, exceeding its four-second limit. The full
42-test suite then passed unchanged. The TLS socket test forces a blocked
writer and a partial write, checks the queued suffix, then verifies byte
order after the client starts reading again.

The Linux, Windows and Android checks cover compilation and binary format.
Runtime testing on those targets and a quiet-host network comparison
remain open. No dependency manifest or lockfile changed.
