//! One non-blocking event loop, bounded per-allocation sockets and state.
use crate::{
    auth,
    limits::{Bucket, SWEEP_INTERVAL, SourceTable, Stats},
    wire::{self, *},
};
use mio::{
    Events, Interest, Poll, Token,
    net::{TcpListener, TcpStream, UdpSocket},
};
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::HashSet,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const UDP: Token = Token(0);
const TCP: Token = Token(1);
const TLS: Token = Token(2);
const WAKER: Token = Token(5);
const LOCAL_UDP: Token = Token(9);
const LOCAL_TCP: Token = Token(13);
const MAX_PACKET: usize = 65_536;
const HEADROOM: usize = 64;
const MAX_QUEUE: usize = 131_072;

/// Live, host-owned admission for a short-lived TURN username. A host must
/// return promptly and deny when its authorisation state is unavailable.
pub type CredentialAuthorizer = Arc<dyn Fn(&str) -> bool + Send + Sync>;
// Keep ordinary control replies admissible when relayed UDP fills the queue.
// Control traffic retains the full queue cap and its existing close policy.
const STREAM_CONTROL_RESERVE: usize = 1024;
const MAX_PEERS: usize = 32;
// Charge attempts, including rejected packets and interrupted system calls.
const SOCKET_ATTEMPTS_PER_TURN: usize = 32;
const STREAM_READS_PER_TURN: usize = 16;
const STREAM_BYTES_PER_TURN: usize = MAX_QUEUE;
const STREAM_FRAMES_PER_TURN: usize = 64;
/// Control requests a client with a live allocation may always make, apart
/// from the budget every source shares. Enough for refreshes, permissions and
/// channel binds during ICE; small enough to bound integrity checks.
const ALLOCATION_REQUESTS_PER_SECOND: u64 = 10;
const ALLOCATION_REQUEST_BURST: u64 = 30;
/// Control requests from sources the relay can reach back: TCP and TLS
/// connections, loopback, and UDP requests carrying a nonce this relay issued
/// to that address. They share one budget. Each source has a soft allowance
/// within it: a source over its allowance may still use what the budget
/// holds above a reserve, so one address on its own can use the whole
/// refill, but sources within their allowance are served first and cannot be
/// displaced below the reserve. One address can use its allowance plus the
/// budget above the reserve at once (4,000 requests), as a single shared
/// budget of the same size allowed.
const VERIFIED_REQUESTS_PER_SECOND: u64 = 2000;
const VERIFIED_REQUEST_BURST: u64 = 6000;
const VERIFIED_RESERVE: u64 = 2000;
const VERIFIED_SOURCE_PER_SECOND: u64 = 20;
const VERIFIED_SOURCE_BURST: u64 = 40;
/// Other UDP requests, which carry no nonce for the sender's address, share a
/// second budget. Each address (IPv6: each /64) is held to a small allowance
/// within it, whatever the budget holds. A browser starts every new TURN port
/// without a nonce (one port per peer connection, per network and per ICE
/// restart) and also sends STUN Binding requests, which never carry one, from
/// the same ports. In a KithMoot test each port sent about three of each, so
/// renewals arrive in bursts from one address, and devices behind one address
/// share the allowance. 20 a second (the verified
/// per-source rate) with a burst of 100 admits such a burst. It also bounds
/// what one address can have reflected at a spoofed victim: 20 challenges a
/// second, burst 100, each 88 bytes plus the realm (100 with the default).
const UNVERIFIED_REQUESTS_PER_SECOND: u64 = 2000;
const UNVERIFIED_REQUEST_BURST: u64 = 2000;
const UNVERIFIED_SOURCE_PER_SECOND: u64 = 20;
const UNVERIFIED_SOURCE_BURST: u64 = 100;
/// Slots in each per-source table. Sources whose hashes collide share one
/// allowance; the tables are allocated once and never grow.
const SOURCE_SLOTS: usize = 4096;
// Coalesce only already queued plain TCP peer returns. Flush within the current
// receive dispatch, never wait for a later packet or timer to fill a batch.
const TCP_RETURN_BATCH_FRAMES: usize = 16;
const TCP_RETURN_BATCH_BYTES: usize = 16_384;

struct TcpReturnBatch {
    enabled: bool,
    frames: usize,
    bytes: usize,
    payload_bytes: usize,
}

impl TcpReturnBatch {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            frames: 0,
            bytes: 0,
            payload_bytes: 0,
        }
    }
}

struct PeerReturnDispatch {
    first_accepted: bool,
    batch_started: bool,
    lent_output: bool,
    batch: TcpReturnBatch,
}

impl PeerReturnDispatch {
    fn new() -> Self {
        Self {
            first_accepted: false,
            batch_started: false,
            lent_output: false,
            batch: TcpReturnBatch::new(false),
        }
    }
}

fn local_bridge_address(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if v.octets()[0] == 127 && (64..=127).contains(&v.octets()[1]))
}

/// Maximum explicit local/advertised UDP port pairs accepted by one server.
pub const MAX_RELAY_PORT_MAPPINGS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayPortMapping {
    pub local_port: u16,
    pub advertised_port: u16,
}

#[derive(Clone)]
pub struct Config {
    pub listen: SocketAddr,
    /// Optional loopback-only UDP/TCP listener for same-host clients when
    /// the primary listener binds a tunnel or translated interface.
    pub local_listen: Option<SocketAddr>,
    pub relay_ip: IpAddr,
    /// Inclusive UDP peer-relay range. None retains OS-assigned ephemeral ports.
    /// A configured range never falls back to an ephemeral port on exhaustion.
    pub relay_port_range: Option<(u16, u16)>,
    /// Explicit bounded UDP port pairs, mutually exclusive with a relay range.
    /// None retains range/ephemeral behaviour; Some must contain 1..=1024 pairs.
    /// Translation requires an explicit advertised_ip different from relay_ip.
    pub relay_port_mappings: Option<Vec<RelayPortMapping>>,
    pub advertised_ip: Option<IpAddr>,
    pub realm: String,
    pub secret: Vec<u8>,
    /// Explicit local testing opt-in, never enabled by default.
    pub allow_loopback_peers: bool,
    /// Explicit local bridge domain: 127.64.0.0/10 on the configured relay ports.
    /// The client listener is a concrete IPv4 address; the bridge owns peer transport.
    pub local_peer_bridge: bool,
    /// Authorised virtual peer aliases, changed by the embedding bridge host.
    pub bridge_peer_ips: HashSet<std::net::Ipv4Addr>,
    pub max_allocations: usize,
    pub max_per_user: usize,
    pub max_connections: usize,
    /// Maximum lease returned by Allocate or Refresh, in seconds (1..=3600).
    /// This never extends the authenticated username's own expiry.
    pub max_allocation_lifetime: u32,
    /// Aggregate bytes across both directions per allocation.
    pub bytes_per_second: u64,
    /// Relayed payload bytes per second, both directions, summed over every
    /// allocation. None leaves the total unlimited; Some must be non-zero.
    /// The per-allocation limit still applies first.
    pub aggregate_bytes_per_second: Option<u64>,
    /// Optional live admission check for issued usernames. The host must keep
    /// this callback bounded and non-blocking. Losing its state must deny.
    pub credential_authorizer: Option<CredentialAuthorizer>,
    #[cfg(feature = "tls")]
    pub tls: Option<(SocketAddr, Arc<rustls::ServerConfig>)>,
}

impl Config {
    fn is_dynamic_peer_policy(&self, ip: IpAddr) -> bool {
        self.local_peer_bridge
            || ((self.relay_port_mappings.is_some() || !ip.is_loopback())
                && (ip == self.relay_ip || Some(ip) == self.advertised_ip))
    }
}

#[cfg(test)]
mod policy_tests;

impl Config {
    pub fn local(secret: Vec<u8>) -> Self {
        Self {
            listen: "127.0.0.1:3478".parse().expect("literal"),
            local_listen: None,
            relay_ip: "127.0.0.1".parse().expect("literal"),
            relay_port_range: None,
            relay_port_mappings: None,
            advertised_ip: None,
            realm: "spry-turn".into(),
            secret,
            allow_loopback_peers: false,
            local_peer_bridge: false,
            bridge_peer_ips: HashSet::new(),
            max_allocations: 1024,
            max_per_user: 8,
            max_connections: 256,
            max_allocation_lifetime: 3600,
            bytes_per_second: 64 * 1024 * 1024,
            aggregate_bytes_per_second: None,
            credential_authorizer: None,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
enum Client {
    Datagram(SocketAddr),
    LocalDatagram(SocketAddr),
    Stream(Token),
}

impl Client {
    fn is_datagram(self) -> bool {
        matches!(self, Self::Datagram(_) | Self::LocalDatagram(_))
    }
}

/// Aggregate relay accounting only. No client address, username or peer is
/// retained here. Stream payload accepted into a bounded output queue is
/// counted as forwarded; it is not proof of delivery to a remote application.
#[derive(Clone, Copy, Debug, Default)]
pub struct RelayMetrics {
    pub udp_allocations: usize,
    pub stream_allocations: usize,
    pub stream_connections: usize,
    pub udp_forwarded_bytes: u64,
    pub stream_forwarded_bytes: u64,
    pub forwarded_packets: u64,
    pub dropped_packets: u64,
    pub stream_errors: u64,
    pub refused_streams: u64,
    pub allocation_quota_refusals: u64,
    pub user_quota_refusals: u64,
    pub relay_bind_failures: u64,
    /// Requests refused by the budget for UDP sources without a nonce, or by
    /// a source's allowance within it.
    pub unverified_request_refusals: u64,
    /// Requests refused by the budget for TCP/TLS, loopback and nonce-bearing
    /// UDP sources, or by a source's allowance within it.
    pub verified_request_refusals: u64,
}

#[derive(Default)]
struct TransportCounters {
    udp_allocations: usize,
    udp_bytes: u64,
    stream_bytes: u64,
    stream_errors: u64,
    refused_streams: u64,
    allocation_quota_refusals: u64,
    user_quota_refusals: u64,
    relay_bind_failures: u64,
    unverified_request_refusals: u64,
    verified_request_refusals: u64,
}

/// Non-cryptographic SplitMix64 PRNG seeded once from OS randomness for
/// Data-indication STUN transaction IDs (RFCS 5766/8656 require uniqueness,
/// not secrecy, on peer-to-client indications).
struct TransactionRng {
    state: u64,
}

impl TransactionRng {
    fn new() -> io::Result<Self> {
        let mut seed = [0u8; 8];
        getrandom::fill(&mut seed).map_err(|_| io::Error::other("OS randomness unavailable"))?;
        Ok(Self {
            state: u64::from_le_bytes(seed),
        })
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn transaction(&mut self) -> [u8; 12] {
        let a = self.next_u64().to_le_bytes();
        let b = (self.next_u64() as u32).to_le_bytes();
        [
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3],
        ]
    }
}

/// Generation-tagged slots for internally assigned readiness tokens. Client
/// addresses still use a keyed map; no untrusted input is used as a slot index.
#[cfg(feature = "direct-index")]
#[derive(Default)]
struct RelaySlots {
    entries: Vec<(Token, Option<(Client, usize)>)>,
    free: Vec<usize>,
}

#[cfg(feature = "direct-index")]
impl RelaySlots {
    const BITS: usize = usize::BITS as usize / 2;
    const MASK: usize = (1usize << Self::BITS) - 1;

    fn reserve(&mut self, client: Client) -> Token {
        let index = if let Some(index) = self.free.pop() {
            self.entries[index].0.0 = self.entries[index].0.0.wrapping_add(1usize << Self::BITS);
            index
        } else {
            let index = self.entries.len();
            self.entries.push((Token((index + 1) << 2), None));
            index
        };
        self.entries[index].1 = Some((client, usize::MAX));
        self.entries[index].0
    }

    fn attach(&mut self, token: Token, alloc_slot: usize) {
        if let Some(index) = Self::index(token) {
            if let Some(entry) = self.entries.get_mut(index) {
                if entry.0 == Token(token.0 & !2) {
                    if let Some((_, slot)) = &mut entry.1 {
                        *slot = alloc_slot;
                    }
                }
            }
        }
    }

    fn index(token: Token) -> Option<usize> {
        if token.0 & 1 != 0 {
            return None;
        }
        ((token.0 & Self::MASK) >> 2).checked_sub(1)
    }

    #[cfg(test)]
    fn get(&self, token: &Token) -> Option<&Client> {
        let slot = self.entries.get(Self::index(*token)?)?;
        if slot.0 != Token(token.0 & !2) {
            return None;
        }
        slot.1.as_ref().map(|(client, _)| client)
    }

    fn get_slot(&self, token: &Token) -> Option<(Client, usize)> {
        let slot = self.entries.get(Self::index(*token)?)?;
        if slot.0 != Token(token.0 & !2) {
            return None;
        }
        slot.1
    }

    fn remove(&mut self, token: &Token) -> Option<Client> {
        let index = Self::index(*token)?;
        let slot = self.entries.get_mut(index)?;
        if slot.0 != Token(token.0 & !2) {
            return None;
        }
        let (client, _) = slot.1.take()?;
        self.free.push(index);
        Some(client)
    }
}

/// Generation-tagged connection slots whose tokens use low bits `0b11`,
/// disjoint from listeners, waker, relay tokens (`...00`), and connected UDP
/// tokens (`...10`).
#[derive(Default)]
struct ConnectionSlots {
    entries: Vec<(Token, Option<Connection>)>,
    free: Vec<usize>,
    len: usize,
}

impl ConnectionSlots {
    const BITS: usize = usize::BITS as usize / 2;
    const MASK: usize = (1usize << Self::BITS) - 1;

    fn reserve(&mut self) -> Token {
        let index = if let Some(index) = self.free.pop() {
            self.entries[index].0.0 = self.entries[index].0.0.wrapping_add(1usize << Self::BITS);
            index
        } else {
            let index = self.entries.len();
            self.entries.push((Token(((index + 1) << 2) | 3), None));
            index
        };
        self.entries[index].0
    }

    fn cancel(&mut self, token: Token) {
        if let Some(index) = Self::index(token) {
            if let Some(slot) = self.entries.get_mut(index) {
                if slot.0 == token && slot.1.is_none() {
                    self.free.push(index);
                }
            }
        }
    }

    fn fill(&mut self, token: Token, conn: Connection) {
        let index = Self::index(token).expect("reserved connection slot");
        let slot = &mut self.entries[index];
        debug_assert!(slot.0 == token && slot.1.is_none());
        slot.1 = Some(conn);
        self.len += 1;
    }

    fn index(token: Token) -> Option<usize> {
        if token.0 & 3 != 3 {
            return None;
        }
        ((token.0 & Self::MASK) >> 2).checked_sub(1)
    }

    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn contains_key(&self, token: &Token) -> bool {
        self.get(token).is_some()
    }

    fn get(&self, token: &Token) -> Option<&Connection> {
        let slot = self.entries.get(Self::index(*token)?)?;
        if slot.0 != *token {
            return None;
        }
        slot.1.as_ref()
    }

    fn get_mut(&mut self, token: &Token) -> Option<&mut Connection> {
        let slot = self.entries.get_mut(Self::index(*token)?)?;
        if slot.0 != *token {
            return None;
        }
        slot.1.as_mut()
    }

    fn remove(&mut self, token: &Token) -> Option<Connection> {
        let index = Self::index(*token)?;
        let slot = self.entries.get_mut(index)?;
        if slot.0 != *token {
            return None;
        }
        let conn = slot.1.take()?;
        self.len -= 1;
        self.free.push(index);
        Some(conn)
    }

    #[cfg(test)]
    fn keys(&self) -> impl Iterator<Item = &Token> {
        self.entries
            .iter()
            .filter_map(|(token, conn)| conn.as_ref().map(|_| token))
    }

    fn iter(&self) -> impl Iterator<Item = (&Token, &Connection)> {
        self.entries
            .iter()
            .filter_map(|(token, conn)| conn.as_ref().map(|conn| (token, conn)))
    }

    #[cfg(test)]
    fn values(&self) -> impl Iterator<Item = &Connection> {
        self.entries.iter().filter_map(|(_, conn)| conn.as_ref())
    }

    #[cfg(test)]
    fn values_mut(&mut self) -> impl Iterator<Item = &mut Connection> {
        self.entries
            .iter_mut()
            .filter_map(|(_, conn)| conn.as_mut())
    }
}

#[cfg(test)]
impl std::ops::Index<&Token> for ConnectionSlots {
    type Output = Connection;

    fn index(&self, token: &Token) -> &Self::Output {
        self.get(token).expect("connection token present")
    }
}

/// Slot-backed allocation table preserving fast client lookup while letting
/// readiness dispatchers index directly by slot without hashing.
#[derive(Default)]
struct AllocationStore {
    slots: Vec<Option<(Client, Allocation)>>,
    free: Vec<usize>,
    by_client: HashMap<Client, usize>,
    len: usize,
}

impl AllocationStore {
    fn insert_with_slot(
        &mut self,
        client: Client,
        allocation: Allocation,
    ) -> (usize, Option<Allocation>) {
        if let Some(&slot) = self.by_client.get(&client) {
            let old = self.slots[slot]
                .replace((client, allocation))
                .map(|(_, a)| a);
            return (slot, old);
        }
        let slot = if let Some(slot) = self.free.pop() {
            self.slots[slot] = Some((client, allocation));
            slot
        } else {
            let slot = self.slots.len();
            self.slots.push(Some((client, allocation)));
            slot
        };
        self.by_client.insert(client, slot);
        self.len += 1;
        (slot, None)
    }

    #[cfg(test)]
    fn insert(&mut self, client: Client, allocation: Allocation) -> Option<Allocation> {
        self.insert_with_slot(client, allocation).1
    }

    fn remove(&mut self, client: &Client) -> Option<Allocation> {
        let slot = self.by_client.remove(client)?;
        let (_, allocation) = self.slots[slot].take()?;
        self.len -= 1;
        self.free.push(slot);
        Some(allocation)
    }

    fn slot_of(&self, client: &Client) -> Option<usize> {
        self.by_client.get(client).copied()
    }

    fn get_slot_for_mut(&mut self, slot: usize, client: Client) -> Option<&mut Allocation> {
        let entry = self.slots.get_mut(slot)?.as_mut()?;
        if entry.0 != client {
            return None;
        }
        Some(&mut entry.1)
    }

    fn get(&self, client: &Client) -> Option<&Allocation> {
        let slot = *self.by_client.get(client)?;
        self.slots[slot].as_ref().map(|(_, allocation)| allocation)
    }

    fn get_mut(&mut self, client: &Client) -> Option<&mut Allocation> {
        let slot = *self.by_client.get(client)?;
        self.slots[slot].as_mut().map(|(_, allocation)| allocation)
    }

    fn contains_key(&self, client: &Client) -> bool {
        self.by_client.contains_key(client)
    }

    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn iter(&self) -> impl Iterator<Item = (&Client, &Allocation)> {
        self.slots.iter().filter_map(|entry| {
            entry
                .as_ref()
                .map(|(client, allocation)| (client, allocation))
        })
    }

    fn values(&self) -> impl Iterator<Item = &Allocation> {
        self.slots
            .iter()
            .filter_map(|entry| entry.as_ref().map(|(_, allocation)| allocation))
    }

    fn values_mut(&mut self) -> impl Iterator<Item = &mut Allocation> {
        self.slots
            .iter_mut()
            .filter_map(|entry| entry.as_mut().map(|(_, allocation)| allocation))
    }
}

#[cfg(test)]
impl std::ops::Index<&Client> for AllocationStore {
    type Output = Allocation;

    fn index(&self, client: &Client) -> &Self::Output {
        self.get(client).expect("allocation client present")
    }
}

struct Permission {
    ip: IpAddr,
    expires: Instant,
}
struct Channel {
    number: u16,
    peer: SocketAddr,
    expires: Instant,
    dynamic_policy: bool,
}
struct Allocation {
    socket: UdpSocket,
    #[cfg(feature = "connected-udp")]
    client_socket: Option<UdpSocket>,
    token: Token,
    bound_address: SocketAddr,
    advertised_address: SocketAddr,
    username: String,
    transaction: [u8; 12],
    expires: Instant,
    permissions: Vec<Permission>,
    channels: Vec<Channel>,
    bandwidth: Bucket,
    /// Control requests this client may make whatever other sources send.
    requests: Bucket,
}

enum StreamRead {
    Data,
    Pending,
    Closed,
    Yielded,
}

enum ScratchRead {
    Data(usize),
    Pending,
    Closed,
    Yielded,
}

struct StreamBudget {
    reads: usize,
    bytes: usize,
    frames: usize,
}

impl StreamBudget {
    fn new() -> Self {
        Self {
            reads: STREAM_READS_PER_TURN,
            bytes: STREAM_BYTES_PER_TURN,
            frames: STREAM_FRAMES_PER_TURN,
        }
    }

    fn take_read(&mut self) -> bool {
        if self.reads == 0 || self.bytes == 0 {
            return false;
        }
        self.reads -= 1;
        true
    }
}

struct Connection {
    socket: TcpStream,
    peer: SocketAddr,
    allocation: Option<usize>,
    input: Vec<u8>,
    input_offset: usize,
    output: Vec<u8>,
    written: usize,
    writable_interest: bool,
    queued: bool,
    last_active: Instant,
    created: Instant,
    #[cfg(feature = "tls")]
    // Plain TCP entries and empty map slots only need the pointer.
    tls: Option<Box<rustls::ServerConnection>>,
}

impl Connection {
    fn update_interest(
        &mut self,
        registry: &mio::Registry,
        token: Token,
        pending: bool,
    ) -> io::Result<()> {
        // Read interest stays enabled. Re-register only when backpressure
        // changes write interest, rather than making a kernel call per packet.
        if self.writable_interest != pending {
            let interest = if pending {
                Interest::READABLE | Interest::WRITABLE
            } else {
                Interest::READABLE
            };
            registry.reregister(&mut self.socket, token, interest)?;
            self.writable_interest = pending;
        }
        Ok(())
    }

    #[cfg(test)]
    fn queue(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.queue_at(bytes, Instant::now())
    }

    fn queue_at(&mut self, bytes: &[u8], now: Instant) -> io::Result<()> {
        if self.output.len() - self.written + bytes.len() > MAX_QUEUE {
            return Err(io::Error::other("stream output limit"));
        }
        if self.written != 0 && self.output.len() + bytes.len() > MAX_QUEUE {
            self.output.drain(..self.written);
            self.written = 0;
        }
        // When there is no older plaintext, let rustls accept this frame
        // directly. Keep any unaccepted suffix for the normal flush path.
        #[cfg(feature = "tls")]
        let bytes = if let Some(tls) = self.tls.as_mut().filter(|_| self.output.is_empty()) {
            match tls.writer().write(bytes) {
                Ok(n) => &bytes[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    bytes
                }
                Err(e) => return Err(e),
            }
        } else {
            bytes
        };
        self.output.extend_from_slice(bytes);
        self.last_active = now;
        Ok(())
    }

    fn read_slice(
        &mut self,
        scratch: &mut [u8],
        max_bytes: usize,
        budget: &mut StreamBudget,
        now: Instant,
    ) -> io::Result<ScratchRead> {
        loop {
            if !budget.take_read() {
                return Ok(ScratchRead::Yielded);
            }
            let capacity = max_bytes.min(scratch.len()).min(budget.bytes);
            if capacity == 0 {
                return Err(io::Error::other("stream input limit"));
            }
            let scratch = &mut scratch[..capacity];
            #[cfg(feature = "tls")]
            if let Some(tls) = &mut self.tls {
                // A prior TLS read can leave decoded records behind a yield.
                // Drain them before waiting for another socket readiness edge.
                match tls.reader().read(scratch) {
                    Ok(0) => return Ok(ScratchRead::Closed),
                    Ok(n) => {
                        budget.bytes -= n;
                        self.last_active = now;
                        return Ok(ScratchRead::Data(n));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
                if !budget.take_read() {
                    return Ok(ScratchRead::Yielded);
                }
                // Charge encrypted/control work too. A nonzero capacity keeps
                // this bounded reader from turning an exhausted budget into EOF.
                let mut socket = (&mut self.socket).take(capacity as u64);
                match tls.read_tls(&mut socket) {
                    Ok(0) => return Ok(ScratchRead::Closed),
                    Ok(n) => {
                        budget.bytes -= n;
                        tls.process_new_packets().map_err(io::Error::other)?;
                        self.last_active = now;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return Ok(ScratchRead::Pending);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
                continue;
            }
            match self.socket.read(scratch) {
                Ok(0) => return Ok(ScratchRead::Closed),
                Ok(n) => {
                    budget.bytes -= n;
                    self.last_active = now;
                    return Ok(ScratchRead::Data(n));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(ScratchRead::Pending);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(all(test, feature = "tls"))]
    fn read(&mut self, scratch: &mut [u8], budget: &mut StreamBudget) -> io::Result<StreamRead> {
        self.read_at(scratch, budget, Instant::now())
    }

    fn read_at(
        &mut self,
        scratch: &mut [u8],
        budget: &mut StreamBudget,
        now: Instant,
    ) -> io::Result<StreamRead> {
        // Leave the consumed prefix in place on a frame-budget yield; compact
        // only when another read needs space, avoiding a copy per frame.
        if self.input_offset == self.input.len() {
            self.input.clear();
        } else if self.input_offset != 0 {
            self.input.drain(..self.input_offset);
        }
        self.input_offset = 0;
        let max_bytes = MAX_QUEUE.saturating_sub(self.input.len());
        match self.read_slice(scratch, max_bytes, budget, now)? {
            ScratchRead::Data(n) => {
                self.input.extend_from_slice(&scratch[..n]);
                Ok(StreamRead::Data)
            }
            ScratchRead::Pending => Ok(StreamRead::Pending),
            ScratchRead::Closed => Ok(StreamRead::Closed),
            ScratchRead::Yielded => Ok(StreamRead::Yielded),
        }
    }

    fn flush(&mut self) -> io::Result<bool> {
        #[cfg(feature = "tls")]
        if self.tls.is_some() {
            return self.flush_tls();
        }
        while self.written < self.output.len() {
            match self.socket.write(&self.output[self.written..]) {
                Ok(0) => break,
                Ok(n) => self.written += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if self.written == self.output.len() {
            self.output.clear();
            self.written = 0;
        }
        Ok(!self.output.is_empty())
    }

    #[cfg(feature = "tls")]
    fn flush_tls(&mut self) -> io::Result<bool> {
        let tls = self.tls.as_mut().expect("TLS checked by flush");
        loop {
            while self.written < self.output.len() {
                match tls.writer().write(&self.output[self.written..]) {
                    Ok(0) => break,
                    Ok(n) => self.written += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            if self.written == self.output.len() {
                self.output.clear();
                self.written = 0;
            }
            let mut ciphertext_progress = false;
            while tls.wants_write() {
                match tls.write_tls(&mut self.socket) {
                    Ok(0) => return Ok(true),
                    Ok(_) => ciphertext_progress = true,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(true),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            if self.output.is_empty() || !ciphertext_progress || tls.is_handshaking() {
                return Ok(!self.output.is_empty());
            }
            // Draining TLS records freed its writer's bounded capacity. Retry
            // the existing application queue before waiting for another edge.
            // No new application bytes enter this call; blocked/no-progress or
            // pre-handshake states above always return to the event loop.
        }
    }
}

/// Wakes a blocked [`Server::poll_once`] call immediately, for example on
/// shutdown or a live policy or peer update.
#[derive(Clone, Debug)]
pub struct WakeHandle(Arc<mio::Waker>);

impl WakeHandle {
    pub fn wake(&self) -> io::Result<()> {
        self.0.wake()
    }
}

/// Embed this server and drive `poll_once`, or use the standalone executable.
/// No room IDs, participant list, discovery, media keys or hosted defaults.
pub struct Server {
    config: Config,
    standalone_binding: bool,
    poll: Poll,
    waker: Arc<mio::Waker>,
    events: Events,
    listener: UdpSocket,
    tcp: TcpListener,
    local_listener: Option<UdpSocket>,
    local_tcp: Option<TcpListener>,
    #[cfg(feature = "tls")]
    tls_listener: Option<TcpListener>,
    allocations: AllocationStore,
    #[cfg(not(feature = "direct-index"))]
    relays: HashMap<Token, Client>,
    #[cfg(feature = "direct-index")]
    relays: RelaySlots,
    relay_ports: HashSet<u16>,
    advertised_relay_ports: HashSet<u16>,
    /// Live allocations' advertised relay port to local relay port, and back.
    own_public_to_local: HashMap<u16, u16>,
    own_local_to_public: HashMap<u16, u16>,
    /// Live allocations keyed by advertised and bound local port for
    /// in-process hairpinning when the relay IP routes through a tunnel.
    own_public_targets: HashMap<u16, (Client, usize)>,
    own_local_targets: HashMap<u16, (Client, usize)>,
    hairpin_buf: Vec<u8>,
    next_relay_mapping: usize,
    next_relay_port: u16,
    connections: ConnectionSlots,
    // Empty storage lent to one plain TCP peer receive dispatch at a time.
    tcp_return_output: Vec<u8>,
    pending_streams: VecDeque<Token>,
    pending_io: HashSet<Token>,
    #[cfg(not(feature = "direct-index"))]
    next_token: usize,
    rng: TransactionRng,
    nonces: auth::Nonces,
    /// Budget for address-verified sources; see `admit_request`.
    requests: Bucket,
    /// Budget for UDP sources that have not shown a nonce.
    unverified: Bucket,
    verified_sources: SourceTable,
    unverified_sources: SourceTable,
    /// Seeds the hash that chooses a source's table slot.
    sources: RandomState,
    /// Origin of the nanosecond clock the per-source tables run on.
    epoch: Instant,
    sweep_at: Instant,
    policy_at: Instant,
    policy_changed: Option<Arc<AtomicBool>>,
    input: Vec<u8>,
    stats: Stats,
    transport: TransportCounters,
    /// One bucket shared by every allocation, when configured.
    aggregate: Option<Bucket>,
    /// Unix seconds of the newest allocation made from a non-local address.
    last_remote_allocation: Option<u64>,
}

/// Most connections without an allocation that one source may hold: half of
/// `max_connections`, rounded down, and at least one.
fn unauthenticated_cap(max_connections: usize) -> usize {
    (max_connections / 2).max(1)
}

/// The key under which connections and requests from one source share a cap
/// or allowance. IPv4-mapped IPv6 addresses count as IPv4, and other IPv6
/// addresses are grouped by /64, matching how the service groups callers for
/// its own rate limits.
fn connection_source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        ip => ip,
    }
}

/// Whether an allocation's client address counts as someone else's device:
/// not loopback, unspecified, private, link-local or unique-local, and not
/// this relay's own bind or advertised address (a host reaching its own relay
/// through the router shows up as one of those).
pub fn remote_client(ip: IpAddr, config: &Config) -> bool {
    let ip = ip.to_canonical();
    if ip == config.relay_ip.to_canonical()
        || config
            .advertised_ip
            .is_some_and(|own| own.to_canonical() == ip)
    {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast())
        }
        IpAddr::V6(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.segments()[0] & 0xfe00 == 0xfc00
                || ip.segments()[0] & 0xffc0 == 0xfe80)
        }
    }
}

pub fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn credential_lifetime(username: &str, requested: u32, now: SystemTime) -> Duration {
    let remaining = auth::expires(username)
        .and_then(|expiry| UNIX_EPOCH.checked_add(Duration::from_secs(expiry)))
        .and_then(|deadline| deadline.duration_since(now).ok())
        .unwrap_or_default();
    Duration::from_secs(u64::from(requested)).min(remaining)
}

impl Server {
    fn bind_listener(address: SocketAddr) -> io::Result<UdpSocket> {
        #[cfg(all(feature = "connected-udp", unix))]
        {
            let socket = socket2::Socket::new(
                socket2::Domain::for_address(address),
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            socket.set_reuse_port(true)?;
            socket.set_nonblocking(true)?;
            socket.bind(&address.into())?;
            Ok(UdpSocket::from_std(socket.into()))
        }
        #[cfg(not(all(feature = "connected-udp", unix)))]
        {
            UdpSocket::bind(address)
        }
    }

    /// Binds the UDP listener and a TCP listener on the same port.
    ///
    /// With port 0 the system offers a port for one protocol and the same
    /// number can be held by an unrelated socket for the other, or reserved,
    /// which Windows reports as a permission error. Windows also offers ports
    /// in sequence and reserves them in blocks, so asking the same protocol
    /// again can be refused many times running. Attempts therefore alternate
    /// which protocol takes the offer. A configured port is tried once: a
    /// clash there is the operator's to resolve.
    fn bind_listeners(address: SocketAddr) -> io::Result<(UdpSocket, TcpListener)> {
        let attempts = if address.port() == 0 { 8 } else { 1 };
        let mut attempt = 1;
        loop {
            let bound = if attempt % 2 == 1 {
                Self::bind_listener(address).and_then(|listener| {
                    let tcp = TcpListener::bind(listener.local_addr()?)?;
                    Ok((listener, tcp))
                })
            } else {
                TcpListener::bind(address)
                    .and_then(|tcp| Ok((Self::bind_listener(tcp.local_addr()?)?, tcp)))
            };
            match bound {
                Ok(pair) => return Ok(pair),
                Err(error)
                    if attempt < attempts
                        && matches!(
                            error.kind(),
                            io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                        ) =>
                {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    #[cfg(feature = "connected-udp")]
    fn connected_client(&self, client: Client, token: Token) -> Option<UdpSocket> {
        #[cfg(unix)]
        {
            let (peer, listener) = match client {
                Client::Datagram(peer) => (peer, &self.listener),
                Client::LocalDatagram(peer) => (peer, self.local_listener.as_ref()?),
                Client::Stream(_) => return None,
            };
            let address = listener.local_addr().ok()?;
            // A concrete IPv4 bind preserves the exact client-facing 5-tuple.
            // Wildcard and IPv6 listeners retain the standard portable path.
            if !address.is_ipv4() || address.ip().is_unspecified() || !peer.is_ipv4() {
                return None;
            }
            let socket = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )
            .ok()?;
            socket.set_reuse_port(true).ok()?;
            socket.set_nonblocking(true).ok()?;
            socket.bind(&address.into()).ok()?;
            socket.connect(&peer.into()).ok()?;
            let mut socket = UdpSocket::from_std(socket.into());
            self.poll
                .registry()
                .register(&mut socket, Token(token.0 | 2), Interest::READABLE)
                .ok()?;
            Some(socket)
        }
        #[cfg(not(unix))]
        {
            let _ = (client, token);
            None
        }
    }

    #[cfg(feature = "connected-udp")]
    fn receive_client_socket_at(&mut self, token: Token, input: &mut [u8], now: Instant) -> bool {
        let Some((client, slot)) = self.relay_slot(token) else {
            return false;
        };
        let (Client::Datagram(peer) | Client::LocalDatagram(peer)) = client else {
            return false;
        };
        for _ in 0..SOCKET_ATTEMPTS_PER_TURN {
            let Some(socket) = self
                .allocations
                .get_slot_for_mut(slot, client)
                .and_then(|a| a.client_socket.as_mut())
            else {
                return false;
            };
            let n = match socket.recv(input) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            };
            if n != 0 && input[0] >> 6 == 1 {
                self.forward_channel_slot(client, slot, &input[..n], now);
            } else {
                self.receive_at(client, peer, &input[..n], now);
            }
        }
        true
    }

    pub fn bind(config: Config) -> io::Result<Self> {
        if let Some(mappings) = &config.relay_port_mappings {
            let mut local = HashSet::new();
            let mut advertised = HashSet::new();
            if mappings.is_empty()
                || mappings.len() > MAX_RELAY_PORT_MAPPINGS
                || config.relay_port_range.is_some()
                || config.local_peer_bridge
                || mappings.iter().any(|mapping| {
                    mapping.local_port == 0
                        || mapping.advertised_port == 0
                        || !local.insert(mapping.local_port)
                        || !advertised.insert(mapping.advertised_port)
                        || (mapping.local_port == config.listen.port()
                            && (config.listen.ip().is_unspecified()
                                || config.listen.ip() == config.relay_ip))
                })
            {
                return Err(io::Error::other(
                    "relay port mappings require 1..=1024 unique nonzero local/public ports, no listener collision, range or peer bridge",
                ));
            }
            if mappings
                .iter()
                .any(|mapping| mapping.local_port != mapping.advertised_port)
                && config.advertised_ip.is_none_or(|ip| ip == config.relay_ip)
            {
                return Err(io::Error::other(
                    "translated relay ports require an explicit advertised IP different from the local relay IP",
                ));
            }
        }
        if config
            .relay_port_range
            .is_some_and(|(first, last)| first == 0 || first > last)
        {
            return Err(io::Error::other(
                "relay ports require 1 <= first <= last <= 65535",
            ));
        }
        #[cfg(feature = "direct-index")]
        if config.max_allocations > (RelaySlots::MASK >> 2) - 1 {
            return Err(io::Error::other(
                "allocation limit exceeds readiness slot capacity",
            ));
        }
        if config.max_connections > (ConnectionSlots::MASK >> 2) - 1 {
            return Err(io::Error::other(
                "connection limit exceeds readiness slot capacity",
            ));
        }
        if config.secret.len() < 32
            || config.realm.is_empty()
            || config.realm.len() > 128
            || config.relay_ip.is_unspecified()
            || config.max_allocations == 0
            || config.max_per_user == 0
            || config.max_connections == 0
            || !(1..=3600).contains(&config.max_allocation_lifetime)
            || config.bytes_per_second == 0
            || config.aggregate_bytes_per_second == Some(0)
        {
            return Err(io::Error::other(
                "invalid configuration (secret requires at least 32 bytes)",
            ));
        }
        if config
            .advertised_ip
            .is_some_and(|ip| ip.is_ipv4() != config.relay_ip.is_ipv4() || ip.is_unspecified())
        {
            return Err(io::Error::other(
                "advertised address must match relay address family",
            ));
        }
        if let Some(local) = config.local_listen {
            if !local.ip().is_loopback() || config.local_peer_bridge {
                return Err(io::Error::other(
                    "local client listener requires a loopback address and excludes peer bridging",
                ));
            }
            if local.port() != 0 {
                let listen_clash = config.listen.port() == local.port()
                    && (config.listen.ip().is_unspecified() || config.listen.ip() == local.ip());
                let relay_clash = config.relay_ip.is_loopback()
                    && config.relay_port_mappings.as_ref().is_some_and(|mappings| {
                        mappings
                            .iter()
                            .any(|mapping| mapping.local_port == local.port())
                    });
                if listen_clash || relay_clash {
                    return Err(io::Error::other(
                        "local client listener port collides with primary listener or relay port map",
                    ));
                }
            }
        }
        if config.local_peer_bridge
            && (!matches!(config.listen.ip(), IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast())
                || !local_bridge_address(config.relay_ip)
                || config.relay_port_range.is_none()
                || config.allow_loopback_peers
                || config.bridge_peer_ips.len() > 8
                || config.bridge_peer_ips.iter().any(|ip| {
                    !local_bridge_address(IpAddr::V4(*ip)) || IpAddr::V4(*ip) == config.relay_ip
                })
                || config.advertised_ip.is_some_and(|ip| ip != config.relay_ip))
        {
            return Err(io::Error::other(
                "peer bridging requires a concrete IPv4 listener, a virtual relay address and bounded peer aliases/ports",
            ));
        }
        #[cfg(feature = "tls")]
        if config.local_peer_bridge
            && config
                .tls
                .as_ref()
                .is_some_and(|(address, _)| !address.ip().is_loopback())
        {
            return Err(io::Error::other(
                "local peer bridging requires loopback TLS",
            ));
        }
        let poll = Poll::new()?;
        let waker = Arc::new(mio::Waker::new(poll.registry(), WAKER)?);
        let (mut listener, mut tcp) = Self::bind_listeners(config.listen)?;
        poll.registry()
            .register(&mut listener, UDP, Interest::READABLE)?;
        poll.registry()
            .register(&mut tcp, TCP, Interest::READABLE)?;
        let (local_listener, local_tcp) = if let Some(local) = config.local_listen {
            let (mut local_udp, mut local_tcp) = Self::bind_listeners(local)?;
            poll.registry()
                .register(&mut local_udp, LOCAL_UDP, Interest::READABLE)?;
            poll.registry()
                .register(&mut local_tcp, LOCAL_TCP, Interest::READABLE)?;
            (Some(local_udp), Some(local_tcp))
        } else {
            (None, None)
        };
        #[cfg(feature = "tls")]
        let tls_listener = if let Some((address, _)) = &config.tls {
            let mut listener = TcpListener::bind(*address)?;
            poll.registry()
                .register(&mut listener, TLS, Interest::READABLE)?;
            Some(listener)
        } else {
            None
        };
        let now = Instant::now();
        let next_relay_port = config.relay_port_range.map_or(0, |(first, _)| first);
        let aggregate = config
            .aggregate_bytes_per_second
            .map(|rate| Bucket::new(rate, rate, now));
        Ok(Self {
            config,
            standalone_binding: true,
            poll,
            waker,
            events: Events::with_capacity(1024),
            listener,
            tcp,
            local_listener,
            local_tcp,
            #[cfg(feature = "tls")]
            tls_listener,
            allocations: AllocationStore::default(),
            relays: Default::default(),
            relay_ports: HashSet::new(),
            advertised_relay_ports: HashSet::new(),
            own_public_to_local: HashMap::new(),
            own_local_to_public: HashMap::new(),
            own_public_targets: HashMap::new(),
            own_local_targets: HashMap::new(),
            hairpin_buf: Vec::new(),
            next_relay_mapping: 0,
            next_relay_port,
            connections: ConnectionSlots::default(),
            tcp_return_output: Vec::new(),
            pending_streams: VecDeque::new(),
            pending_io: HashSet::new(),
            #[cfg(not(feature = "direct-index"))]
            next_token: 2,
            rng: TransactionRng::new()?,
            nonces: auth::Nonces::new()
                .map_err(|_| io::Error::other("OS randomness unavailable"))?,
            requests: Bucket::new(VERIFIED_REQUESTS_PER_SECOND, VERIFIED_REQUEST_BURST, now),
            unverified: Bucket::new(
                UNVERIFIED_REQUESTS_PER_SECOND,
                UNVERIFIED_REQUEST_BURST,
                now,
            ),
            verified_sources: SourceTable::new(
                SOURCE_SLOTS,
                VERIFIED_SOURCE_PER_SECOND,
                VERIFIED_SOURCE_BURST,
            ),
            unverified_sources: SourceTable::new(
                SOURCE_SLOTS,
                UNVERIFIED_SOURCE_PER_SECOND,
                UNVERIFIED_SOURCE_BURST,
            ),
            sources: RandomState::new(),
            epoch: now,
            sweep_at: now + SWEEP_INTERVAL,
            policy_at: now,
            policy_changed: None,
            input: vec![0; MAX_PACKET + HEADROOM],
            stats: Stats::default(),
            transport: TransportCounters::default(),
            aggregate,
            last_remote_allocation: None,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    /// Local loopback listener address, when `Config.local_listen` is set.
    pub fn local_client_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.local_listener
            .as_ref()
            .map(UdpSocket::local_addr)
            .transpose()
    }
    pub fn stats(&self) -> Stats {
        self.stats
    }
    pub fn allocation_count(&self) -> usize {
        self.allocations.len()
    }
    pub fn relay_metrics(&self) -> RelayMetrics {
        let udp_allocations = self.transport.udp_allocations;
        RelayMetrics {
            udp_allocations,
            stream_allocations: self.allocations.len() - udp_allocations,
            stream_connections: self.connections.len(),
            udp_forwarded_bytes: self.transport.udp_bytes,
            stream_forwarded_bytes: self.transport.stream_bytes,
            forwarded_packets: self.stats.forwarded_packets,
            dropped_packets: self.stats.dropped_packets,
            stream_errors: self.transport.stream_errors,
            refused_streams: self.transport.refused_streams,
            allocation_quota_refusals: self.transport.allocation_quota_refusals,
            user_quota_refusals: self.transport.user_quota_refusals,
            relay_bind_failures: self.transport.relay_bind_failures,
            unverified_request_refusals: self.transport.unverified_request_refusals,
            verified_request_refusals: self.transport.verified_request_refusals,
        }
    }
    fn forwarded(&mut self, client: Client, bytes: usize) {
        self.forwarded_batch(client, 1, bytes);
    }
    fn forwarded_batch(&mut self, client: Client, frames: usize, bytes: usize) {
        self.stats.forwarded_packets += frames as u64;
        self.stats.forwarded_bytes += bytes as u64;
        let counter = match client {
            Client::Datagram(_) | Client::LocalDatagram(_) => &mut self.transport.udp_bytes,
            Client::Stream(_) => &mut self.transport.stream_bytes,
        };
        *counter = counter.saturating_add(bytes as u64);
    }
    fn fail_stream(&mut self, token: Token) {
        self.transport.stream_errors = self.transport.stream_errors.saturating_add(1);
        self.close(token);
    }
    /// Unix seconds of the newest allocation whose client was not a local
    /// address (see [`remote_client`]), or None if there has been none.
    /// Only the time is kept, never the address.
    pub fn last_remote_allocation(&self) -> Option<u64> {
        self.last_remote_allocation
    }

    /// Admit a relayed payload against the allocation's own bucket and then
    /// the shared aggregate bucket. A packet the aggregate refuses gives the
    /// allocation's tokens back, so the total cap cannot also exhaust one
    /// allocation's own allowance.
    fn within_budget(
        allocation: &mut Bucket,
        aggregate: &mut Option<Bucket>,
        amount: usize,
        now: Instant,
    ) -> bool {
        if !allocation.take(amount, now) {
            return false;
        }
        if aggregate
            .as_mut()
            .is_some_and(|total| !total.take(amount, now))
        {
            allocation.give_back(amount);
            return false;
        }
        true
    }

    /// Update only the explicitly configured bridge's authorised peer aliases.
    pub fn set_bridge_peer_ips(&mut self, peers: HashSet<std::net::Ipv4Addr>) -> io::Result<()> {
        if !self.config.local_peer_bridge
            || peers.len() > 8
            || peers.iter().any(|ip| {
                !local_bridge_address(IpAddr::V4(*ip)) || IpAddr::V4(*ip) == self.config.relay_ip
            })
        {
            return Err(io::Error::other("invalid bridge peer aliases"));
        }
        self.config.bridge_peer_ips = peers;
        // Previously installed permissions cannot outlive an alias withdrawal.
        for allocation in self.allocations.values_mut() {
            allocation.permissions.retain(|permission| {
                self.config.bridge_peer_ips.contains(&match permission.ip {
                    IpAddr::V4(ip) => ip,
                    _ => return false,
                }) || permission.ip == self.config.relay_ip
            });
            allocation.channels.retain(|channel| {
                self.config
                    .bridge_peer_ips
                    .contains(&match channel.peer.ip() {
                        IpAddr::V4(ip) => ip,
                        _ => return false,
                    })
                    || channel.peer.ip() == self.config.relay_ip
            });
        }
        Ok(())
    }

    /// Active relay ports for an embedding adapter's destination checks.
    pub fn allocated_relay_ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.relay_ports.iter().copied()
    }

    #[cfg(not(feature = "direct-index"))]
    fn token(&mut self) -> Token {
        let token = Token(self.next_token << 2);
        self.next_token += 1;
        token
    }

    fn relay_slot(&self, token: Token) -> Option<(Client, usize)> {
        #[cfg(feature = "direct-index")]
        {
            let (client, slot) = self.relays.get_slot(&token)?;
            if slot != usize::MAX {
                Some((client, slot))
            } else {
                self.allocations.slot_of(&client).map(|slot| (client, slot))
            }
        }
        #[cfg(not(feature = "direct-index"))]
        {
            let client = *self.relays.get(&token)?;
            let slot = self.allocations.slot_of(&client)?;
            Some((client, slot))
        }
    }

    fn is_relay(&self, token: Token) -> bool {
        #[cfg(feature = "direct-index")]
        {
            token.0 & 3 == 0
        }
        #[cfg(not(feature = "direct-index"))]
        {
            token.0 & 3 == 0 && self.relays.contains_key(&token)
        }
    }

    /// Handle that wakes a blocked [`Server::poll_once`] call immediately.
    pub fn waker(&self) -> WakeHandle {
        WakeHandle(self.waker.clone())
    }

    /// Decline standalone STUN address lookups on every client listener.
    /// Call before polling a private TURN server. Authenticated allocations
    /// and the ICE checks carried inside them are unaffected.
    pub fn disable_standalone_binding(&mut self) {
        self.standalone_binding = false;
    }

    /// Opt a single relay into change-driven reclamation of idle logins.
    /// The host sets its dedicated flag with Release ordering after changing
    /// live access. A deadline still catches expiry and missed notifications.
    /// Payload and control checks always consult the live authoriser directly.
    /// Without a flag, arbitrary embedding callbacks are checked every poll.
    pub fn watch_policy_changes(&mut self, changed: Arc<AtomicBool>) {
        self.policy_changed = Some(changed);
        self.policy_at = Instant::now();
    }

    fn check_policy(&mut self, now: Instant) {
        if self.policy_changed.as_ref().is_none_or(|flag| {
            // A read is enough for the common unchanged case. Clear before
            // scanning so a concurrent update will trigger another pass.
            flag.load(Ordering::Acquire) && flag.swap(false, Ordering::AcqRel)
        }) || now >= self.policy_at
        {
            self.revoke_unauthorised(now);
        }
    }

    pub fn poll_once(&mut self, timeout: Duration) -> io::Result<()> {
        let has_state = !self.allocations.is_empty() || !self.connections.is_empty();
        let need_pre_now = has_state
            || (self.config.credential_authorizer.is_some() && !self.allocations.is_empty());
        let pre_now = need_pre_now.then(Instant::now);
        let timeout = if self.config.credential_authorizer.is_some() {
            if let Some(now) = pre_now.filter(|_| !self.allocations.is_empty()) {
                self.check_policy(now);
                timeout.min(self.policy_at.saturating_duration_since(now))
            } else {
                if let Some(flag) = &self.policy_changed {
                    flag.swap(false, Ordering::AcqRel);
                }
                timeout
            }
        } else {
            timeout
        };
        let mut events = std::mem::replace(&mut self.events, Events::with_capacity(0));
        let wait = if self.pending_streams.is_empty() && self.pending_io.is_empty() {
            if let Some(now) = pre_now.filter(|_| has_state) {
                timeout.min(self.sweep_at.saturating_duration_since(now))
            } else {
                timeout
            }
        } else {
            Duration::ZERO
        };
        if let Err(e) = self.poll.poll(&mut events, Some(wait)) {
            self.events = events;
            return if e.kind() == io::ErrorKind::Interrupted {
                Ok(())
            } else {
                Err(e)
            };
        }
        let now = Instant::now();
        // A policy update can arrive while the poll is blocked. Reclaim
        // revoked streams before servicing their writable events.
        if self.policy_changed.is_some() && !self.allocations.is_empty() {
            self.check_policy(now);
        }
        let mut input = std::mem::take(&mut self.input);
        // Mio need not send a second edge after a partial drain. Resume a
        // yielded socket once, even when the poll did not mention it again.
        // Stale generation-tagged tokens disappear on their next dispatch.
        if !self.pending_io.is_empty() {
            let mut pending = std::mem::take(&mut self.pending_io);
            pending.retain(|&token| self.dispatch_io(token, &mut input, now));
            self.pending_io = pending;
        }
        for event in &events {
            let token = event.token();
            if (self.pending_io.is_empty() || !self.pending_io.contains(&token))
                && self.dispatch_io(token, &mut input, now)
            {
                self.pending_io.insert(token);
            }
        }
        // A yielded stream waits until the next poll, so each ready client and
        // expiry sweep gets a turn even when one stream stays continuously hot.
        let ready_streams = self.pending_streams.len();
        for _ in 0..ready_streams {
            let Some(token) = self.pending_streams.pop_front() else {
                break;
            };
            if let Some(conn) = self.connections.get_mut(&token) {
                conn.queued = false;
            }
            self.stream_at(token, &mut input, now);
        }
        self.input = input;
        self.events = events;
        if (!self.allocations.is_empty() || !self.connections.is_empty()) && now >= self.sweep_at {
            self.sweep_at(now);
        }
        Ok(())
    }

    /// True means the socket used its turn before reaching WouldBlock.
    fn dispatch_io(&mut self, token: Token, input: &mut [u8], now: Instant) -> bool {
        if token == WAKER {
            return false;
        }
        if token == UDP {
            for _ in 0..SOCKET_ATTEMPTS_PER_TURN {
                match self.listener.recv_from(input) {
                    Ok((n, peer)) => {
                        self.receive_at(Client::Datagram(peer), peer, &input[..n], now)
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return false,
                }
            }
            return true;
        }
        if token == LOCAL_UDP {
            for _ in 0..SOCKET_ATTEMPTS_PER_TURN {
                let recv = self.local_listener.as_ref().map(|l| l.recv_from(input));
                match recv {
                    Some(Ok((n, peer))) => {
                        self.receive_at(Client::LocalDatagram(peer), peer, &input[..n], now);
                    }
                    Some(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                    _ => return false,
                }
            }
            return true;
        }
        if token == TCP || token == TLS || token == LOCAL_TCP {
            return self.accept(token, now);
        }
        if self.is_relay(token) {
            return self.receive_peer_at(token, input, now);
        }
        #[cfg(feature = "connected-udp")]
        if token.0 & 3 == 2 {
            return self.receive_client_socket_at(token, input, now);
        }
        self.queue_stream(token);
        false
    }

    #[cfg(test)]
    #[allow(dead_code)]
    fn send_client(&mut self, client: Client, bytes: &[u8]) {
        self.send_client_at(client, bytes, Instant::now());
    }

    fn send_client_at(&mut self, client: Client, bytes: &[u8], now: Instant) {
        // Check the externally observable teardown boundary in unit tests,
        // before any success bytes can reach a concurrently running client.
        #[cfg(test)]
        if Message::parse(bytes).is_some_and(|response| {
            response.method == REFRESH
                && response.class == 2
                && response.number(LIFETIME) == Some(0)
        }) {
            assert!(
                !self.allocations.contains_key(&client),
                "zero-lifetime success must follow allocation/socket teardown"
            );
        }
        self.send_client_packet_at(client, bytes, false, now);
    }

    fn send_client_packet_at(
        &mut self,
        client: Client,
        bytes: &[u8],
        relay_payload: bool,
        now: Instant,
    ) -> bool {
        self.send_client_packet_inner_at(client, bytes, relay_payload, false, false, now)
    }

    fn send_datagram_with(
        client: Client,
        #[cfg(feature = "connected-udp")] client_socket: Option<&UdpSocket>,
        listener: &UdpSocket,
        local_listener: Option<&UdpSocket>,
        bytes: &[u8],
    ) -> io::Result<usize> {
        #[cfg(feature = "connected-udp")]
        if let Some(socket) = client_socket {
            return socket.send(bytes);
        }
        match client {
            Client::Datagram(peer) => listener.send_to(bytes, peer),
            Client::LocalDatagram(peer) => local_listener
                .ok_or_else(|| io::Error::other("missing local client listener"))?
                .send_to(bytes, peer),
            Client::Stream(_) => Err(io::Error::other("not a datagram client")),
        }
    }

    fn send_client_packet_inner_at(
        &mut self,
        client: Client,
        bytes: &[u8],
        relay_payload: bool,
        defer_tcp_return: bool,
        reuse_large_empty_output: bool,
        now: Instant,
    ) -> bool {
        match client {
            Client::Datagram(_) | Client::LocalDatagram(_) => {
                #[cfg(feature = "connected-udp")]
                let client_socket = self
                    .allocations
                    .get(&client)
                    .and_then(|a| a.client_socket.as_ref());
                let result = Self::send_datagram_with(
                    client,
                    #[cfg(feature = "connected-udp")]
                    client_socket,
                    &self.listener,
                    self.local_listener.as_ref(),
                    bytes,
                );
                if result.is_err() {
                    self.stats.dropped_packets += 1;
                    false
                } else {
                    true
                }
            }
            Client::Stream(token) => {
                let Some(conn) = self.connections.get_mut(&token) else {
                    if relay_payload {
                        self.stats.dropped_packets += 1;
                    }
                    return false;
                };
                let pending = conn.output.len() - conn.written;
                if relay_payload
                    && bytes.len() > (MAX_QUEUE - STREAM_CONTROL_RESERVE).saturating_sub(pending)
                {
                    // The socket may have recovered since its last WouldBlock,
                    // before this poll services its deferred writable event.
                    // Retry existing output once before dropping the new frame.
                    if conn
                        .flush()
                        .and_then(|pending| {
                            conn.update_interest(self.poll.registry(), token, pending)
                        })
                        .is_err()
                    {
                        self.fail_stream(token);
                        self.stats.dropped_packets += 1;
                        return false;
                    }
                }
                let pending = conn.output.len() - conn.written;
                if relay_payload
                    && bytes.len() > (MAX_QUEUE - STREAM_CONTROL_RESERVE).saturating_sub(pending)
                {
                    self.stats.dropped_packets += 1;
                    return false;
                }
                let plain_tcp = {
                    #[cfg(feature = "tls")]
                    {
                        conn.tls.is_none()
                    }
                    #[cfg(not(feature = "tls"))]
                    {
                        true
                    }
                };
                // Immediate plain TCP write when nothing is pending avoids copying
                // or growing connection buffers when the kernel accepts the write.
                let mut to_queue = bytes;
                let mut already_blocked = false;
                if plain_tcp
                    && !defer_tcp_return
                    && conn.output.is_empty()
                    && conn.written == 0
                    && bytes.len() <= MAX_QUEUE
                {
                    loop {
                        match conn.socket.write(to_queue) {
                            Ok(n) if n == to_queue.len() => {
                                conn.last_active = now;
                                if conn
                                    .update_interest(self.poll.registry(), token, false)
                                    .is_err()
                                {
                                    self.fail_stream(token);
                                    if relay_payload {
                                        self.stats.dropped_packets += 1;
                                    }
                                    return false;
                                }
                                return true;
                            }
                            Ok(0) => {
                                already_blocked = true;
                                break;
                            }
                            Ok(n) => {
                                to_queue = &to_queue[n..];
                                conn.last_active = now;
                                already_blocked = true;
                                break;
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                already_blocked = true;
                                break;
                            }
                            Err(_) => {
                                self.fail_stream(token);
                                if relay_payload {
                                    self.stats.dropped_packets += 1;
                                }
                                return false;
                            }
                        }
                    }
                }
                // A singleton larger than the connection's current buffer
                // can use shared storage without retaining the growth.
                let lent_output = relay_payload
                    && reuse_large_empty_output
                    && to_queue.len() > conn.output.capacity()
                    && conn.output.is_empty()
                    && conn.written == 0
                    && plain_tcp;
                if lent_output {
                    debug_assert!(self.tcp_return_output.is_empty());
                    std::mem::swap(&mut conn.output, &mut self.tcp_return_output);
                }
                let result = conn.queue_at(to_queue, now).and_then(|()| {
                    if defer_tcp_return {
                        Ok(false)
                    } else if already_blocked {
                        Ok(!conn.output.is_empty())
                    } else {
                        conn.flush()
                    }
                });
                let accepted = match result {
                    // The dispatch boundary flushes and updates readiness. Do
                    // not disable existing write interest for a deferred frame.
                    Ok(_) if defer_tcp_return => true,
                    Ok(pending) => {
                        if conn
                            .update_interest(self.poll.registry(), token, pending)
                            .is_err()
                        {
                            self.fail_stream(token);
                            false
                        } else {
                            true
                        }
                    }
                    Err(_) => {
                        self.fail_stream(token);
                        false
                    }
                };
                if !accepted && relay_payload {
                    self.stats.dropped_packets += 1;
                }
                if lent_output {
                    // A partial write retains the borrowed buffer and cursor;
                    // a fatal close has already released its owned storage.
                    self.swap_empty_peer_output(client);
                }
                accepted
            }
        }
    }

    /// Whether `ip`'s source already holds its share of connections that have
    /// no allocation. The share is half of `max_connections` (at least one),
    /// so one source cannot hold more than half the table unauthenticated.
    /// A connection stops counting when it gains an allocation and counts
    /// again if that allocation ends while the stream stays open. The count
    /// is derived from the live connection table, so there is no separate
    /// counter to leak. Runs on accept only, never per packet.
    fn source_at_unauthenticated_cap(&self, ip: IpAddr) -> bool {
        let cap = unauthenticated_cap(self.config.max_connections);
        if self.connections.len() < cap {
            return false;
        }
        let source = connection_source(ip);
        self.connections
            .iter()
            .filter(|(token, conn)| {
                connection_source(conn.peer.ip()) == source
                    && !self.allocations.contains_key(&Client::Stream(**token))
            })
            .count()
            >= cap
    }

    fn accept(&mut self, listener: Token, now: Instant) -> bool {
        for _ in 0..SOCKET_ATTEMPTS_PER_TURN {
            let accepted = if listener == TCP {
                self.tcp.accept()
            } else if listener == LOCAL_TCP {
                let Some(local_tcp) = &self.local_tcp else {
                    return false;
                };
                local_tcp.accept()
            } else {
                #[cfg(feature = "tls")]
                {
                    let Some(tls) = &self.tls_listener else {
                        return false;
                    };
                    tls.accept()
                }
                #[cfg(not(feature = "tls"))]
                {
                    return false;
                }
            };
            let (mut socket, peer) = match accepted {
                Ok(value) => value,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            };
            if self.connections.len() >= self.config.max_connections {
                self.transport.refused_streams = self.transport.refused_streams.saturating_add(1);
                continue;
            }
            if self.source_at_unauthenticated_cap(peer.ip()) {
                self.transport.refused_streams = self.transport.refused_streams.saturating_add(1);
                continue;
            }
            #[cfg(feature = "tls")]
            let tls = if listener == TLS {
                let Some((_, config)) = &self.config.tls else {
                    continue;
                };
                match rustls::ServerConnection::new(config.clone()) {
                    Ok(mut conn) => {
                        conn.set_buffer_limit(Some(MAX_QUEUE));
                        Some(Box::new(conn))
                    }
                    Err(_) => {
                        self.transport.stream_errors =
                            self.transport.stream_errors.saturating_add(1);
                        continue;
                    }
                }
            } else {
                None
            };
            let token = self.connections.reserve();
            if socket.set_nodelay(true).is_err()
                || self
                    .poll
                    .registry()
                    .register(&mut socket, token, Interest::READABLE)
                    .is_err()
            {
                self.connections.cancel(token);
                self.transport.stream_errors = self.transport.stream_errors.saturating_add(1);
                continue;
            }
            self.connections.fill(
                token,
                Connection {
                    socket,
                    peer,
                    allocation: None,
                    // Idle clients need no application buffers. Grow on
                    // demand, retaining the same per-stream queue limits.
                    input: Vec::new(),
                    input_offset: 0,
                    output: Vec::new(),
                    written: 0,
                    writable_interest: false,
                    queued: false,
                    last_active: now,
                    created: now,
                    #[cfg(feature = "tls")]
                    tls,
                },
            );
        }
        true
    }

    fn queue_stream(&mut self, token: Token) {
        let Some(conn) = self.connections.get_mut(&token) else {
            return;
        };
        if !conn.queued {
            conn.queued = true;
            self.pending_streams.push_back(token);
        }
    }

    #[cfg(test)]
    fn stream(&mut self, token: Token, scratch: &mut [u8]) {
        self.stream_at(token, scratch, Instant::now());
    }

    fn stream_at(&mut self, token: Token, scratch: &mut [u8], now: Instant) {
        let mut budget = StreamBudget::new();
        let mut yielded = false;
        loop {
            let Some(conn) = self.connections.get_mut(&token) else {
                return;
            };
            let peer = conn.peer;
            let mut alloc_slot = conn.allocation;
            // Aligned empty-buffer fast path: parse complete frames directly
            // from scratch without copying or allocating conn.input.
            if conn.input_offset == conn.input.len() {
                conn.input.clear();
                conn.input_offset = 0;
                if budget.frames == 0 {
                    yielded = true;
                    break;
                }
                let n = match conn.read_slice(scratch, MAX_QUEUE, &mut budget, now) {
                    Ok(ScratchRead::Data(n)) => n,
                    Ok(ScratchRead::Pending) => break,
                    Ok(ScratchRead::Yielded) => {
                        yielded = true;
                        break;
                    }
                    Ok(ScratchRead::Closed) => {
                        self.close(token);
                        return;
                    }
                    Err(_) => {
                        self.fail_stream(token);
                        return;
                    }
                };
                let mut used = 0;
                let mut invalid = false;
                while budget.frames != 0 {
                    let Some(len) = wire::frame_len(&scratch[used..n]) else {
                        break;
                    };
                    if len == 0 || len > MAX_PACKET {
                        invalid = true;
                        break;
                    }
                    if n - used < len {
                        break;
                    }
                    let frame = &scratch[used..used + len];
                    if frame[0] >> 6 == 1 {
                        if let Some(slot) = alloc_slot {
                            self.forward_channel_slot(Client::Stream(token), slot, frame, now);
                        } else {
                            self.receive_at(Client::Stream(token), peer, frame, now);
                        }
                    } else {
                        self.receive_at(Client::Stream(token), peer, frame, now);
                        alloc_slot = self.connections.get(&token).and_then(|c| c.allocation);
                    }
                    used += len;
                    budget.frames -= 1;
                    if !self.connections.contains_key(&token) {
                        return;
                    }
                }
                if invalid {
                    self.fail_stream(token);
                    return;
                }
                if used < n {
                    if let Some(conn) = self.connections.get_mut(&token) {
                        if budget.frames == 0 {
                            conn.input.extend_from_slice(&scratch[..n]);
                            conn.input_offset = used;
                            yielded = true;
                            break;
                        }
                        conn.input.extend_from_slice(&scratch[used..n]);
                        conn.input_offset = 0;
                    }
                    continue;
                }
                if budget.frames == 0 {
                    yielded = true;
                    break;
                }
                continue;
            }
            let bytes = std::mem::take(&mut conn.input);
            let mut used = conn.input_offset;
            let mut invalid = false;
            while budget.frames != 0 {
                let Some(len) = wire::frame_len(&bytes[used..]) else {
                    break;
                };
                if len == 0 || len > MAX_PACKET {
                    invalid = true;
                    break;
                }
                if bytes.len() - used < len {
                    break;
                }
                let frame = &bytes[used..used + len];
                if frame[0] >> 6 == 1 {
                    if let Some(slot) = alloc_slot {
                        self.forward_channel_slot(Client::Stream(token), slot, frame, now);
                    } else {
                        self.receive_at(Client::Stream(token), peer, frame, now);
                    }
                } else {
                    self.receive_at(Client::Stream(token), peer, frame, now);
                    alloc_slot = self.connections.get(&token).and_then(|c| c.allocation);
                }
                used += len;
                budget.frames -= 1;
                if !self.connections.contains_key(&token) {
                    return;
                }
            }
            if invalid {
                self.fail_stream(token);
                return;
            }
            if let Some(conn) = self.connections.get_mut(&token) {
                conn.input = bytes;
                conn.input_offset = used;
                if budget.frames == 0 {
                    yielded = true;
                    break;
                }
                match conn.read_at(scratch, &mut budget, now) {
                    Ok(StreamRead::Data) => (),
                    Ok(StreamRead::Pending) => break,
                    Ok(StreamRead::Yielded) => {
                        yielded = true;
                        break;
                    }
                    Ok(StreamRead::Closed) => {
                        self.close(token);
                        return;
                    }
                    Err(_) => {
                        self.fail_stream(token);
                        return;
                    }
                }
            }
        }
        if let Some(conn) = self.connections.get_mut(&token) {
            match conn.flush() {
                Ok(pending) => {
                    if conn
                        .update_interest(self.poll.registry(), token, pending)
                        .is_err()
                    {
                        self.fail_stream(token);
                    }
                }
                Err(_) => self.fail_stream(token),
            }
        }
        if yielded {
            self.queue_stream(token);
        }
    }

    fn close(&mut self, token: Token) {
        if let Some(mut conn) = self.connections.remove(&token) {
            if conn.queued {
                self.pending_streams.retain(|queued| *queued != token);
            }
            let _ = self.poll.registry().deregister(&mut conn.socket);
        }
        self.remove_allocation(Client::Stream(token));
    }

    fn insert_allocation(&mut self, client: Client, allocation: Allocation) {
        let token = allocation.token;
        let bound_port = allocation.bound_address.port();
        let advertised_port = allocation.advertised_address.port();
        let (slot, old) = self.allocations.insert_with_slot(client, allocation);
        debug_assert!(old.is_none());
        #[cfg(feature = "direct-index")]
        self.relays.attach(token, slot);
        #[cfg(not(feature = "direct-index"))]
        let _ = token;
        self.own_public_targets
            .insert(advertised_port, (client, slot));
        self.own_local_targets.insert(bound_port, (client, slot));
        if let Client::Stream(conn_token) = client {
            if let Some(conn) = self.connections.get_mut(&conn_token) {
                conn.allocation = Some(slot);
            }
        }
        if client.is_datagram() {
            self.transport.udp_allocations += 1;
        }
    }

    fn remove_allocation(&mut self, client: Client) {
        if let Client::Stream(conn_token) = client {
            if let Some(conn) = self.connections.get_mut(&conn_token) {
                conn.allocation = None;
            }
        }
        if let Some(mut allocation) = self.allocations.remove(&client) {
            if client.is_datagram() {
                self.transport.udp_allocations -= 1;
            }
            #[cfg(feature = "connected-udp")]
            if let Some(socket) = &mut allocation.client_socket {
                let _ = self.poll.registry().deregister(socket);
            }
            self.relay_ports.remove(&allocation.bound_address.port());
            self.advertised_relay_ports
                .remove(&allocation.advertised_address.port());
            self.own_public_to_local
                .remove(&allocation.advertised_address.port());
            self.own_local_to_public
                .remove(&allocation.bound_address.port());
            self.own_public_targets
                .remove(&allocation.advertised_address.port());
            self.own_local_targets
                .remove(&allocation.bound_address.port());
            let _ = self.poll.registry().deregister(&mut allocation.socket);
            self.relays.remove(&allocation.token);
        }
    }

    /// Drop allocations whose live grant ended, without rotating a shared
    /// secret or interrupting other rooms. Every payload path also checks the
    /// policy, so a continuously readable socket cannot postpone revocation.
    fn revoke_unauthorised(&mut self, now: Instant) {
        self.policy_at = now + Duration::from_millis(50);
        let Some(authorizer) = &self.config.credential_authorizer else {
            return;
        };
        let revoked: Vec<_> = self
            .allocations
            .iter()
            .filter_map(|(client, allocation)| {
                (!authorizer(&allocation.username)).then_some(*client)
            })
            .collect();
        for client in revoked {
            match client {
                Client::Stream(token) => self.close(token),
                Client::Datagram(_) | Client::LocalDatagram(_) => self.remove_allocation(client),
            }
        }
    }

    fn expire_allocations(&mut self, now: Instant) {
        let expired: Vec<_> = self
            .allocations
            .iter()
            .filter_map(|(c, a)| (a.expires <= now).then_some(*c))
            .collect();
        for client in expired {
            self.remove_allocation(client);
        }
    }

    #[cfg(test)]
    fn sweep(&mut self) {
        self.sweep_at(Instant::now());
    }

    fn sweep_at(&mut self, now: Instant) {
        self.expire_allocations(now);
        for a in self.allocations.values_mut() {
            a.permissions.retain(|p| p.expires > now);
            a.channels.retain(|c| c.expires > now);
        }
        let expired: Vec<_> = self
            .connections
            .iter()
            .filter_map(|(t, c)| {
                let active = c.allocation.is_some();
                ((!active && now.duration_since(c.created) > Duration::from_secs(15))
                    || now.duration_since(c.last_active) > Duration::from_secs(600))
                .then_some(*t)
            })
            .collect();
        for token in expired {
            self.close(token);
        }
        self.sweep_at = now + SWEEP_INTERVAL;
    }
}

impl Server {
    fn error_at(
        &mut self,
        client: Client,
        peer: SocketAddr,
        message: &Message<'_>,
        code: u16,
        key: Option<&[u8]>,
        now: Instant,
    ) {
        let mut b = Builder::new(message.method, 3, message.transaction);
        let text = match code {
            400 => "Bad Request",
            401 => "Unauthorised",
            403 => "Forbidden",
            420 => "Unknown Attribute",
            437 => "Allocation Mismatch",
            438 => "Stale Nonce",
            440 => "Address Family Not Supported",
            441 => "Wrong Credentials",
            442 => "Unsupported Transport",
            443 => "Peer Address Family Mismatch",
            486 => "Allocation Quota Reached",
            _ => "Insufficient Capacity",
        };
        let mut value = vec![0, 0, (code / 100) as u8, (code % 100) as u8];
        value.extend_from_slice(text.as_bytes());
        b.attr(ERROR, &value);
        if code == 401 || code == 438 {
            b.attr(REALM, self.config.realm.as_bytes());
            b.attr(
                NONCE,
                self.nonces
                    .issue(unix_time(), peer.ip(), &self.config.realm)
                    .as_bytes(),
            );
        }
        self.send_client_at(client, &b.finish(key), now);
    }

    fn authenticate_at(
        &mut self,
        client: Client,
        peer: SocketAddr,
        m: &Message<'_>,
        now: Instant,
    ) -> Option<(String, [u8; 16])> {
        let Some(username) = m.attr(USERNAME).and_then(|b| std::str::from_utf8(b).ok()) else {
            self.error_at(client, peer, m, 401, None, now);
            return None;
        };
        if m.attr(REALM) != Some(self.config.realm.as_bytes())
            || auth::expires(username).is_none_or(|expiry| expiry <= unix_time())
            || self
                .config
                .credential_authorizer
                .as_ref()
                .is_some_and(|allow| !allow(username))
        {
            self.error_at(client, peer, m, 401, None, now);
            return None;
        }
        let password = auth::credential(&self.config.secret, username);
        let key = auth::key(username, &self.config.realm, &password);
        if !m.verify(&key) {
            self.error_at(client, peer, m, 401, None, now);
            return None;
        }
        if !m.attr(NONCE).is_some_and(|nonce| {
            self.nonces
                .valid(nonce, unix_time(), peer.ip(), &self.config.realm)
        }) {
            self.error_at(client, peer, m, 438, Some(&key), now);
            return None;
        }
        if self
            .allocations
            .get(&client)
            .is_some_and(|a| a.username != username)
        {
            self.error_at(client, peer, m, 441, Some(&key), now);
            return None;
        }
        Some((username.to_owned(), key))
    }

    /// The slot a source's allowance lives in, in both per-source tables.
    fn source_slot(&self, ip: IpAddr) -> usize {
        self.verified_sources
            .slot(self.sources.hash_one(connection_source(ip)))
    }

    /// Draws on the request budgets, which bound the integrity checks that
    /// requests without credentials can cause. Nothing here computes an HMAC.
    ///
    /// 1. A client that already holds an allocation first draws on its own
    ///    small budget, so it can refresh and add permissions whatever other
    ///    sources send. This is the only draw such a request makes while it
    ///    has tokens.
    /// 2. Otherwise the source is address-verified if it is a stream (the
    ///    handshake confirmed the address), is on loopback, or sent a UDP
    ///    request whose nonce passes the cheap keyed check for that address.
    ///    Verified sources draw on the shared verified budget. A source within
    ///    its own allowance may use all of it, including the reserve; one over
    ///    its allowance may use only what is left above the reserve. The
    ///    allowance is soft: it decides priority when the budget runs low, not
    ///    a limit.
    /// 3. Every other UDP request draws on the unverified budget, and on its
    ///    source's hard allowance within it.
    ///
    /// A source's allowance is restored when the shared budget then refuses,
    /// so a refusal never costs the source twice. `unix` is only read when a
    /// nonce has to be checked.
    fn admit_request(
        &mut self,
        client: Client,
        peer: SocketAddr,
        m: &Message<'_>,
        now: Instant,
        unix: impl FnOnce() -> u64,
    ) -> bool {
        if self
            .allocations
            .get_mut(&client)
            .is_some_and(|a| a.requests.take(1, now))
        {
            return true;
        }
        let verified = match client {
            Client::Stream(_) => true,
            Client::Datagram(_) | Client::LocalDatagram(_) => {
                peer.ip().to_canonical().is_loopback()
                    || m.attr(NONCE).is_some_and(|nonce| {
                        self.nonces
                            .check(nonce, unix(), peer.ip(), &self.config.realm)
                    })
            }
        };
        let slot = self.source_slot(peer.ip());
        let at =
            u64::try_from(now.saturating_duration_since(self.epoch).as_nanos()).unwrap_or(u64::MAX);
        if verified {
            let admitted = match self.verified_sources.take(slot, at) {
                Some(previous) => {
                    let admitted = self.requests.take(1, now);
                    if !admitted {
                        self.verified_sources.restore(slot, previous);
                    }
                    admitted
                }
                None => self.requests.take_above(1, VERIFIED_RESERVE, now),
            };
            if !admitted {
                self.transport.verified_request_refusals =
                    self.transport.verified_request_refusals.saturating_add(1);
            }
            admitted
        } else {
            let admitted = match self.unverified_sources.take(slot, at) {
                Some(previous) => {
                    let admitted = self.unverified.take(1, now);
                    if !admitted {
                        self.unverified_sources.restore(slot, previous);
                    }
                    admitted
                }
                None => false,
            };
            if !admitted {
                self.transport.unverified_request_refusals =
                    self.transport.unverified_request_refusals.saturating_add(1);
            }
            admitted
        }
    }

    fn forward_channel_slot(&mut self, client: Client, slot: usize, bytes: &[u8], now: Instant) {
        if self.config.credential_authorizer.is_some() && now >= self.policy_at {
            self.revoke_unauthorised(now);
        }
        let Some((number, data)) = wire::channel(bytes) else {
            return;
        };
        let Some(a) = self.allocations.get_slot_for_mut(slot, client).filter(|a| {
            a.expires > now
                && self
                    .config
                    .credential_authorizer
                    .as_ref()
                    .is_none_or(|allow| allow(&a.username))
        }) else {
            return;
        };
        let Some(channel) = a
            .channels
            .iter()
            .find(|c| c.number == number && c.expires > now)
        else {
            return;
        };
        if channel.dynamic_policy
            && !Self::allowed_peer(
                &self.config,
                &self.relay_ports,
                &self.advertised_relay_ports,
                channel.peer,
            )
        {
            self.stats.dropped_packets += 1;
            return;
        }
        if !a
            .permissions
            .iter()
            .any(|p| p.ip == channel.peer.ip() && p.expires > now)
            || !Self::within_budget(&mut a.bandwidth, &mut self.aggregate, data.len(), now)
        {
            self.stats.dropped_packets += 1;
            return;
        }
        if let Some((dst_client, dst_slot, use_advertised)) = Self::own_allocation_target(
            &self.config,
            &self.own_public_targets,
            &self.own_local_targets,
            channel.peer,
        ) {
            let sender_source = if use_advertised {
                a.advertised_address
            } else {
                a.bound_address
            };
            self.forwarded(client, data.len());
            self.deliver_to_own_allocation(
                dst_client,
                dst_slot,
                sender_source,
                !use_advertised,
                data,
                now,
            );
            return;
        }
        let target = Self::own_local_target(&self.config, &self.own_public_to_local, channel.peer);
        if a.socket.send_to(data, target).is_ok() {
            self.forwarded(client, data.len());
        } else {
            self.stats.dropped_packets += 1;
        }
    }

    #[cfg(test)]
    fn receive(&mut self, client: Client, peer: SocketAddr, bytes: &[u8]) {
        self.receive_at(client, peer, bytes, Instant::now());
    }

    fn receive_at(&mut self, client: Client, peer: SocketAddr, bytes: &[u8], now: Instant) {
        if self.config.credential_authorizer.is_some() && now >= self.policy_at {
            self.revoke_unauthorised(now);
        }
        if bytes.first().is_some_and(|b| b >> 6 == 1) {
            let Some((number, data)) = wire::channel(bytes) else {
                return;
            };
            let Some(a) = self.allocations.get_mut(&client).filter(|a| {
                a.expires > now
                    && self
                        .config
                        .credential_authorizer
                        .as_ref()
                        .is_none_or(|allow| allow(&a.username))
            }) else {
                return;
            };
            let Some(channel) = a
                .channels
                .iter()
                .find(|c| c.number == number && c.expires > now)
            else {
                return;
            };
            if channel.dynamic_policy
                && !Self::allowed_peer(
                    &self.config,
                    &self.relay_ports,
                    &self.advertised_relay_ports,
                    channel.peer,
                )
            {
                self.stats.dropped_packets += 1;
                return;
            }
            if !a
                .permissions
                .iter()
                .any(|p| p.ip == channel.peer.ip() && p.expires > now)
                || !Self::within_budget(&mut a.bandwidth, &mut self.aggregate, data.len(), now)
            {
                self.stats.dropped_packets += 1;
                return;
            }
            if let Some((dst_client, dst_slot, use_advertised)) = Self::own_allocation_target(
                &self.config,
                &self.own_public_targets,
                &self.own_local_targets,
                channel.peer,
            ) {
                let sender_source = if use_advertised {
                    a.advertised_address
                } else {
                    a.bound_address
                };
                self.forwarded(client, data.len());
                self.deliver_to_own_allocation(
                    dst_client,
                    dst_slot,
                    sender_source,
                    !use_advertised,
                    data,
                    now,
                );
                return;
            }
            let target =
                Self::own_local_target(&self.config, &self.own_public_to_local, channel.peer);
            if a.socket.send_to(data, target).is_ok() {
                self.forwarded(client, data.len());
            } else {
                self.stats.dropped_packets += 1;
            }
            return;
        }
        let Some(m) = Message::parse(bytes) else {
            return;
        };
        if m.class == 1 && m.method == SEND {
            self.send_indication_at(client, &m, now);
            return;
        }
        if m.class != 0 {
            return;
        }
        if !self.admit_request(client, peer, &m, now, unix_time) {
            return;
        }
        if m.method == BINDING {
            if !self.standalone_binding {
                self.error_at(client, peer, &m, 403, None, now);
                return;
            }
            let mut b = Builder::new(BINDING, 2, m.transaction);
            b.address(MAPPED, peer);
            self.send_client_at(client, &b.finish(None), now);
            return;
        }
        let Some((username, key)) = self.authenticate_at(client, peer, &m, now) else {
            return;
        };
        let mut unknown: Vec<u16> = Vec::new();
        for (typ, _) in m.attributes() {
            if typ < 0x8000
                && !matches!(
                    typ,
                    USERNAME
                        | REALM
                        | NONCE
                        | CHANNEL
                        | LIFETIME
                        | PEER
                        | DATA
                        | FAMILY
                        | TRANSPORT
                )
                && !unknown.contains(&typ)
            {
                unknown.push(typ);
            }
        }
        if !unknown.is_empty() {
            let mut b = Builder::new(m.method, 3, m.transaction);
            let mut error = vec![0, 0, 4, 20];
            error.extend_from_slice(b"Unknown Attribute");
            let unknown: Vec<u8> = unknown.iter().flat_map(|t| t.to_be_bytes()).collect();
            b.attr(ERROR, &error).attr(UNKNOWN, &unknown);
            self.send_client_at(client, &b.finish(Some(&key)), now);
            return;
        }
        match m.method {
            ALLOCATE => self.allocate_at(client, peer, &m, username, key, now),
            REFRESH | PERMISSION | CHANNEL_BIND => {
                if self
                    .allocations
                    .get(&client)
                    .is_none_or(|a| a.expires <= now)
                {
                    self.remove_allocation(client);
                    self.error_at(client, peer, &m, 437, Some(&key), now);
                    return;
                }
                match m.method {
                    REFRESH => self.refresh_at(client, peer, &m, key, now),
                    PERMISSION => self.permission_at(client, peer, &m, key, now),
                    _ => self.channel_bind_at(client, peer, &m, key, now),
                }
            }
            _ => self.error_at(client, peer, &m, 400, Some(&key), now),
        }
    }

    fn allocate_at(
        &mut self,
        client: Client,
        peer: SocketAddr,
        m: &Message<'_>,
        username: String,
        key: [u8; 16],
        now: Instant,
    ) {
        if self
            .allocations
            .get(&client)
            .is_some_and(|a| a.expires <= now)
        {
            self.remove_allocation(client);
        }
        if let Some(a) = self.allocations.get(&client) {
            if a.transaction == m.transaction {
                self.allocated_at(client, peer, m, &key, now);
            } else {
                self.error_at(client, peer, m, 437, Some(&key), now);
            }
            return;
        }
        match m.attr(TRANSPORT) {
            Some([17, _, _, _]) => (),
            Some([_, _, _, _]) => {
                self.error_at(client, peer, m, 442, Some(&key), now);
                return;
            }
            _ => {
                self.error_at(client, peer, m, 400, Some(&key), now);
                return;
            }
        }
        let family = match m.attr(FAMILY) {
            None => 1,
            Some([family @ (1 | 2), _, _, _]) => *family,
            _ => {
                self.error_at(client, peer, m, 400, Some(&key), now);
                return;
            }
        };
        if (family == 1) != self.config.relay_ip.is_ipv4() {
            self.error_at(client, peer, m, 440, Some(&key), now);
            return;
        }
        // Timer sweeps are periodic. An authenticated replacement must not
        // lose quota or a bounded relay port to a lease that already ended.
        self.expire_allocations(now);
        if self.allocations.len() >= self.config.max_allocations {
            self.transport.allocation_quota_refusals =
                self.transport.allocation_quota_refusals.saturating_add(1);
            self.error_at(client, peer, m, 486, Some(&key), now);
            return;
        }
        if self
            .allocations
            .values()
            .filter(|a| a.username == username)
            .count()
            >= self.config.max_per_user
        {
            self.transport.user_quota_refusals =
                self.transport.user_quota_refusals.saturating_add(1);
            self.error_at(client, peer, m, 486, Some(&key), now);
            return;
        }
        let socket = self.bind_relay_socket();
        let Ok(mut socket) = socket else {
            self.transport.relay_bind_failures =
                self.transport.relay_bind_failures.saturating_add(1);
            self.error_at(client, peer, m, 508, Some(&key), now);
            return;
        };
        #[cfg(not(feature = "direct-index"))]
        let token = self.token();
        #[cfg(feature = "direct-index")]
        let token = self.relays.reserve(client);
        let address = socket.local_addr().and_then(|address| {
            self.poll
                .registry()
                .register(&mut socket, token, Interest::READABLE)?;
            Ok(address)
        });
        let Ok(bound_address) = address else {
            #[cfg(feature = "direct-index")]
            self.relays.remove(&token);
            self.error_at(client, peer, m, 508, Some(&key), now);
            return;
        };
        let mut advertised_address = bound_address;
        if let Some(ip) = self.config.advertised_ip {
            advertised_address.set_ip(ip);
        }
        if let Some(mappings) = &self.config.relay_port_mappings {
            // bind_relay_socket selects only validated entries from this map.
            let mapping = mappings
                .iter()
                .find(|mapping| mapping.local_port == bound_address.port())
                .expect("bound mapped port");
            advertised_address.set_port(mapping.advertised_port);
        }
        let lifetime = credential_lifetime(
            &username,
            m.number(LIFETIME)
                .unwrap_or(600)
                .clamp(600, 3600)
                .min(self.config.max_allocation_lifetime),
            SystemTime::now(),
        );
        #[cfg(feature = "connected-udp")]
        let client_socket = self.connected_client(client, token);
        self.insert_allocation(
            client,
            Allocation {
                socket,
                #[cfg(feature = "connected-udp")]
                client_socket,
                token,
                bound_address,
                advertised_address,
                username,
                transaction: m.transaction,
                expires: now + lifetime,
                permissions: Vec::new(),
                channels: Vec::new(),
                bandwidth: Bucket::new(
                    self.config.bytes_per_second,
                    self.config.bytes_per_second,
                    now,
                ),
                requests: Bucket::new(
                    ALLOCATION_REQUESTS_PER_SECOND,
                    ALLOCATION_REQUEST_BURST,
                    now,
                ),
            },
        );
        self.relay_ports.insert(bound_address.port());
        self.advertised_relay_ports
            .insert(advertised_address.port());
        self.own_public_to_local
            .insert(advertised_address.port(), bound_address.port());
        self.own_local_to_public
            .insert(bound_address.port(), advertised_address.port());
        if remote_client(peer.ip(), &self.config) {
            self.last_remote_allocation = Some(unix_time());
        }
        #[cfg(not(feature = "direct-index"))]
        self.relays.insert(token, client);
        self.allocated_at(client, peer, m, &key, now);
    }

    fn bind_relay_socket(&mut self) -> io::Result<UdpSocket> {
        if let Some(mappings) = &self.config.relay_port_mappings {
            for _ in 0..mappings.len() {
                let mapping = mappings[self.next_relay_mapping];
                self.next_relay_mapping = (self.next_relay_mapping + 1) % mappings.len();
                if self.relay_ports.contains(&mapping.local_port) {
                    continue;
                }
                match UdpSocket::bind(SocketAddr::new(self.config.relay_ip, mapping.local_port)) {
                    Ok(socket) => return Ok(socket),
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                    Err(error) => return Err(error),
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "relay port mappings exhausted",
            ));
        }
        let Some((first, last)) = self.config.relay_port_range else {
            return UdpSocket::bind(SocketAddr::new(self.config.relay_ip, 0));
        };
        // Rotate through the bounded range once. Occupied host ports are skipped,
        // but neither capacity exhaustion nor a bind error widens the range.
        for _ in u32::from(first)..=u32::from(last) {
            let port = self.next_relay_port;
            self.next_relay_port = if port == last { first } else { port + 1 };
            if self.relay_ports.contains(&port) {
                continue;
            }
            match UdpSocket::bind(SocketAddr::new(self.config.relay_ip, port)) {
                Ok(socket) => return Ok(socket),
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "relay port range exhausted",
        ))
    }

    fn allocated_at(
        &mut self,
        client: Client,
        peer: SocketAddr,
        m: &Message<'_>,
        key: &[u8],
        now: Instant,
    ) {
        let Some(a) = self.allocations.get(&client) else {
            return;
        };
        let remaining = a.expires.saturating_duration_since(now);
        let lifetime = remaining
            .as_secs()
            .saturating_add(u64::from(remaining.subsec_nanos() != 0))
            .min(3600) as u32;
        let mut b = Builder::new(ALLOCATE, 2, m.transaction);
        b.address(RELAYED, a.advertised_address)
            .address(MAPPED, peer)
            .number(LIFETIME, lifetime)
            .attr(SOFTWARE, b"spry-turn");
        self.send_client_at(client, &b.finish(Some(key)), now);
    }

    fn refresh_at(
        &mut self,
        client: Client,
        peer: SocketAddr,
        m: &Message<'_>,
        key: [u8; 16],
        now: Instant,
    ) {
        let a = self
            .allocations
            .get_mut(&client)
            .expect("checked allocation");
        if let Some(family) = m.attr(FAMILY) {
            if family.len() != 4 {
                self.error_at(client, peer, m, 400, Some(&key), now);
                return;
            }
            if (family[0] == 1) != a.advertised_address.is_ipv4() {
                self.error_at(client, peer, m, 443, Some(&key), now);
                return;
            }
        }
        if m.attr(LIFETIME).is_some() && m.number(LIFETIME).is_none() {
            self.error_at(client, peer, m, 400, Some(&key), now);
            return;
        }
        let duration = credential_lifetime(
            &a.username,
            m.number(LIFETIME)
                .unwrap_or(600)
                .min(self.config.max_allocation_lifetime),
            SystemTime::now(),
        );
        a.expires = now + duration;
        let lifetime = duration
            .as_secs()
            .saturating_add(u64::from(duration.subsec_nanos() != 0)) as u32;
        let mut b = Builder::new(REFRESH, 2, m.transaction);
        b.number(LIFETIME, lifetime);
        if lifetime == 0 {
            // A client can send its next request as soon as it sees success.
            // Close the connected UDP socket first, so that request reaches
            // the listener instead of being queued on a socket we then drop.
            // Stream connections remain open; the listener keeps the same
            // concrete client-facing endpoint as the removed UDP socket.
            self.remove_allocation(client);
        }
        self.send_client_at(client, &b.finish(Some(&key)), now);
    }

    fn peer_allowed(&self, address: SocketAddr) -> bool {
        Self::allowed_peer(
            &self.config,
            &self.relay_ports,
            &self.advertised_relay_ports,
            address,
        )
    }

    fn permission_allowed(&self, address: SocketAddr) -> bool {
        Self::allowed_permission(
            &self.config,
            &self.relay_ports,
            &self.advertised_relay_ports,
            address,
        )
    }

    /// Where to send a packet addressed to `peer`. A router without NAT
    /// loopback drops what the host sends to its own public address, so a
    /// packet for another live allocation's advertised address goes straight
    /// to that allocation's local socket instead. Policy and permissions are
    /// still checked against the advertised address.
    fn own_local_target(
        config: &Config,
        public_to_local: &HashMap<u16, u16>,
        peer: SocketAddr,
    ) -> SocketAddr {
        match config.advertised_ip {
            Some(public) if public != config.relay_ip && peer.ip() == public => public_to_local
                .get(&peer.port())
                .map_or(peer, |&local| SocketAddr::new(config.relay_ip, local)),
            _ => peer,
        }
    }

    /// How a packet from `source` is shown to the receiving allocation. One
    /// sent by another live allocation arrives from its local socket; when
    /// the receiver has a permission for the advertised IP, the packet is
    /// shown as coming from that allocation's advertised address, which is
    /// the only one its client ever learnt.
    fn own_public_source(
        config: &Config,
        local_to_public: &HashMap<u16, u16>,
        permissions: &[Permission],
        now: Instant,
        source: SocketAddr,
    ) -> SocketAddr {
        match config.advertised_ip {
            Some(public) if public != config.relay_ip && source.ip() == config.relay_ip => {
                match local_to_public.get(&source.port()) {
                    Some(&port)
                        if permissions
                            .iter()
                            .any(|p| p.ip == public && p.expires > now) =>
                    {
                        SocketAddr::new(public, port)
                    }
                    _ => source,
                }
            }
            _ => source,
        }
    }

    fn allowed_external_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => {
                let [a, b, c, _] = v.octets();
                !(v.is_private()
                    || v.is_link_local()
                    || v.is_broadcast()
                    || v.is_documentation()
                    || a == 0
                    || a >= 224
                    || (a == 100 && (64..=127).contains(&b))
                    || (a == 198 && (b == 18 || b == 19))
                    || (a == 192 && b == 0 && c == 0))
            }
            IpAddr::V6(v) => {
                // Only global unicast, 2000::/3. That alone refuses the
                // ranges a translator can turn into an IPv4 destination the
                // rules above would refuse: IPv4-mapped and IPv4-compatible
                // addresses and NAT64 64:ff9b::/96 and 64:ff9b:1::/48. It
                // also refuses unique-local, link-local, site-local and the
                // discard prefix. Inside 2000::/3, refuse the IETF special
                // block 2001::/23 (Teredo and others), the documentation
                // ranges 2001:db8::/32 and 3fff::/20, and 6to4 2002::/16,
                // which embeds IPv4.
                let [first, second, ..] = v.segments();
                first & 0xe000 == 0x2000
                    && !(first == 0x2001 && second < 0x0200)
                    && !(first == 0x2001 && second == 0x0db8)
                    && first != 0x2002
                    && first & 0xfff0 != 0x3ff0
            }
        }
    }

    /// CreatePermission is IP-scoped and ignores port 0 per RFC 5766 §9.1 /
    /// RFC 8656 §10.2, while still enforcing own-IP and bridge isolation.
    fn allowed_permission(
        config: &Config,
        ports: &HashSet<u16>,
        advertised_ports: &HashSet<u16>,
        address: SocketAddr,
    ) -> bool {
        let ip = address.ip();
        let port = address.port();
        if config.local_peer_bridge {
            if !local_bridge_address(ip) {
                return false;
            }
            if ip == config.relay_ip {
                return if port == 0 {
                    !ports.is_empty()
                } else {
                    ports.contains(&port)
                };
            }
            if !matches!(ip, IpAddr::V4(peer) if config.bridge_peer_ips.contains(&peer)) {
                return false;
            }
            return port == 0
                || config
                    .relay_port_range
                    .is_some_and(|(first, last)| (first..=last).contains(&port));
        }
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        if ip.is_loopback() && !config.allow_loopback_peers {
            return false;
        }
        if config.relay_port_mappings.is_some()
            && (ip == config.relay_ip || Some(ip) == config.advertised_ip)
        {
            return if port == 0 {
                (ip == config.relay_ip && !ports.is_empty())
                    || (Some(ip) == config.advertised_ip && !advertised_ports.is_empty())
            } else {
                (ip == config.relay_ip && ports.contains(&port))
                    || (ip == config.advertised_ip.unwrap_or(config.relay_ip)
                        && advertised_ports.contains(&port))
            };
        }
        if ip.is_loopback() {
            return config.allow_loopback_peers;
        }
        if ip == config.relay_ip || Some(ip) == config.advertised_ip {
            return if port == 0 {
                (ip == config.relay_ip && !ports.is_empty())
                    || (Some(ip) == config.advertised_ip && !advertised_ports.is_empty())
            } else {
                (ip == config.relay_ip && ports.contains(&port))
                    || (ip == config.advertised_ip.unwrap_or(config.relay_ip)
                        && advertised_ports.contains(&port))
            };
        }
        Self::allowed_external_ip(ip)
    }

    fn allowed_peer(
        config: &Config,
        ports: &HashSet<u16>,
        advertised_ports: &HashSet<u16>,
        address: SocketAddr,
    ) -> bool {
        if address.port() == 0 {
            return false;
        }
        let ip = address.ip();
        if config.local_peer_bridge {
            if !local_bridge_address(ip) {
                return false;
            }
            if ip == config.relay_ip {
                return ports.contains(&address.port());
            }
            if !matches!(ip, IpAddr::V4(peer) if config.bridge_peer_ips.contains(&peer)) {
                return false;
            }
            return config
                .relay_port_range
                .is_some_and(|(first, last)| (first..=last).contains(&address.port()));
        }
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        if ip.is_loopback() && !config.allow_loopback_peers {
            return false;
        }
        // Mapped mode must not let the local-test loopback opt-in bypass
        // exact ownership checks on the configured local/public relay IPs.
        if config.relay_port_mappings.is_some()
            && (ip == config.relay_ip || Some(ip) == config.advertised_ip)
        {
            return (ip == config.relay_ip && ports.contains(&address.port()))
                || (ip == config.advertised_ip.unwrap_or(config.relay_ip)
                    && advertised_ports.contains(&address.port()));
        }
        if ip.is_loopback() {
            return config.allow_loopback_peers;
        }
        if ip == config.relay_ip || Some(ip) == config.advertised_ip {
            return (ip == config.relay_ip && ports.contains(&address.port()))
                || (ip == config.advertised_ip.unwrap_or(config.relay_ip)
                    && advertised_ports.contains(&address.port()));
        }
        Self::allowed_external_ip(ip)
    }

    fn permission_at(
        &mut self,
        client: Client,
        peer: SocketAddr,
        m: &Message<'_>,
        key: [u8; 16],
        now: Instant,
    ) {
        let mut peers = Vec::new();
        for (typ, value) in m.attributes().filter(|(t, _)| *t == PEER) {
            let _ = typ;
            let Some(address) = decode_address(value, &m.transaction) else {
                self.error_at(client, peer, m, 400, Some(&key), now);
                return;
            };
            if address.is_ipv4() != self.config.relay_ip.is_ipv4() {
                self.error_at(client, peer, m, 443, Some(&key), now);
                return;
            }
            if !self.permission_allowed(address) {
                self.error_at(client, peer, m, 403, Some(&key), now);
                return;
            }
            if !peers.contains(&address.ip()) {
                peers.push(address.ip());
            }
        }
        if peers.is_empty() {
            self.error_at(client, peer, m, 400, Some(&key), now);
            return;
        }
        let a = self
            .allocations
            .get_mut(&client)
            .expect("checked allocation");
        a.permissions.retain(|p| p.expires > now);
        let new = peers
            .iter()
            .filter(|ip| !a.permissions.iter().any(|p| p.ip == **ip))
            .count();
        if a.permissions.len() + new > MAX_PEERS {
            self.error_at(client, peer, m, 508, Some(&key), now);
            return;
        }
        for ip in peers {
            Self::permit(a, ip, now);
        }
        self.send_client_at(
            client,
            &Builder::new(PERMISSION, 2, m.transaction).finish(Some(&key)),
            now,
        );
    }

    fn permit(a: &mut Allocation, ip: IpAddr, now: Instant) {
        if let Some(p) = a.permissions.iter_mut().find(|p| p.ip == ip) {
            p.expires = now + Duration::from_secs(300);
        } else {
            a.permissions.push(Permission {
                ip,
                expires: now + Duration::from_secs(300),
            });
        }
    }

    fn channel_bind_at(
        &mut self,
        client: Client,
        peer: SocketAddr,
        m: &Message<'_>,
        key: [u8; 16],
        now: Instant,
    ) {
        let Some(value) = m.attr(CHANNEL).filter(|v| v.len() == 4) else {
            self.error_at(client, peer, m, 400, Some(&key), now);
            return;
        };
        let number = u16::from_be_bytes([value[0], value[1]]);
        let Some(address) = m.address(PEER) else {
            self.error_at(client, peer, m, 400, Some(&key), now);
            return;
        };
        if !(0x4000..=0x4fff).contains(&number) {
            self.error_at(client, peer, m, 400, Some(&key), now);
            return;
        }
        if address.is_ipv4() != self.config.relay_ip.is_ipv4() {
            self.error_at(client, peer, m, 443, Some(&key), now);
            return;
        }
        if !self.peer_allowed(address) {
            self.error_at(client, peer, m, 403, Some(&key), now);
            return;
        }
        let dynamic_policy = self.config.is_dynamic_peer_policy(address.ip());
        let a = self
            .allocations
            .get_mut(&client)
            .expect("checked allocation");
        a.permissions.retain(|p| p.expires > now);
        a.channels.retain(|c| c.expires > now);
        if a.channels.iter().any(|c| {
            (c.number == number || c.peer == address) && (c.number != number || c.peer != address)
        }) {
            self.error_at(client, peer, m, 400, Some(&key), now);
            return;
        }
        if (!a.channels.iter().any(|c| c.number == number) && a.channels.len() >= MAX_PEERS)
            || (!a.permissions.iter().any(|p| p.ip == address.ip())
                && a.permissions.len() >= MAX_PEERS)
        {
            self.error_at(client, peer, m, 508, Some(&key), now);
            return;
        }
        if let Some(c) = a.channels.iter_mut().find(|c| c.number == number) {
            c.expires = now + Duration::from_secs(600);
            c.dynamic_policy = dynamic_policy;
        } else {
            a.channels.push(Channel {
                number,
                peer: address,
                expires: now + Duration::from_secs(600),
                dynamic_policy,
            });
        }
        Self::permit(a, address.ip(), now);
        self.send_client_at(
            client,
            &Builder::new(CHANNEL_BIND, 2, m.transaction).finish(Some(&key)),
            now,
        );
    }

    fn send_indication_at(&mut self, client: Client, m: &Message<'_>, now: Instant) {
        let (Some(peer), Some(data)) = (m.address(PEER), m.attr(DATA)) else {
            return;
        };
        // Permissions are IP-scoped; apply port-sensitive policy to every send.
        if !self.peer_allowed(peer) {
            self.stats.dropped_packets += 1;
            return;
        }
        let Some(a) = self.allocations.get_mut(&client).filter(|a| {
            a.expires > now
                && self
                    .config
                    .credential_authorizer
                    .as_ref()
                    .is_none_or(|allow| allow(&a.username))
        }) else {
            return;
        };
        if !a
            .permissions
            .iter()
            .any(|p| p.ip == peer.ip() && p.expires > now)
            || !Self::within_budget(&mut a.bandwidth, &mut self.aggregate, data.len(), now)
        {
            self.stats.dropped_packets += 1;
            return;
        }
        if let Some((dst_client, dst_slot, use_advertised)) = Self::own_allocation_target(
            &self.config,
            &self.own_public_targets,
            &self.own_local_targets,
            peer,
        ) {
            let sender_source = if use_advertised {
                a.advertised_address
            } else {
                a.bound_address
            };
            self.forwarded(client, data.len());
            self.deliver_to_own_allocation(
                dst_client,
                dst_slot,
                sender_source,
                !use_advertised,
                data,
                now,
            );
            return;
        }
        let target = Self::own_local_target(&self.config, &self.own_public_to_local, peer);
        if a.socket.send_to(data, target).is_ok() {
            self.forwarded(client, data.len());
        } else {
            self.stats.dropped_packets += 1;
        }
    }

    fn write_data_indication_header(
        output: &mut [u8],
        transaction: &[u8; 12],
        address: &[u8],
        address_len: usize,
        data_start: usize,
        total_len: usize,
        payload_len: usize,
    ) {
        output[..2].copy_from_slice(&message_type(DATA_METHOD, 1).to_be_bytes());
        output[2..4].copy_from_slice(&((total_len - 20) as u16).to_be_bytes());
        output[4..8].copy_from_slice(&COOKIE.to_be_bytes());
        output[8..20].copy_from_slice(transaction);
        output[20..22].copy_from_slice(&PEER.to_be_bytes());
        output[22..24].copy_from_slice(&(address_len as u16).to_be_bytes());
        output[24..24 + address_len].copy_from_slice(&address[..address_len]);
        output[data_start - 4..data_start - 2].copy_from_slice(&DATA.to_be_bytes());
        output[data_start - 2..data_start].copy_from_slice(&(payload_len as u16).to_be_bytes());
    }

    fn own_allocation_target(
        config: &Config,
        own_public_targets: &HashMap<u16, (Client, usize)>,
        own_local_targets: &HashMap<u16, (Client, usize)>,
        peer: SocketAddr,
    ) -> Option<(Client, usize, bool)> {
        if let Some(public) = config.advertised_ip {
            if public != config.relay_ip && peer.ip() == public {
                return own_public_targets
                    .get(&peer.port())
                    .map(|&(client, slot)| (client, slot, true));
            }
        }
        if !config.relay_ip.is_loopback() && peer.ip() == config.relay_ip {
            return own_local_targets
                .get(&peer.port())
                .map(|&(client, slot)| (client, slot, false));
        }
        None
    }

    /// Delivers a relay-to-relay hairpin packet directly inside the server
    /// rather than calling `send_to` on `config.relay_ip`. Point-to-point
    /// macOS `utun` VPN interfaces route local-IP packets down the tunnel
    /// instead of loopback.
    fn deliver_to_own_allocation(
        &mut self,
        dst_client: Client,
        dst_slot: usize,
        raw_source: SocketAddr,
        translate_source: bool,
        data: &[u8],
        now: Instant,
    ) {
        let Some(dst) = self.allocations.get_slot_for_mut(dst_slot, dst_client) else {
            self.stats.dropped_packets += 1;
            return;
        };
        if dst.expires <= now
            || self
                .config
                .credential_authorizer
                .as_ref()
                .is_some_and(|allow| !allow(&dst.username))
        {
            return;
        }
        let peer = if translate_source {
            Self::own_public_source(
                &self.config,
                &self.own_local_to_public,
                &dst.permissions,
                now,
                raw_source,
            )
        } else {
            raw_source
        };
        if (self.config.is_dynamic_peer_policy(peer.ip())
            && !Self::allowed_peer(
                &self.config,
                &self.relay_ports,
                &self.advertised_relay_ports,
                peer,
            ))
            || !dst
                .permissions
                .iter()
                .any(|p| p.ip == peer.ip() && p.expires > now)
            || !Self::within_budget(&mut dst.bandwidth, &mut self.aggregate, data.len(), now)
        {
            self.stats.dropped_packets += 1;
            return;
        }
        let mut buf = std::mem::take(&mut self.hairpin_buf);
        buf.clear();
        if let Some(c) = dst
            .channels
            .iter()
            .find(|c| c.peer == peer && c.expires > now)
        {
            if data.len() > u16::MAX as usize {
                self.hairpin_buf = buf;
                self.stats.dropped_packets += 1;
                return;
            }
            let total_len = if matches!(dst_client, Client::Stream(_)) {
                (4 + data.len() + 3) & !3
            } else {
                4 + data.len()
            };
            buf.reserve(total_len);
            buf.extend_from_slice(&c.number.to_be_bytes());
            buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
            buf.extend_from_slice(data);
            buf.resize(total_len, 0);
        } else {
            if data.len() > 65_440 {
                self.hairpin_buf = buf;
                self.stats.dropped_packets += 1;
                return;
            }
            let transaction = self.rng.transaction();
            let (address, address_len) = address_value(peer, &transaction);
            let data_start = 20 + 4 + address_len + 4;
            let total_len = (data_start + data.len() + 3) & !3;
            buf.resize(total_len, 0);
            Self::write_data_indication_header(
                &mut buf,
                &transaction,
                &address,
                address_len,
                data_start,
                total_len,
                data.len(),
            );
            buf[data_start..data_start + data.len()].copy_from_slice(data);
            buf[data_start + data.len()..total_len].fill(0);
        }
        match dst_client {
            Client::Datagram(_) | Client::LocalDatagram(_) => {
                let result = Self::send_datagram_with(
                    dst_client,
                    #[cfg(feature = "connected-udp")]
                    dst.client_socket.as_ref(),
                    &self.listener,
                    self.local_listener.as_ref(),
                    &buf,
                );
                if result.is_ok() {
                    self.forwarded(dst_client, data.len());
                } else {
                    self.stats.dropped_packets += 1;
                }
            }
            Client::Stream(_) => {
                if self.send_client_packet_at(dst_client, &buf, true, now) {
                    self.forwarded(dst_client, data.len());
                }
            }
        }
        self.hairpin_buf = buf;
    }

    fn flush_peer_batch(&mut self, client: Client, batch: &mut TcpReturnBatch) -> bool {
        if batch.frames == 0 {
            return true;
        }
        let frames = std::mem::take(&mut batch.frames);
        let payload_bytes = std::mem::take(&mut batch.payload_bytes);
        batch.bytes = 0;
        let Client::Stream(token) = client else {
            unreachable!("only plain TCP returns are batched");
        };
        let accepted = if let Some(conn) = self.connections.get_mut(&token) {
            if conn
                .flush()
                .and_then(|pending| conn.update_interest(self.poll.registry(), token, pending))
                .is_ok()
            {
                true
            } else {
                self.fail_stream(token);
                false
            }
        } else {
            false
        };
        // Preserve accepted/queued semantics: WouldBlock succeeds, a fatal
        // first flush rejects this batch. Previously accepted pending output
        // has already been counted and must not be counted again here.
        if accepted {
            self.forwarded_batch(client, frames, payload_bytes);
        } else {
            self.stats.dropped_packets += frames as u64;
        }
        accepted
    }

    #[cfg(test)]
    fn send_peer_packet(
        &mut self,
        client: Client,
        bytes: &[u8],
        payload_bytes: usize,
        batch: &mut TcpReturnBatch,
    ) -> bool {
        self.send_peer_packet_at(client, bytes, payload_bytes, batch, Instant::now())
    }

    fn send_peer_packet_at(
        &mut self,
        client: Client,
        bytes: &[u8],
        payload_bytes: usize,
        batch: &mut TcpReturnBatch,
        now: Instant,
    ) -> bool {
        if !batch.enabled || bytes.len() > TCP_RETURN_BATCH_BYTES {
            self.flush_peer_batch(client, batch);
            let accepted = self.send_client_packet_at(client, bytes, true, now);
            if accepted {
                self.forwarded(client, payload_bytes);
            }
            return accepted;
        }
        // Settle the current batch before the queue-cap retry can flush it.
        // Otherwise a successful retry followed by a later fatal flush could
        // reclassify already accepted packets as dropped.
        let needs_queue_retry = match client {
            Client::Stream(token) => self.connections.get(&token).is_some_and(|conn| {
                bytes.len()
                    > (MAX_QUEUE - STREAM_CONTROL_RESERVE)
                        .saturating_sub(conn.output.len() - conn.written)
            }),
            Client::Datagram(_) | Client::LocalDatagram(_) => false,
        };
        if bytes.len() > TCP_RETURN_BATCH_BYTES.saturating_sub(batch.bytes) || needs_queue_retry {
            self.flush_peer_batch(client, batch);
        }
        let accepted = self.send_client_packet_inner_at(client, bytes, true, true, false, now);
        if accepted {
            batch.frames += 1;
            batch.bytes += bytes.len();
            batch.payload_bytes += payload_bytes;
            if batch.frames >= TCP_RETURN_BATCH_FRAMES || batch.bytes >= TCP_RETURN_BATCH_BYTES {
                return self.flush_peer_batch(client, batch);
            }
        }
        accepted
    }

    fn peer_return_batch(&self, client: Client) -> TcpReturnBatch {
        let enabled = match client {
            Client::Stream(token) => self.connections.get(&token).is_some_and(|conn| {
                #[cfg(feature = "tls")]
                if conn.tls.is_some() {
                    return false;
                }
                let _ = conn;
                true
            }),
            Client::Datagram(_) | Client::LocalDatagram(_) => false,
        };
        TcpReturnBatch::new(enabled)
    }

    // Swap only empty storage: blocked writes and their cursor always remain
    // owned by the connection. Closing a borrower releases its owned buffer.
    fn swap_empty_peer_output(&mut self, client: Client) -> bool {
        let Client::Stream(token) = client else {
            return false;
        };
        let Some(conn) = self.connections.get_mut(&token) else {
            return false;
        };
        if !conn.output.is_empty() || conn.written != 0 {
            return false;
        }
        debug_assert!(self.tcp_return_output.is_empty());
        std::mem::swap(&mut conn.output, &mut self.tcp_return_output);
        true
    }

    #[cfg(test)]
    fn receive_peer(&mut self, token: Token, input: &mut [u8]) -> bool {
        self.receive_peer_at(token, input, Instant::now())
    }

    fn receive_peer_at(&mut self, token: Token, input: &mut [u8], now: Instant) -> bool {
        let Some((client, slot)) = self.relay_slot(token) else {
            return false;
        };
        let mut dispatch = PeerReturnDispatch::new();
        let yielded = self.receive_peer_packets_at(client, slot, input, &mut dispatch, now);
        // Includes WouldBlock, expiry/revocation and errors. No pending batch
        // relies on another readiness edge, timer, or datagram to be flushed.
        self.flush_peer_batch(client, &mut dispatch.batch);
        if dispatch.lent_output {
            self.swap_empty_peer_output(client);
        }
        yielded
    }

    #[cfg(test)]
    fn send_peer_return(
        &mut self,
        client: Client,
        bytes: &[u8],
        payload_bytes: usize,
        dispatch: &mut PeerReturnDispatch,
    ) -> bool {
        self.send_peer_return_at(client, bytes, payload_bytes, dispatch, Instant::now())
    }

    fn send_peer_return_at(
        &mut self,
        client: Client,
        bytes: &[u8],
        payload_bytes: usize,
        dispatch: &mut PeerReturnDispatch,
        now: Instant,
    ) -> bool {
        if !dispatch.first_accepted {
            // No look-ahead syscall or batching state for the first eligible
            // return. A singleton uses the immediate forwarding path.
            let accepted = self.send_client_packet_inner_at(client, bytes, true, false, true, now);
            if accepted {
                dispatch.first_accepted = true;
                self.forwarded(client, payload_bytes);
            }
            return accepted;
        }
        if !dispatch.batch_started {
            // Only a second authorised return in this dispatch pays for batch
            // classification and the empty-buffer loan. TLS and UDP stay
            // immediate; pending stream output always keeps its own storage.
            dispatch.batch_started = true;
            dispatch.batch = self.peer_return_batch(client);
            dispatch.lent_output = dispatch.batch.enabled && self.swap_empty_peer_output(client);
        }
        self.send_peer_packet_at(client, bytes, payload_bytes, &mut dispatch.batch, now)
    }

    fn receive_peer_packets_at(
        &mut self,
        client: Client,
        slot: usize,
        input: &mut [u8],
        dispatch: &mut PeerReturnDispatch,
        now: Instant,
    ) -> bool {
        for _ in 0..SOCKET_ATTEMPTS_PER_TURN {
            let Some(a) = self.allocations.get_slot_for_mut(slot, client) else {
                return false;
            };
            // Receive directly after room for the largest TURN header. Return
            // packets prepend their framing without copying the media payload.
            let (n, peer) = match a.socket.recv_from(&mut input[HEADROOM..]) {
                Ok(value) => value,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    self.flush_peer_batch(client, &mut dispatch.batch);
                    continue;
                }
                Err(_) => return false,
            };
            if a.expires <= now
                || self
                    .config
                    .credential_authorizer
                    .as_ref()
                    .is_some_and(|allow| !allow(&a.username))
            {
                return false;
            }
            let peer = Self::own_public_source(
                &self.config,
                &self.own_local_to_public,
                &a.permissions,
                now,
                peer,
            );
            if (self.config.is_dynamic_peer_policy(peer.ip())
                && !Self::allowed_peer(
                    &self.config,
                    &self.relay_ports,
                    &self.advertised_relay_ports,
                    peer,
                ))
                || !a
                    .permissions
                    .iter()
                    .any(|p| p.ip == peer.ip() && p.expires > now)
                || !Self::within_budget(&mut a.bandwidth, &mut self.aggregate, n, now)
            {
                self.stats.dropped_packets += 1;
                self.flush_peer_batch(client, &mut dispatch.batch);
                continue;
            }
            let packet = if let Some(c) = a
                .channels
                .iter()
                .find(|c| c.peer == peer && c.expires > now)
            {
                let begin = HEADROOM - 4;
                input[begin..begin + 2].copy_from_slice(&c.number.to_be_bytes());
                input[begin + 2..HEADROOM].copy_from_slice(&(n as u16).to_be_bytes());
                let end = if matches!(client, Client::Stream(_)) {
                    (HEADROOM + n + 3) & !3
                } else {
                    HEADROOM + n
                };
                input[HEADROOM + n..end].fill(0);
                (begin, end)
            } else {
                // Data indications also use the reserved prefix of this buffer.
                if n > 65_440 {
                    self.stats.dropped_packets += 1;
                    self.flush_peer_batch(client, &mut dispatch.batch);
                    continue;
                }
                let transaction = self.rng.transaction();
                let (address, address_len) = address_value(peer, &transaction);
                let data_start = 20 + 4 + address_len + 4;
                let len = (data_start + n + 3) & !3;
                let begin = HEADROOM - data_start;
                let output = &mut input[begin..begin + len];
                Self::write_data_indication_header(
                    output,
                    &transaction,
                    &address,
                    address_len,
                    data_start,
                    len,
                    n,
                );
                output[data_start + n..len].fill(0);
                (begin, begin + len)
            };
            match client {
                Client::Datagram(_) | Client::LocalDatagram(_) => {
                    let frame = &input[packet.0..packet.1];
                    let result = Self::send_datagram_with(
                        client,
                        #[cfg(feature = "connected-udp")]
                        a.client_socket.as_ref(),
                        &self.listener,
                        self.local_listener.as_ref(),
                        frame,
                    );
                    if result.is_ok() {
                        self.forwarded(client, n);
                    } else {
                        self.stats.dropped_packets += 1;
                    }
                }
                Client::Stream(_) => {
                    if !self.send_peer_return_at(
                        client,
                        &input[packet.0..packet.1],
                        n,
                        dispatch,
                        now,
                    ) {
                        self.flush_peer_batch(client, &mut dispatch.batch);
                        continue;
                    }
                }
            }
        }
        true
    }
}
