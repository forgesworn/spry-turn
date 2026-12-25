#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use spry_turn::{
    auth,
    turn::{Config, FuzzAllocation, Server, unix_time},
    wire::{self, Builder, Message},
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const CLIENTS: usize = 4;
const PEERS: usize = 2;
const OPERATIONS: usize = 48;
const REALM: &str = "spry-turn";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// Loopback sockets this process owns: where the relay's replies and relayed
/// payloads go. Nothing a target does may leave the host.
struct Sockets {
    clients: Vec<UdpSocket>,
    peers: Vec<UdpSocket>,
}

fn sockets() -> &'static Sockets {
    static SOCKETS: OnceLock<Sockets> = OnceLock::new();
    SOCKETS.get_or_init(|| {
        let bind = |count: usize| {
            (0..count)
                .map(|_| {
                    let socket = UdpSocket::bind((LOOPBACK, 0)).expect("loopback socket");
                    socket.set_nonblocking(true).expect("non-blocking socket");
                    socket
                })
                .collect()
        };
        Sockets {
            clients: bind(CLIENTS),
            peers: bind(PEERS),
        }
    })
}

fn address(socket: &UdpSocket) -> SocketAddr {
    socket.local_addr().expect("bound socket")
}

fn drain(socket: &UdpSocket, mut each: impl FnMut(&[u8], SocketAddr)) {
    let mut buffer = [0; 4096];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((length, source)) => each(&buffer[..length], source),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(_) => return,
        }
    }
}

fn server() -> Server {
    let mut config = Config::local(vec![0x5a; 32]);
    config.listen = SocketAddr::new(LOOPBACK, 0);
    // Peers are this process's own loopback sockets and nothing else.
    config.allow_loopback_peers = true;
    // Small enough that four clients and two credentials reach every quota.
    config.max_allocations = 3;
    config.max_per_user = 2;
    config.max_connections = 4;
    config.bytes_per_second = 2048;
    config.aggregate_bytes_per_second = Some(4096);
    for _ in 0..8 {
        match Server::bind(config.clone()) {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => (),
            bound => return bound.expect("relay on loopback"),
        }
    }
    Server::bind(config).expect("relay on loopback")
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn or_zero(&mut self) -> u8 {
        self.byte().unwrap_or(0)
    }

    /// At most `most` bytes; the next byte chooses how many.
    fn bytes(&mut self, most: usize) -> &'a [u8] {
        let wanted = usize::from(self.or_zero()).min(most).min(self.0.len());
        let (taken, rest) = self.0.split_at(wanted);
        self.0 = rest;
        taken
    }
}

struct Session {
    server: Server,
    start: Instant,
    elapsed: Duration,
    /// Two credentials: username and long-term key.
    users: [(String, [u8; 16]); 2],
    nonce: String,
    /// Marks this input's payloads, so one that arrives late from an earlier
    /// input is recognised and ignored.
    tag: [u8; 8],
    transactions: u8,
    last_transaction: [[u8; 12]; CLIENTS],
    /// By operation: its payload was sent by a client that held a permission.
    permitted_send: [bool; OPERATIONS],
    /// By operation: the address its payload was sent to.
    sent_to: [Option<SocketAddr>; OPERATIONS],
    /// By client: its relay socket was read while it held a permission.
    read_while_permitted: [bool; CLIENTS],
    /// By client: every relay address it has held.
    held: [Vec<SocketAddr>; CLIENTS],
}

impl Session {
    fn now(&self) -> Instant {
        self.start + self.elapsed
    }

    fn live(&self) -> Vec<FuzzAllocation> {
        self.server.fuzz_allocations(self.now())
    }

    fn client(index: usize) -> SocketAddr {
        address(&sockets().clients[index])
    }

    /// The live allocation of `client` and whether it may reach loopback.
    fn permitted(&self, client: usize) -> bool {
        self.live().iter().any(|allocation| {
            allocation.client == Self::client(client) && allocation.permissions.contains(&LOOPBACK)
        })
    }

    fn index(client: SocketAddr) -> Option<usize> {
        (0..CLIENTS).find(|index| Self::client(*index) == client)
    }

    /// Whether `address` is one of this target's own sockets or a live relay
    /// address, the only places a payload may go.
    fn owned(&self, address: SocketAddr) -> bool {
        sockets()
            .peers
            .iter()
            .any(|socket| self::address(socket) == address)
            || self
                .live()
                .iter()
                .any(|allocation| allocation.relay == address)
    }

    /// A peer address. Every choice is one of this process's sockets, a live
    /// relay address, or an address the policy refuses whatever the options.
    fn peer(&self, choice: u8) -> SocketAddr {
        let live = self.live();
        let fixed = |text: &str| text.parse().expect("literal");
        match choice % 16 {
            0 | 1 => address(&sockets().peers[0]),
            2 => address(&sockets().peers[1]),
            3 => live
                .first()
                .map_or(address(&sockets().peers[0]), |first| first.relay),
            4 => live
                .last()
                .map_or(address(&sockets().peers[1]), |last| last.relay),
            5 => SocketAddr::new(LOOPBACK, 0),
            6 => fixed("10.0.0.1:1000"),
            7 => fixed("192.168.1.1:1000"),
            8 => fixed("169.254.1.1:1000"),
            9 => fixed("224.0.0.1:1000"),
            10 => fixed("0.0.0.0:1000"),
            11 => fixed("255.255.255.255:1000"),
            12 => fixed("100.64.0.1:1000"),
            13 => fixed("[::1]:1000"),
            14 => fixed("[::ffff:127.0.0.1]:1000"),
            _ => fixed("[2001:db8::1]:1000"),
        }
    }

    fn transaction(&mut self, client: usize, repeat: bool) -> [u8; 12] {
        if !repeat {
            self.transactions = self.transactions.wrapping_add(1);
            self.last_transaction[client] = [self.transactions; 12];
        }
        self.last_transaction[client]
    }

    /// A request with valid long-term credentials for `user`.
    fn signed(
        &mut self,
        client: usize,
        user: usize,
        method: u16,
        repeat: bool,
        fill: impl FnOnce(&mut Builder),
    ) -> Vec<u8> {
        let mut builder = Builder::new(method, 0, self.transaction(client, repeat));
        let (username, key) = &self.users[user];
        builder.attr(wire::USERNAME, username.as_bytes());
        builder.attr(wire::REALM, REALM.as_bytes());
        builder.attr(wire::NONCE, self.nonce.as_bytes());
        fill(&mut builder);
        builder.finish(Some(key))
    }

    fn payload(&self, operation: usize, data: &[u8]) -> Vec<u8> {
        let mut payload = self.tag.to_vec();
        payload.push(operation as u8);
        payload.extend_from_slice(data);
        payload
    }

    /// The operation that sent `payload`, when this input sent it.
    fn sent_by(&self, payload: &[u8]) -> Option<usize> {
        let operation = usize::from(*payload.strip_prefix(&self.tag)?.first()?);
        (operation < OPERATIONS).then_some(operation)
    }

    fn deliver(&mut self, client: usize, bytes: &[u8]) {
        let now = self.now();
        self.server.fuzz_datagram(Self::client(client), bytes, now);
    }

    fn read_relay(&mut self, client: usize) {
        if self.permitted(client) {
            self.read_while_permitted[client] = true;
        }
        let now = self.now();
        self.server.fuzz_peer_return(Self::client(client), now);
    }

    fn step(&mut self, operation: usize, input: &mut Input<'_>) -> Option<()> {
        let choice = input.byte()?;
        let client = usize::from(choice >> 4) % CLIENTS;
        let other_user = (choice >> 6) & 1 == 1;
        let user = (client + usize::from(other_user)) % 2;
        match choice & 0x0f {
            0 | 1 => {
                let variant = input.or_zero();
                let lifetime = u32::from(input.or_zero()) * 16;
                let family = input.or_zero();
                let request =
                    self.signed(client, user, wire::ALLOCATE, variant & 16 != 0, |builder| {
                        let transport = if variant & 2 == 0 { 17 } else { 6 };
                        builder.attr(wire::TRANSPORT, &[transport, 0, 0, 0]);
                        if variant & 1 != 0 {
                            builder.number(wire::LIFETIME, lifetime);
                        }
                        if variant & 4 != 0 {
                            builder.attr(wire::FAMILY, &[family, 0, 0, 0]);
                        }
                        if variant & 8 != 0 {
                            // DONT-FRAGMENT, which this relay does not know.
                            builder.attr(0x001a, &[]);
                        }
                    });
                self.deliver(client, &request);
            }
            2 => {
                let lifetime = input.or_zero();
                let request = self.signed(client, user, wire::REFRESH, false, |builder| {
                    if lifetime != 255 {
                        builder.number(wire::LIFETIME, u32::from(lifetime) * 8);
                    }
                });
                self.deliver(client, &request);
            }
            3 | 4 => {
                let count = input.or_zero() & 3;
                let peers: Vec<_> = (0..=count).map(|_| self.peer(input.or_zero())).collect();
                let request = self.signed(client, user, wire::PERMISSION, false, |builder| {
                    for peer in peers {
                        builder.address(wire::PEER, peer);
                    }
                });
                self.deliver(client, &request);
            }
            5 => {
                let number = input.or_zero();
                let number = if number & 0x80 == 0 {
                    0x4000 + u16::from(number & 7)
                } else {
                    u16::from_be_bytes([input.or_zero(), input.or_zero()])
                };
                let peer = self.peer(input.or_zero());
                let request = self.signed(client, user, wire::CHANNEL_BIND, false, |builder| {
                    builder.attr(wire::CHANNEL, &[(number >> 8) as u8, number as u8, 0, 0]);
                    builder.address(wire::PEER, peer);
                });
                self.deliver(client, &request);
            }
            6 | 7 => {
                let peer = self.peer(input.or_zero());
                let payload = self.payload(operation, input.bytes(200));
                self.permitted_send[operation] = self.permitted(client);
                self.sent_to[operation] = Some(peer);
                let mut indication = Builder::new(wire::SEND, 1, self.transaction(client, false));
                indication.address(wire::PEER, peer);
                indication.attr(wire::DATA, &payload);
                self.deliver(client, &indication.finish(None));
            }
            8 => {
                let number = 0x4000 + u16::from(input.or_zero() & 7);
                let payload = self.payload(operation, input.bytes(200));
                let bound = self
                    .live()
                    .iter()
                    .find(|allocation| allocation.client == Self::client(client))
                    .and_then(|allocation| {
                        allocation
                            .channels
                            .iter()
                            .find(|(bound, _)| *bound == number)
                            .map(|(_, peer)| *peer)
                    });
                self.permitted_send[operation] = self.permitted(client);
                self.sent_to[operation] = bound;
                // The second flag declares one byte more than the frame holds.
                let declared = payload.len() + usize::from(other_user);
                let mut frame = number.to_be_bytes().to_vec();
                frame.extend_from_slice(&(declared as u16).to_be_bytes());
                frame.extend_from_slice(&payload);
                self.deliver(client, &frame);
            }
            9 => {
                let peer = usize::from(input.or_zero()) % PEERS;
                let payload = self.payload(operation, input.bytes(200));
                let Some(allocation) = self.live().into_iter().nth(client) else {
                    return Some(());
                };
                let Some(target) = Self::index(allocation.client) else {
                    return Some(());
                };
                self.sent_to[operation] = Some(allocation.relay);
                let _ = sockets().peers[peer].send_to(&payload, allocation.relay);
                self.read_relay(target);
            }
            10 => self.read_relay(client),
            11 => {
                let step = input.or_zero();
                let seconds = [1, 10, 60, 299, 301, 599, 601, 3601][usize::from(step & 7)];
                self.elapsed += Duration::from_secs(seconds);
                if step & 8 != 0 {
                    let now = self.now();
                    self.server.fuzz_sweep(now);
                }
            }
            12 => {
                let bytes = input.bytes(255);
                // A Send indication is the one unsigned message that names a
                // destination. One built by mutation goes only to an address
                // this target owns.
                if let Some(message) = Message::parse(bytes) {
                    if message.class == 1
                        && message.method == wire::SEND
                        && !message
                            .address(wire::PEER)
                            .is_some_and(|peer| self.owned(peer))
                    {
                        return Some(());
                    }
                }
                self.deliver(client, bytes);
            }
            13 => {
                let method = [
                    wire::ALLOCATE,
                    wire::REFRESH,
                    wire::PERMISSION,
                    wire::CHANNEL_BIND,
                    wire::SEND,
                    wire::DATA_METHOD,
                    0x00b,
                    0xfff,
                ][usize::from(input.or_zero() & 7)];
                let peer = other_user.then(|| self.peer(input.or_zero()));
                let attributes: Vec<_> = (0..input.or_zero() & 3)
                    .map(|_| {
                        let kind = u16::from_be_bytes([input.or_zero(), input.or_zero()]);
                        // Peers come only from the menu above.
                        let kind = if kind == wire::PEER { wire::DATA } else { kind };
                        (kind, input.bytes(64))
                    })
                    .collect();
                let request = self.signed(client, client % 2, method, false, |builder| {
                    if let Some(peer) = peer {
                        builder.address(wire::PEER, peer);
                    }
                    for (kind, value) in attributes {
                        builder.attr(kind, value);
                    }
                });
                self.deliver(client, &request);
            }
            14 => {
                let variant = input.or_zero();
                let (username, key) = self.users[user].clone();
                let mut builder = Builder::new(wire::ALLOCATE, 0, self.transaction(client, false));
                let name: Option<&[u8]> = match variant & 7 {
                    0 => None,
                    1 => Some(b"1000:ended"),
                    2 => Some(b"no expiry"),
                    3 => Some(&[0xff, 0xfe]),
                    _ => Some(username.as_bytes()),
                };
                if let Some(name) = name {
                    builder.attr(wire::USERNAME, name);
                }
                let realm = if variant & 7 == 4 { "elsewhere" } else { REALM };
                builder.attr(wire::REALM, realm.as_bytes());
                let nonce = match variant & 7 {
                    5 => "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    6 => "",
                    _ => &self.nonce,
                };
                builder.attr(wire::NONCE, nonce.as_bytes());
                builder.attr(wire::TRANSPORT, &[17, 0, 0, 0]);
                let request = match (variant >> 3) & 3 {
                    0 => builder.finish(Some(&key)),
                    1 => builder.finish(Some(&[0x11; 16])),
                    _ => builder.finish(None),
                };
                self.deliver(client, &request);
            }
            _ => {
                let request =
                    Builder::new(wire::BINDING, 0, self.transaction(client, false)).finish(None);
                self.deliver(client, &request);
            }
        }
        Some(())
    }

    /// What must hold after every operation.
    fn check(&mut self) {
        self.server.fuzz_check();
        for allocation in self.live() {
            if let Some(client) = Self::index(allocation.client) {
                if !self.held[client].contains(&allocation.relay) {
                    self.held[client].push(allocation.relay);
                }
            }
            let stored = allocation
                .permissions
                .iter()
                .copied()
                .chain(allocation.channels.iter().map(|(_, peer)| peer.ip()));
            for ip in stored {
                assert!(ip.is_loopback(), "{ip} could be reached off this host");
            }
        }
        for socket in &sockets().peers {
            drain(socket, |payload, source| {
                let Some(operation) = self.sent_by(payload) else {
                    return;
                };
                assert!(
                    self.permitted_send[operation],
                    "a payload was relayed for a client holding no permission"
                );
                assert!(
                    self.held.iter().any(|held| held.contains(&source)),
                    "a relayed payload came from {source}, which was never a relay address"
                );
            });
        }
        for (client, socket) in sockets().clients.iter().enumerate() {
            drain(socket, |bytes, _| {
                let payload = if let Some((number, payload)) = wire::channel(bytes) {
                    assert!((0x4000..=0x4fff).contains(&number));
                    payload
                } else {
                    let message =
                        Message::parse(bytes).expect("the relay sent a malformed message");
                    assert!(matches!(message.class, 1..=3));
                    assert!(
                        message.attr(wire::INTEGRITY).is_none()
                            || self.users.iter().any(|(_, key)| message.verify(key)),
                        "a reply is signed with a key no client holds"
                    );
                    if message.class != 1 {
                        return;
                    }
                    assert_eq!(message.method, wire::DATA_METHOD);
                    assert!(message.address(wire::PEER).is_some());
                    message
                        .attr(wire::DATA)
                        .expect("a Data indication carries data")
                };
                let Some(operation) = self.sent_by(payload) else {
                    return;
                };
                assert!(
                    self.sent_to[operation].is_some_and(|relay| self.held[client].contains(&relay)),
                    "a payload reached a client whose relay address it was not sent to"
                );
                assert!(
                    self.read_while_permitted[client],
                    "a payload reached a client holding no permission for its sender"
                );
            });
        }
    }
}

// Authenticated TURN requests, relayed payloads and lease expiry, in any order
// a client could send them. Every message enters through the relay's own
// request handler; replies and payloads travel over real loopback sockets.
fuzz_target!(|data: &[u8]| {
    static INPUTS: AtomicU64 = AtomicU64::new(0);
    let server = server();
    let users = [0, 1].map(|index| {
        let username = format!("{}:fuzz-{index}", unix_time() + 3600);
        let key = auth::key(&username, REALM, &auth::credential(&[0x5a; 32], &username));
        (username, key)
    });
    let mut session = Session {
        nonce: server.fuzz_nonce(LOOPBACK),
        server,
        // After the relay exists, so its own clocks never run ahead of this.
        start: Instant::now(),
        elapsed: Duration::ZERO,
        users,
        tag: INPUTS.fetch_add(1, Ordering::Relaxed).to_be_bytes(),
        transactions: 0,
        last_transaction: [[0; 12]; CLIENTS],
        permitted_send: [false; OPERATIONS],
        sent_to: [None; OPERATIONS],
        read_while_permitted: [false; CLIENTS],
        held: Default::default(),
    };
    let mut input = Input(data);
    for operation in 0..OPERATIONS {
        if session.step(operation, &mut input).is_none() {
            break;
        }
        session.check();
    }
});
