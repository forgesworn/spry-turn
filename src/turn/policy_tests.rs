use super::*;

/// Binds a server on an ephemeral port. `Server::bind` takes a UDP port
/// first and then needs the same number free for TCP, which an unrelated
/// connection can occupy, so a port-0 bind occasionally fails with
/// `AddrInUse` on a busy host. A fresh attempt picks another port; any
/// other error, or a persistent clash, still fails the test.
fn bind_server(config: Config) -> Server {
    const ATTEMPTS: usize = 8;
    for _ in 1..ATTEMPTS {
        match Server::bind(config.clone()) {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => (),
            result => return result.unwrap(),
        }
    }
    Server::bind(config).unwrap()
}

/// Holds a loopback UDP port that a test's relay will bind once it is dropped.
/// Ports the kernel picks for a port-0 bind are the wrong choice here: every
/// parallel test draws from them, so one can be taken in the gap before the
/// relay binds. These stay below the usual ephemeral ranges, and a counter
/// keeps two tests in this process from holding the same one.
fn reserve_relay_port() -> (std::net::UdpSocket, u16) {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    for _ in 0..64 {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        let offset = std::process::id().wrapping_mul(64).wrapping_add(step) % 4_000;
        let port = 28_000 + u16::try_from(offset).unwrap();
        if let Ok(socket) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
            return (socket, port);
        }
    }
    panic!("no free loopback port below the ephemeral range");
}

/// Keeps other tests from starting a child process, which would briefly hold
/// a port this test closes and binds again.
fn no_child_starting() -> std::sync::RwLockReadGuard<'static, ()> {
    crate::STARTING_CHILD
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn drive_until(server: &mut Server, ready: impl Fn(&Server) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !ready(server) && Instant::now() < deadline {
        server.poll_once(Duration::from_millis(10)).unwrap();
    }
    assert!(ready(server), "stream did not progress before the deadline");
}

fn accept_stream(server: &mut Server) {
    let connections = server.connections.len();
    drive_until(server, |server| server.connections.len() > connections);
}

// A successful send can still be waiting for loopback dispatch on macOS.
// Give the queued burst a trip through the interface before forcing a poll
// with no readiness edge. Keep the marker off the socket under test.
fn finish_loopback_burst() {
    let marker = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    marker
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = marker.local_addr().unwrap();
    marker.send_to(&[1], address).unwrap();
    assert_eq!(marker.recv_from(&mut [0; 1]).unwrap(), (1, address));
}

#[test]
fn idle_connections_allocate_no_application_buffers() {
    let (server, _clients, tokens) = batch_output_fixture(8);
    for token in tokens {
        let conn = &server.connections[&token];
        assert_eq!(conn.input.capacity() + conn.output.capacity(), 0);
    }
}

#[test]
fn listener_yields_to_a_quiet_stream_and_resumes_without_a_readiness_edge() {
    let (mut server, mut streams, tokens) = batch_output_fixture(1);
    let quiet = &mut streams[0];
    quiet.set_nonblocking(false).unwrap();
    quiet
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let request = Builder::new(BINDING, 0, [8; 12]).finish(None);
    quiet.write_all(&request).unwrap();
    wait_for_queued(&server, tokens[0], request.len());
    server.queue_stream(tokens[0]);
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client.connect(server.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    // Charge even discarded datagrams. Leave the only valid one for turn two.
    for _ in 0..SOCKET_ATTEMPTS_PER_TURN {
        client.send(&[0]).unwrap();
    }
    client.send(&request).unwrap();
    finish_loopback_burst();
    server
        .poll
        .registry()
        .deregister(&mut server.listener)
        .unwrap();
    server.pending_io.insert(UDP);
    let before = Instant::now();
    server.sweep_at = before;
    server.poll_once(Duration::ZERO).unwrap();
    binding_response(quiet, [8; 12]);
    assert!(server.sweep_at > before);
    assert!(server.pending_io.contains(&UDP));
    server.poll_once(Duration::ZERO).unwrap();
    assert!(server.pending_io.is_empty());
    let mut response = [0; 256];
    let n = client.recv(&mut response).unwrap();
    assert_eq!(Message::parse(&response[..n]).unwrap().transaction, [8; 12]);
}

#[test]
fn watched_policy_skips_idle_scans_but_observes_changes_expiry_and_live_packets() {
    use std::sync::atomic::AtomicUsize;
    let (mut server, _streams, tokens) = batch_output_fixture(1);
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let datagram = Client::Datagram(udp.local_addr().unwrap());
    let stream = Client::Stream(tokens[0]);
    batch_output_relay(&mut server, datagram, peer.local_addr().unwrap());
    batch_output_relay(&mut server, stream, peer.local_addr().unwrap());
    server.allocations.get_mut(&stream).unwrap().username = "other".into();
    let count = Arc::new(AtomicUsize::new(0));
    let allowed = Arc::new(AtomicBool::new(true));
    let calls = count.clone();
    let gate = allowed.clone();
    server.config.credential_authorizer = Some(Arc::new(move |name| {
        calls.fetch_add(1, Ordering::Relaxed);
        name == "other" || gate.load(Ordering::Acquire)
    }));
    let changed = Arc::new(AtomicBool::new(false));
    server.watch_policy_changes(changed.clone());
    server.poll_once(Duration::ZERO).unwrap();
    assert_eq!(count.load(Ordering::Relaxed), 2);
    server.policy_at = Instant::now() + Duration::from_secs(60);
    for _ in 0..100 {
        server.poll_once(Duration::ZERO).unwrap();
        let metrics = server.relay_metrics();
        assert_eq!(
            (metrics.udp_allocations, metrics.stream_allocations),
            (1, 1)
        );
    }
    assert_eq!(count.load(Ordering::Relaxed), 2);
    // Withhold notification to check that the data path is never cached.
    allowed.store(false, Ordering::Release);
    server.receive(datagram, udp.local_addr().unwrap(), &[0x40, 0, 0, 1, 7]);
    assert_eq!(server.stats().forwarded_packets, 0);
    assert_eq!(count.load(Ordering::Relaxed), 3);
    changed.store(true, Ordering::Release);
    server.poll_once(Duration::ZERO).unwrap();
    assert_eq!(server.relay_metrics().udp_allocations, 0);
    assert_eq!(server.relay_metrics().stream_allocations, 1);
    assert!(!changed.load(Ordering::Acquire));
    server.config.credential_authorizer = Some(Arc::new(|_| false));
    server.policy_at = Instant::now();
    server.poll_once(Duration::ZERO).unwrap();
    assert!(server.connections.is_empty());
    assert_eq!(server.relay_metrics().stream_allocations, 0);
}

#[test]
fn waker_interrupts_idle_poll_and_idle_server_does_not_spin_on_policy_timer() {
    use std::sync::atomic::AtomicUsize;
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.credential_authorizer = Some(Arc::new(move |_| {
        count.fetch_add(1, Ordering::Relaxed);
        true
    }));
    let mut server = bind_server(config);
    server.watch_policy_changes(Arc::new(AtomicBool::new(false)));
    let waker = server.waker();
    let trigger = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        waker.wake().unwrap();
    });
    let began = Instant::now();
    server.poll_once(Duration::from_secs(10)).unwrap();
    let elapsed = began.elapsed();
    trigger.join().unwrap();
    assert!(
        elapsed < Duration::from_secs(1),
        "waker did not interrupt blocked poll: {elapsed:?}"
    );
    assert_eq!(
        calls.load(Ordering::Relaxed),
        0,
        "idle poll with no allocations should not invoke credential authorizer"
    );
}

fn wait_for_queued(server: &Server, token: Token, bytes: usize) {
    let mut queued = vec![0; bytes];
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut received = 0;
    while received < bytes && Instant::now() < deadline {
        match server.connections[&token].socket.peek(&mut queued) {
            Ok(n) => received = n,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
            Err(error) => panic!("peek failed: {error}"),
        }
        std::thread::yield_now();
    }
    assert_eq!(received, bytes, "the valid burst is fully queued");
}

fn binding_response(client: &mut std::net::TcpStream, transaction: [u8; 12]) {
    let mut header = [0; 20];
    client.read_exact(&mut header).unwrap();
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let mut bytes = vec![0; 20 + len];
    bytes[..20].copy_from_slice(&header);
    client.read_exact(&mut bytes[20..]).unwrap();
    let response = Message::parse(&bytes).unwrap();
    assert_eq!((response.method, response.class), (BINDING, 2));
    assert_eq!(response.transaction, transaction);
}

#[test]
fn private_turn_declines_standalone_binding_without_a_mapped_address() {
    let (mut server, _, _) = batch_output_fixture(0);
    server.disable_standalone_binding();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let target = server.local_addr().unwrap();
    for (method, class, code) in [(BINDING, 4, 3), (ALLOCATE, 4, 1)] {
        let transaction = [code; 12];
        let mut request = Builder::new(method, 0, transaction);
        if method == ALLOCATE {
            request.attr(TRANSPORT, &[17, 0, 0, 0]);
        }
        socket.send_to(&request.finish(None), target).unwrap();
        drive_until(&mut server, |_| socket.peek_from(&mut [0; 512]).is_ok());
        let mut bytes = [0; 512];
        let (size, source) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(source, target);
        let reply = Message::parse(&bytes[..size]).unwrap();
        assert_eq!((reply.method, reply.class), (method, 3));
        assert_eq!(reply.transaction, transaction);
        assert_eq!(reply.attr(ERROR).unwrap()[..4], [0, 0, class, code]);
        assert!(reply.attr(MAPPED).is_none());
        assert!(reply.attr(0x0001).is_none());
        assert!(server.allocations.is_empty());
    }
}

fn batch_output_fixture(count: usize) -> (Server, Vec<std::net::TcpStream>, Vec<Token>) {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.allow_loopback_peers = true;
    let mut server = bind_server(config);
    let mut clients = Vec::new();
    let mut tokens: Vec<Token> = Vec::new();
    for _ in 0..count {
        let client = std::net::TcpStream::connect_timeout(
            &server.local_addr().unwrap(),
            Duration::from_secs(2),
        )
        .unwrap();
        client.set_nonblocking(true).unwrap();
        accept_stream(&mut server);
        let token = *server
            .connections
            .keys()
            .find(|token| !tokens.contains(*token))
            .unwrap();
        tokens.push(token);
        clients.push(client);
    }
    (server, clients, tokens)
}

fn batch_output_relay(
    server: &mut Server,
    client: Client,
    peer: SocketAddr,
) -> (Token, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap();
    #[cfg(feature = "direct-index")]
    let token = server.relays.reserve(client);
    #[cfg(not(feature = "direct-index"))]
    let token = {
        let token = server.token();
        server.relays.insert(token, client);
        token
    };
    let expires = Instant::now() + Duration::from_secs(60);
    // Generated authorised state isolates storage ownership from auth.
    // Direct receive_peer calls do not need a registered relay readiness edge.
    server.insert_allocation(
        client,
        Allocation {
            socket,
            #[cfg(feature = "connected-udp")]
            client_socket: None,
            token,
            bound_address: address,
            advertised_address: address,
            username: "batch-storage-fixture".into(),
            transaction: [1; 12],
            expires,
            permissions: vec![Permission {
                ip: peer.ip(),
                expires,
            }],
            channels: vec![Channel {
                number: 0x4000,
                peer,
                expires,
                dynamic_policy: true,
            }],
            bandwidth: Bucket::new(64 * 1024 * 1024, 128 * 1024 * 1024, Instant::now()),
            requests: Bucket::new(
                ALLOCATION_REQUESTS_PER_SECOND,
                ALLOCATION_REQUEST_BURST,
                Instant::now(),
            ),
        },
    );
    (token, address)
}

#[test]
fn a_yielding_peer_flushes_each_turn_and_resumes_without_an_edge() {
    let (mut server, mut clients, tokens) = batch_output_fixture(1);
    let key = Client::Stream(tokens[0]);
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let (token, address) = batch_output_relay(&mut server, key, peer.local_addr().unwrap());
    let stream = &mut clients[0];
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    for i in 0..=SOCKET_ATTEMPTS_PER_TURN {
        peer.send_to(&[i as u8; 4], address).unwrap();
    }
    finish_loopback_burst();
    server.pending_io.insert(token);
    for (start, end) in [
        (0, SOCKET_ATTEMPTS_PER_TURN),
        (SOCKET_ATTEMPTS_PER_TURN, SOCKET_ATTEMPTS_PER_TURN + 1),
    ] {
        server.poll_once(Duration::ZERO).unwrap();
        assert_eq!(server.stats().forwarded_packets, end as u64);
        assert_eq!(server.pending_io.contains(&token), start == 0);
        for i in start..end {
            let mut frame = [0; 8];
            stream.read_exact(&mut frame).unwrap();
            assert_eq!(frame[..4], [0x40, 0, 0, 4]);
            assert_eq!(frame[4..], [i as u8; 4]);
        }
    }
    server.pending_io.insert(token);
    server.remove_allocation(key);
    server.poll_once(Duration::ZERO).unwrap();
    assert!(server.pending_io.is_empty());
}

#[test]
#[cfg(all(feature = "connected-udp", unix))]
fn batch_output_dispatch_delivers_large_frame_without_retaining_connection_growth() {
    let (mut server, mut clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    // This regression exercises the drained path. Give the fresh socket
    // room for one 9004-byte frame; it does not manufacture a short write.
    socket2::SockRef::from(&server.connections[&token].socket)
        .set_send_buffer_size(1_048_576)
        .unwrap();
    let original_capacity = server.connections[&token].output.capacity();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_address = peer.local_addr().unwrap();
    let (relay_token, address) = batch_output_relay(&mut server, key, peer_address);
    let payload: Vec<u8> = (0..9000).map(|i| (i % 251) as u8).collect();
    assert_eq!(peer.send_to(&payload, address).unwrap(), payload.len());
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut peek = [0; 1];
    loop {
        match server.allocations[&key].socket.peek_from(&mut peek) {
            Ok((_, from)) => {
                assert_eq!(from, peer_address);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "peer datagram did not arrive");
                std::thread::yield_now();
            }
            Err(error) => panic!("peer peek failed: {error}"),
        }
    }
    let mut scratch = vec![0; MAX_PACKET + HEADROOM];
    server.receive_peer(relay_token, &mut scratch);
    assert!(
        server.connections[&token].output.is_empty(),
        "the fresh socket must drain this single-frame fixture"
    );
    assert_eq!(
        server.connections[&token].output.capacity(),
        original_capacity,
        "a drained dispatch must not retain its batch growth on the connection"
    );
    let mut delivered = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while delivered.len() < payload.len() + 4 && Instant::now() < deadline {
        match clients[0].read(&mut scratch) {
            Ok(0) => panic!("connection closed before the frame was delivered"),
            Ok(n) => delivered.extend_from_slice(&scratch[..n]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::yield_now();
            }
            Err(error) => panic!("client read failed: {error}"),
        }
    }
    assert_eq!(delivered.len(), payload.len() + 4);
    assert_eq!(
        wire::channel(&delivered),
        Some((0x4000, payload.as_slice()))
    );
    assert_eq!(server.stats.forwarded_packets, 1);
    assert_eq!(server.stats.forwarded_bytes, payload.len() as u64);
    assert_eq!(server.stats.dropped_packets, 0);
}

#[test]
fn batch_output_singleton_is_immediate_and_second_return_starts_batch() {
    let (mut server, mut clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    server.tcp_return_output = Vec::with_capacity(TCP_RETURN_BATCH_BYTES);
    let shared_pointer = server.tcp_return_output.as_ptr();
    let own_pointer = server.connections[&token].output.as_ptr();
    let mut dispatch = PeerReturnDispatch::new();
    assert!(server.send_peer_return(key, b"first", 1, &mut dispatch));
    assert!(!dispatch.batch_started);
    assert!(!dispatch.lent_output);
    assert_eq!(server.tcp_return_output.as_ptr(), shared_pointer);
    assert_eq!(server.connections[&token].output.as_ptr(), own_pointer);
    clients[0].set_nonblocking(false).unwrap();
    clients[0]
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut received = [0; 5];
    clients[0].read_exact(&mut received).unwrap();
    assert_eq!(&received, b"first");
    assert_eq!(server.stats.forwarded_packets, 1);
    assert!(server.send_peer_return(key, b"next", 2, &mut dispatch));
    assert!(dispatch.batch_started);
    assert!(dispatch.lent_output);
    assert_eq!(dispatch.batch.frames, 1);
    assert_eq!(server.stats.forwarded_packets, 1);
    assert!(server.flush_peer_batch(key, &mut dispatch.batch));
    assert!(server.swap_empty_peer_output(key));
    clients[0].read_exact(&mut received[..4]).unwrap();
    assert_eq!(&received[..4], b"next");
    assert_eq!(server.stats.forwarded_packets, 2);
    assert_eq!(server.stats.forwarded_bytes, 3);
    assert_eq!(server.connections[&token].output.as_ptr(), own_pointer);
}

#[test]
fn batch_output_first_large_fatal_write_releases_loan_and_counts_once() {
    let (mut server, _clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    let own_pointer = server.connections[&token].output.as_ptr();
    server.connections[&token]
        .socket
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    let mut dispatch = PeerReturnDispatch::new();
    assert!(!server.send_peer_return(key, &vec![0; 9004], 9000, &mut dispatch));
    assert!(!server.connections.contains_key(&token));
    assert_eq!(server.tcp_return_output.as_ptr(), own_pointer);
    assert!(server.tcp_return_output.is_empty());
    assert_eq!(server.stats.forwarded_packets, 0);
    assert_eq!(server.stats.dropped_packets, 1);
    assert_eq!(server.transport.stream_errors, 1);
    assert!(server.flush_peer_batch(key, &mut dispatch.batch));
    assert_eq!(server.stats.dropped_packets, 1);
}

#[test]
#[cfg(all(feature = "connected-udp", unix))]
fn batch_output_first_large_pending_write_keeps_loan_when_next_batch_fails() {
    let (mut server, clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    socket2::SockRef::from(&server.connections[&token].socket)
        .set_send_buffer_size(4096)
        .unwrap();
    socket2::SockRef::from(&clients[0])
        .set_recv_buffer_size(4096)
        .unwrap();
    // The first WouldBlock is not a stable full state everywhere: macOS goes
    // on moving loopback bytes into the receiver after it, freeing tens of
    // KiB, and a delayed test thread could then write the large frame below
    // whole. Fill until the socket stays blocked across short pauses.
    let block = [0x5a; 4096];
    let mut blocked = 0;
    for _ in 0..8192 {
        match server
            .connections
            .get_mut(&token)
            .unwrap()
            .socket
            .write(&block)
        {
            Ok(_) => blocked = 0,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                blocked += 1;
                if blocked == 3 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("socket fill failed: {error}"),
        }
    }
    assert_eq!(
        blocked, 3,
        "bounded socket fill must reach stable backpressure"
    );
    server.tcp_return_output = Vec::with_capacity(TCP_RETURN_BATCH_BYTES);
    let shared_pointer = server.tcp_return_output.as_ptr();
    let own_pointer = server.connections[&token].output.as_ptr();
    let mut dispatch = PeerReturnDispatch::new();
    assert!(server.send_peer_return(key, &vec![0x42; 9004], 9000, &mut dispatch));
    let conn = &server.connections[&token];
    assert!(
        conn.output.len() > conn.written,
        "the large frame must stay partly pending: output {}, written {}",
        conn.output.len(),
        conn.written
    );
    assert_eq!(conn.output.as_ptr(), shared_pointer);
    assert_eq!(server.tcp_return_output.as_ptr(), own_pointer);
    assert_eq!(server.stats.forwarded_packets, 1);
    assert!(server.send_peer_return(key, b"next", 2, &mut dispatch));
    assert!(!dispatch.lent_output, "pending ownership is never swapped");
    server.connections[&token]
        .socket
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    assert!(!server.flush_peer_batch(key, &mut dispatch.batch));
    assert_eq!(server.stats.forwarded_packets, 1);
    assert_eq!(server.stats.forwarded_bytes, 9000);
    assert_eq!(server.stats.dropped_packets, 1);
    assert!(server.tcp_return_output.is_empty());
}

#[test]
fn batch_output_empty_storage_reuses_capacity_across_two_connections() {
    let (mut server, _clients, tokens) = batch_output_fixture(2);
    server.tcp_return_output = Vec::with_capacity(TCP_RETURN_BATCH_BYTES);
    let shared_pointer = server.tcp_return_output.as_ptr();
    let shared_capacity = server.tcp_return_output.capacity();
    for (index, token) in tokens.into_iter().enumerate() {
        let key = Client::Stream(token);
        let original_pointer = server.connections[&token].output.as_ptr();
        let original_capacity = server.connections[&token].output.capacity();
        assert!(server.swap_empty_peer_output(key));
        assert_eq!(server.connections[&token].output.as_ptr(), shared_pointer);
        assert!(server.connections[&token].output.is_empty());
        assert_eq!(server.tcp_return_output.as_ptr(), original_pointer);
        let conn = server.connections.get_mut(&token).unwrap();
        let bytes = vec![index as u8 + 1; 9004];
        conn.queue(&bytes).unwrap();
        assert_eq!(conn.output, bytes);
        // Synthetic successful writer completion, not socket I/O.
        conn.output.clear();
        conn.written = 0;
        assert!(server.swap_empty_peer_output(key));
        assert_eq!(server.connections[&token].output.as_ptr(), original_pointer);
        assert_eq!(
            server.connections[&token].output.capacity(),
            original_capacity
        );
        assert_eq!(server.tcp_return_output.as_ptr(), shared_pointer);
        assert_eq!(server.tcp_return_output.capacity(), shared_capacity);
        assert!(server.tcp_return_output.is_empty());
    }
}

#[test]
fn batch_output_pending_or_partial_bytes_never_change_owner() {
    let (mut server, _clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    server.tcp_return_output = Vec::with_capacity(TCP_RETURN_BATCH_BYTES);
    let shared_pointer = server.tcp_return_output.as_ptr();
    let bytes: Vec<u8> = (0..128).collect();
    server
        .connections
        .get_mut(&token)
        .unwrap()
        .queue(&bytes)
        .unwrap();
    let original_pointer = server.connections[&token].output.as_ptr();
    // Synthetic writer offsets include a fully consumed but uncleared Vec.
    for written in [0, 17, bytes.len()] {
        server.connections.get_mut(&token).unwrap().written = written;
        assert!(!server.swap_empty_peer_output(key));
        let conn = &server.connections[&token];
        assert_eq!(conn.output, bytes);
        assert_eq!(conn.written, written);
        assert_eq!(conn.output.as_ptr(), original_pointer);
        assert_eq!(server.tcp_return_output.as_ptr(), shared_pointer);
    }
    let conn = server.connections.get_mut(&token).unwrap();
    conn.output.clear();
    conn.written = 0;
    assert!(server.swap_empty_peer_output(key));
    let conn = server.connections.get_mut(&token).unwrap();
    conn.queue(&bytes).unwrap();
    conn.written = 17;
    assert!(
        !server.swap_empty_peer_output(key),
        "a pending loan stays with its writer"
    );
    let conn = &server.connections[&token];
    assert_eq!(&conn.output[conn.written..], &bytes[17..]);
    assert_eq!(conn.output.as_ptr(), shared_pointer);
    assert_eq!(server.tcp_return_output.as_ptr(), original_pointer);
    assert!(server.tcp_return_output.is_empty());
}

#[test]
fn batch_output_close_while_lent_leaves_empty_storage_available() {
    let (mut server, _clients, tokens) = batch_output_fixture(2);
    let key = Client::Stream(tokens[0]);
    server.tcp_return_output = Vec::with_capacity(TCP_RETURN_BATCH_BYTES);
    let original_pointer = server.connections[&tokens[0]].output.as_ptr();
    assert!(server.swap_empty_peer_output(key));
    server
        .connections
        .get_mut(&tokens[0])
        .unwrap()
        .queue(b"accepted tail")
        .unwrap();
    server.close(tokens[0]);
    assert!(!server.swap_empty_peer_output(key));
    assert!(!server.connections.contains_key(&tokens[0]));
    assert!(server.tcp_return_output.is_empty());
    assert_eq!(server.tcp_return_output.as_ptr(), original_pointer);
    assert!(server.swap_empty_peer_output(Client::Stream(tokens[1])));
    assert!(server.connections[&tokens[1]].output.is_empty());
    assert_eq!(
        server.connections[&tokens[1]].output.as_ptr(),
        original_pointer
    );
}

#[test]
fn batch_output_flushes_at_frame_and_byte_limits_and_on_dispatch_end() {
    let (mut server, mut clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    let mut batch = server.peer_return_batch(key);
    let small = [0x41; 8];
    for _ in 0..TCP_RETURN_BATCH_FRAMES - 1 {
        assert!(server.send_peer_packet(key, &small, 4, &mut batch));
    }
    let mut buffer = [0; TCP_RETURN_BATCH_BYTES + 4];
    assert_eq!(
        clients[0].read(&mut buffer).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(server.send_peer_packet(key, &small, 4, &mut batch));
    assert_eq!(batch.frames, 0, "frame limit flushes immediately");
    clients[0].set_nonblocking(false).unwrap();
    clients[0]
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    clients[0]
        .read_exact(&mut buffer[..small.len() * TCP_RETURN_BATCH_FRAMES])
        .unwrap();
    assert!(
        buffer[..small.len() * TCP_RETURN_BATCH_FRAMES]
            .iter()
            .all(|b| *b == 0x41)
    );
    let half = vec![0x52; TCP_RETURN_BATCH_BYTES / 2];
    assert!(server.send_peer_packet(key, &half, half.len() - 4, &mut batch));
    assert!(server.send_peer_packet(key, &half, half.len() - 4, &mut batch));
    assert_eq!(batch.frames, 0, "byte limit flushes before the frame limit");
    clients[0]
        .read_exact(&mut buffer[..TCP_RETURN_BATCH_BYTES])
        .unwrap();
    assert!(buffer[..TCP_RETURN_BATCH_BYTES].iter().all(|b| *b == 0x52));
    assert!(server.send_peer_packet(key, b"tail", 0, &mut batch));
    server.flush_peer_batch(key, &mut batch);
    clients[0].read_exact(&mut buffer[..4]).unwrap();
    assert_eq!(&buffer[..4], b"tail");
    assert!(server.connections[&token].output.is_empty());
}

#[test]
fn batch_output_final_fatal_flush_counts_all_unaccepted_payloads() {
    let (mut server, _clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    let mut batch = server.peer_return_batch(key);
    // A local write shutdown makes the next write fail deterministically,
    // without relying on delivery of a remote FIN/RST readiness event.
    server.connections[&token]
        .socket
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    assert!(server.send_peer_packet(key, b"framed-payload", 9, &mut batch));
    assert_eq!(server.stats.forwarded_packets, 0);
    assert!(!server.flush_peer_batch(key, &mut batch));
    assert_eq!(server.stats.forwarded_packets, 0);
    assert_eq!(server.stats.forwarded_bytes, 0);
    assert_eq!(server.transport.stream_bytes, 0);
    assert_eq!(server.stats.dropped_packets, 1);
    assert_eq!(server.transport.stream_errors, 1);
    assert!(!server.connections.contains_key(&token));
    assert!(server.flush_peer_batch(key, &mut batch));
    assert_eq!(server.stats.dropped_packets, 1);
}

#[test]
fn batch_output_threshold_failure_does_not_recount_accepted_batch() {
    let (mut server, _clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    let mut batch = server.peer_return_batch(key);
    assert!(server.send_peer_packet(key, b"first", 1, &mut batch));
    assert!(server.flush_peer_batch(key, &mut batch));
    assert_eq!(server.stats.forwarded_packets, 1);
    server.connections[&token]
        .socket
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    for _ in 0..TCP_RETURN_BATCH_FRAMES - 1 {
        assert!(server.send_peer_packet(key, b"next", 2, &mut batch));
    }
    assert!(!server.send_peer_packet(key, b"last", 3, &mut batch));
    assert_eq!(server.stats.forwarded_packets, 1);
    assert_eq!(server.stats.forwarded_bytes, 1);
    assert_eq!(server.transport.stream_bytes, 1);
    assert_eq!(server.stats.dropped_packets, TCP_RETURN_BATCH_FRAMES as u64);
    assert_eq!(server.transport.stream_errors, 1);
    assert!(server.flush_peer_batch(key, &mut batch));
    assert_eq!(server.stats.dropped_packets, TCP_RETURN_BATCH_FRAMES as u64);
}

#[test]
#[cfg(all(feature = "connected-udp", unix))]
fn batch_output_backpressured_acceptance_is_not_recounted_after_failure() {
    let (mut server, clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    socket2::SockRef::from(&server.connections[&token].socket)
        .set_send_buffer_size(4096)
        .unwrap();
    socket2::SockRef::from(&clients[0])
        .set_recv_buffer_size(4096)
        .unwrap();
    let block = [0x5a; TCP_RETURN_BATCH_BYTES];
    for _ in 0..2048 {
        server.send_client(key, &block);
        let conn = &server.connections[&token];
        if conn.output.len() > conn.written {
            break;
        }
    }
    assert!(server.connections[&token].output.len() > server.connections[&token].written);
    let mut batch = server.peer_return_batch(key);
    assert!(server.send_peer_packet(key, b"queued", 2, &mut batch));
    assert!(server.flush_peer_batch(key, &mut batch));
    assert_eq!(server.stats.forwarded_packets, 1);
    assert_eq!(server.stats.forwarded_bytes, 2);
    // An accepted pending batch remains forwarded when a later batch fails.
    server.connections[&token]
        .socket
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    assert!(server.send_peer_packet(key, b"failed", 3, &mut batch));
    assert!(!server.flush_peer_batch(key, &mut batch));
    assert_eq!(server.stats.forwarded_packets, 1);
    assert_eq!(server.stats.forwarded_bytes, 2);
    assert_eq!(server.transport.stream_bytes, 2);
    assert_eq!(server.stats.dropped_packets, 1);
}

#[test]
fn batch_output_queue_retry_fatal_flush_counts_batch_and_new_frame_once() {
    let (mut server, _clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    let mut batch = server.peer_return_batch(key);
    // Model an already accepted full pending queue, leaving room for one
    // short batch frame. Its historical acceptance must stay untouched.
    server
        .connections
        .get_mut(&token)
        .unwrap()
        .queue(&vec![0; MAX_QUEUE - STREAM_CONTROL_RESERVE - 4])
        .unwrap();
    server.forwarded(key, 100);
    assert!(server.send_peer_packet(key, b"next", 2, &mut batch));
    server.connections[&token]
        .socket
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    assert!(!server.send_peer_packet(key, b"last", 3, &mut batch));
    assert_eq!(server.stats.forwarded_packets, 1);
    assert_eq!(server.stats.forwarded_bytes, 100);
    assert_eq!(server.transport.stream_bytes, 100);
    assert_eq!(server.stats.dropped_packets, 2);
    assert_eq!(server.transport.stream_errors, 1);
    assert!(server.flush_peer_batch(key, &mut batch));
    assert_eq!(server.stats.dropped_packets, 2);
}

#[test]
fn batch_output_excludes_udp_and_tls() {
    let (mut server, _clients, tokens) = batch_output_fixture(1);
    let key = Client::Stream(tokens[0]);
    assert!(server.peer_return_batch(key).enabled);
    assert!(
        !server
            .peer_return_batch(Client::Datagram("127.0.0.1:1".parse().unwrap()))
            .enabled
    );
    #[cfg(feature = "tls")]
    {
        #[derive(Debug)]
        struct NoCertificate;
        impl rustls::server::ResolvesServerCert for NoCertificate {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                None
            }
        }
        let config = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoCertificate));
        server.connections.get_mut(&tokens[0]).unwrap().tls = Some(Box::new(
            rustls::ServerConnection::new(Arc::new(config)).unwrap(),
        ));
        assert!(!server.peer_return_batch(key).enabled);
    }
    server.close(tokens[0]);
    assert!(!server.peer_return_batch(key).enabled);
}

#[test]
#[cfg(all(feature = "connected-udp", unix))]
fn stream_processes_valid_batch_larger_than_input_limit() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    let mut server = bind_server(config);
    let mut client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    client.set_nodelay(true).unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    accept_stream(&mut server);
    let token = *server.connections.keys().next().unwrap();
    socket2::SockRef::from(&server.connections[&token].socket)
        .set_recv_buffer_size(1_048_576)
        .unwrap();
    socket2::SockRef::from(&client)
        .set_send_buffer_size(1_048_576)
        .unwrap();

    let padding = vec![0x5a; 60_000];
    let mut batch = Vec::new();
    for value in 1..=4 {
        let mut request = Builder::new(BINDING, 0, [value; 12]);
        request.attr(0xc001, &padding); // Comprehension-optional padding.
        let frame = request.finish(None);
        assert!(frame.len() <= MAX_PACKET);
        assert!(Message::parse(&frame).is_some());
        batch.extend_from_slice(&frame);
    }
    assert!(batch.len() > MAX_QUEUE);
    client.write_all(&batch).unwrap();
    wait_for_queued(&server, token, batch.len());

    server.stream(token, &mut [0; MAX_PACKET + HEADROOM]);
    assert!(
        server.connections.contains_key(&token),
        "{} valid queued bytes must be parsed without closing at the {}-byte input cap",
        batch.len(),
        MAX_QUEUE
    );
    assert!(server.connections[&token].queued);
    assert!(server.connections[&token].input.len() <= MAX_QUEUE);
    // No second OS edge: the budget continuation must drain the rest.
    server
        .poll
        .registry()
        .deregister(&mut server.connections.get_mut(&token).unwrap().socket)
        .unwrap();
    drive_until(&mut server, |server| server.pending_streams.is_empty());
    assert!(server.connections[&token].input.is_empty());
    for value in 1..=4 {
        binding_response(&mut client, [value; 12]);
    }
}

#[test]
fn stream_retains_partial_frames_and_cleans_up_only_closed_connections() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    let mut server = bind_server(config);
    let mut client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    client.set_nodelay(true).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    accept_stream(&mut server);
    let token = *server.connections.keys().next().unwrap();
    let requests: Vec<_> = (1..=4)
        .map(|value| Builder::new(BINDING, 0, [value; 12]).finish(None))
        .collect();

    // A complete request and the next partial header share one read turn.
    let mut first = requests[0].clone();
    first.extend_from_slice(&requests[1][..9]);
    client.write_all(&first).unwrap();
    drive_until(&mut server, |server| {
        server.connections[&token].input == requests[1][..9]
    });
    binding_response(&mut client, [1; 12]);

    // Complete that header and coalesce another whole request behind it.
    let mut next = requests[1][9..].to_vec();
    next.extend_from_slice(&requests[2]);
    client.write_all(&next).unwrap();
    drive_until(&mut server, |server| {
        server.connections[&token].input.is_empty()
    });
    binding_response(&mut client, [2; 12]);
    binding_response(&mut client, [3; 12]);

    let mut healthy = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    healthy
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    accept_stream(&mut server);
    let healthy_token = *server
        .connections
        .keys()
        .find(|other| **other != token)
        .unwrap();
    client.write_all(&[0x80, 0, 0, 0]).unwrap();
    drive_until(&mut server, |server| {
        !server.connections.contains_key(&token)
    });
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    assert!(server.connections.contains_key(&healthy_token));
    assert_eq!(server.relay_metrics().stream_errors, 1);

    healthy.write_all(&requests[3]).unwrap();
    drive_until(&mut server, |server| {
        server.connections[&healthy_token].last_active > server.connections[&healthy_token].created
    });
    binding_response(&mut healthy, [4; 12]);
    drop(healthy);
    drive_until(&mut server, |server| server.connections.is_empty());
    assert_eq!(
        server.relay_metrics().stream_errors,
        1,
        "ordinary EOF is not a failure"
    );
    assert_eq!(
        server.relay_metrics().stream_forwarded_bytes,
        0,
        "STUN replies are not relayed payload"
    );
}

#[test]
fn stream_capacity_refusals_are_counted_without_displacing_the_live_socket() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.max_connections = 1;
    let mut server = bind_server(config);
    let live = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    accept_stream(&mut server);
    let refused = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    drive_until(&mut server, |server| {
        server.relay_metrics().refused_streams == 1
    });
    assert_eq!(server.relay_metrics().stream_connections, 1);
    assert_eq!(server.relay_metrics().stream_errors, 0);
    drop((live, refused));
    drive_until(&mut server, |server| server.connections.is_empty());
    assert_eq!(server.relay_metrics().stream_errors, 0);
}

#[test]
fn stream_processes_complete_frames_before_eof() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    let mut server = bind_server(config);
    let mut client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    accept_stream(&mut server);
    let mut batch = Builder::new(BINDING, 0, [1; 12]).finish(None);
    batch.extend_from_slice(&Builder::new(BINDING, 0, [2; 12]).finish(None));
    // The incomplete final header is discarded at EOF, after complete frames.
    batch.extend_from_slice(&[0, 1, 0]);
    client.write_all(&batch).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !server.connections.is_empty() && Instant::now() < deadline {
        server.poll_once(Duration::from_millis(10)).unwrap();
    }
    assert!(server.connections.is_empty());
    binding_response(&mut client, [1; 12]);
    binding_response(&mut client, [2; 12]);
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
}

#[test]
fn stream_frame_budget_resumes_buffered_frames_without_new_readiness() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    let mut server = bind_server(config);
    let mut client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    accept_stream(&mut server);
    let token = *server.connections.keys().next().unwrap();
    let mut batch = Vec::new();
    for value in 0..=STREAM_FRAMES_PER_TURN {
        batch.extend_from_slice(&Builder::new(BINDING, 0, [value as u8; 12]).finish(None));
    }
    client.write_all(&batch).unwrap();
    wait_for_queued(&server, token, batch.len());
    server.stream(token, &mut [0; MAX_PACKET + HEADROOM]);
    let conn = &server.connections[&token];
    assert!(conn.queued);
    assert!(conn.input_offset != 0 && conn.input_offset < conn.input.len());
    assert_eq!(
        conn.input.len(),
        batch.len(),
        "consumed prefix stays in place"
    );
    assert_eq!(server.pending_streams.len(), 1);

    server
        .poll
        .registry()
        .deregister(&mut server.connections.get_mut(&token).unwrap().socket)
        .unwrap();
    // Consume any old listener event as well. Only the deferred work can
    // wake the next turn, which must parse input before another read.
    let mut old_events = Events::with_capacity(16);
    server
        .poll
        .poll(&mut old_events, Some(Duration::ZERO))
        .unwrap();
    let started = Instant::now();
    server.poll_once(Duration::from_secs(5)).unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(server.pending_streams.is_empty());
    assert!(server.connections[&token].input.is_empty());
    for value in 0..=STREAM_FRAMES_PER_TURN {
        binding_response(&mut client, [value as u8; 12]);
    }
}

#[test]
fn deferred_streams_deduplicate_and_remove_closed_or_stale_tokens() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.max_connections = 1;
    let mut server = bind_server(config);
    for _ in 0..16 {
        let client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
        drive_until(&mut server, |server| !server.connections.is_empty());
        let token = *server.connections.keys().next().unwrap();
        for _ in 0..4 {
            server.queue_stream(token);
        }
        assert_eq!(server.pending_streams.len(), 1);
        server.close(token);
        assert!(server.pending_streams.is_empty());
        server.queue_stream(token);
        assert!(server.pending_streams.is_empty());
        // A stale token is harmless even if already dequeued elsewhere.
        server.pending_streams.push_back(token);
        server.poll_once(Duration::from_secs(1)).unwrap();
        assert!(server.pending_streams.is_empty());
        drop(client);
    }
}

#[test]
fn hot_stream_yields_to_other_clients_and_expiry_sweeps() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    let mut server = bind_server(config);
    let mut hot = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    hot.set_nodelay(true).unwrap();
    accept_stream(&mut server);
    let hot_token = *server.connections.keys().next().unwrap();

    let mut healthy = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    healthy
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    accept_stream(&mut server);
    let healthy_token = *server
        .connections
        .keys()
        .max_by_key(|token| token.0)
        .unwrap();
    let expired = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    accept_stream(&mut server);
    let expired_token = *server
        .connections
        .keys()
        .max_by_key(|token| token.0)
        .unwrap();
    server.connections.get_mut(&expired_token).unwrap().created =
        Instant::now() - Duration::from_secs(16);
    server.sweep_at = Instant::now();
    let sweep_before = server.sweep_at;

    // Queue the backlog only after every connection is accepted. Accepting
    // drives the server, and each turn spent there would consume part of the
    // backlog before the single turn measured below.
    let indication = Builder::new(BINDING, 1, [1; 12]).finish(None);
    let backlog = indication.repeat(STREAM_FRAMES_PER_TURN * 16);
    hot.write_all(&backlog).unwrap();
    wait_for_queued(&server, hot_token, backlog.len());
    let request = Builder::new(BINDING, 0, [254; 12]).finish(None);
    healthy.write_all(&request).unwrap();
    wait_for_queued(&server, healthy_token, request.len());
    // Force both clients through the same bounded ready snapshot.
    server.queue_stream(hot_token);
    server.queue_stream(healthy_token);
    server.poll_once(Duration::from_secs(5)).unwrap();
    binding_response(&mut healthy, [254; 12]);
    assert!(
        server.connections[&hot_token].queued,
        "hot work remains for the next turn"
    );
    assert!(server.pending_streams.len() <= server.config.max_connections);
    assert!(
        server
            .connections
            .values()
            .all(|conn| conn.input.len() <= MAX_QUEUE)
    );
    assert!(!server.connections.contains_key(&expired_token));
    assert!(server.sweep_at > sweep_before);
    drop(expired);
}

#[test]
#[cfg(feature = "tls")]
fn tls_control_reads_consume_budget_without_plaintext_or_false_eof() {
    #[derive(Debug)]
    struct NoCertificate;
    impl rustls::server::ResolvesServerCert for NoCertificate {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            None
        }
    }

    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    let mut server = bind_server(config);
    let mut client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    accept_stream(&mut server);
    let token = *server.connections.keys().next().unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(NoCertificate));
    server.connections.get_mut(&token).unwrap().tls = Some(Box::new(
        rustls::ServerConnection::new(Arc::new(tls)).unwrap(),
    ));
    // A TLS handshake-record fragment produces no application plaintext.
    client.write_all(&[22]).unwrap();
    wait_for_queued(&server, token, 1);
    let mut budget = StreamBudget {
        reads: 2,
        bytes: 16,
        frames: STREAM_FRAMES_PER_TURN,
    };
    let conn = server.connections.get_mut(&token).unwrap();
    assert!(matches!(
        conn.read(&mut [0; 32], &mut budget).unwrap(),
        StreamRead::Yielded
    ));
    assert_eq!((budget.reads, budget.bytes), (0, 15));
    assert!(conn.input.is_empty());
    budget.reads = 2;
    budget.bytes = 0;
    assert!(matches!(
        conn.read(&mut [0; 32], &mut budget).unwrap(),
        StreamRead::Yielded
    ));
}

#[test]
#[cfg(all(feature = "tls", feature = "connected-udp", unix))]
fn tls_flush_retries_application_after_ciphertext_drain() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use std::{
        fs::{self, OpenOptions},
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        path::PathBuf,
        process::{Child, Command, Stdio},
    };

    struct FixtureDirectory(PathBuf);
    impl Drop for FixtureDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct CertificateProcess(Child);
    impl Drop for CertificateProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // Ephemeral localhost material only: no fixed key/certificate is kept
    // in source, and both the process and its private directory have owners.
    let mut random = [0; 12];
    getrandom::fill(&mut random).unwrap();
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let directory = std::env::temp_dir().join(format!("spry-tls-flush-{suffix}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let fixture = FixtureDirectory(directory);
    let certificate = fixture.0.join("certificate.pem");
    let private_key = fixture.0.join("private-key.pem");
    let openssl_config = fixture.0.join("openssl.cnf");
    for path in [&certificate, &private_key, &openssl_config] {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
    }
    fs::write(
        &openssl_config,
        "[req]\ndistinguished_name=dn\n[dn]\nCN=localhost\n",
    )
    .unwrap();
    let starting = crate::STARTING_CHILD
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut generating = CertificateProcess(
        Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-config",
            ])
            .arg(&openssl_config)
            .args([
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-keyout",
            ])
            .arg(&private_key)
            .arg("-out")
            .arg(&certificate)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    drop(starting);
    let generation_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = generating.0.try_wait().unwrap() {
            assert!(status.success(), "localhost certificate generation failed");
            break;
        }
        assert!(
            Instant::now() < generation_deadline,
            "localhost certificate generation exceeded its deadline"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(generating);
    let certificates = CertificateDer::pem_file_iter(certificate)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(private_key).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificates[0].clone()).unwrap();
    let tls_server = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .unwrap();
    let tls_client = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client_tls = rustls::ClientConnection::new(
        Arc::new(tls_client),
        rustls::pki_types::ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.tls = Some(("127.0.0.1:0".parse().unwrap(), Arc::new(tls_server)));
    let mut server = bind_server(config);
    let mut client =
        std::net::TcpStream::connect(server.tls_listener.as_ref().unwrap().local_addr().unwrap())
            .unwrap();
    client.set_nonblocking(true).unwrap();
    client.set_nodelay(true).unwrap();
    accept_stream(&mut server);
    let token = *server.connections.keys().next().unwrap();
    socket2::SockRef::from(&server.connections[&token].socket)
        .set_send_buffer_size(65_536)
        .unwrap();
    let handshake_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        while client_tls.wants_write() {
            match client_tls.write_tls(&mut client) {
                Ok(0) => panic!("TLS client closed during handshake"),
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("TLS client write failed: {error}"),
            }
        }
        server.poll_once(Duration::from_millis(1)).unwrap();
        match client_tls.read_tls(&mut client) {
            Ok(0) => panic!("TLS server closed during handshake"),
            Ok(_) => {
                client_tls.process_new_packets().unwrap();
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
            Err(error) => panic!("TLS client read failed: {error}"),
        }
        let tls = server.connections[&token].tls.as_ref().unwrap();
        if !client_tls.is_handshaking()
            && !client_tls.wants_write()
            && !tls.is_handshaking()
            && !tls.wants_write()
        {
            break;
        }
        assert!(
            Instant::now() < handshake_deadline,
            "TLS handshake timed out"
        );
    }

    // Stage the exact reachable transition without saturating a kernel
    // socket: a small fixture-only rustls cap makes its writer return zero
    // while ciphertext and a separate application tail are both queued.
    let prefix = vec![0x35; 1024];
    let tail = vec![0x79; 512];
    let conn = server.connections.get_mut(&token).unwrap();
    assert!(!conn.writable_interest, "handshake output already drained");
    conn.tls
        .as_mut()
        .unwrap()
        .set_buffer_limit(Some(prefix.len()));
    conn.queue(&prefix).unwrap();
    assert_eq!(conn.output.capacity(), 0, "TLS accepted the whole frame");
    let tls = conn.tls.as_mut().unwrap();
    assert!(tls.wants_write());
    assert_eq!(tls.writer().write(b"not accepted").unwrap(), 0);
    conn.queue(&tail).unwrap();
    assert_eq!(
        conn.output, tail,
        "a blocked TLS writer must retain the tail"
    );
    conn.update_interest(server.poll.registry(), token, true)
        .unwrap();
    assert!(conn.writable_interest);
    // Consume the actual already-armed edge. Neither another inbound
    // plaintext request nor another application queue call may rescue it.
    let mut events = Events::with_capacity(16);
    let writable_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        server
            .poll
            .poll(&mut events, Some(Duration::from_millis(10)))
            .unwrap();
        if events
            .iter()
            .any(|event| event.token() == token && event.is_writable())
        {
            break;
        }
        assert!(
            Instant::now() < writable_deadline,
            "socket was not writable"
        );
    }
    server.stream(token, &mut [0; MAX_PACKET + HEADROOM]);
    let conn = server
        .connections
        .get(&token)
        .expect("TLS stream stays open");
    assert!(
        !conn.tls.as_ref().unwrap().wants_write(),
        "fixture ciphertext must drain into the writable socket"
    );
    assert!(
        conn.output.is_empty(),
        "TLS ciphertext drained but the application tail was stranded"
    );
    assert_eq!(conn.written, 0);
    assert!(
        !conn.writable_interest,
        "drained stream returns to READ only"
    );
    assert!(
        conn.input.is_empty(),
        "no new client plaintext was supplied"
    );

    // A partial write leaves only the suffix in the application queue. The
    // next frame must follow that suffix even after TLS capacity reopens.
    let partial = vec![0x82; 1536];
    let next = vec![0x23; 64];
    let conn = server.connections.get_mut(&token).unwrap();
    conn.queue(&partial).unwrap();
    assert_eq!(conn.output, partial[prefix.len()..]);
    conn.tls.as_mut().unwrap().set_buffer_limit(Some(MAX_QUEUE));
    conn.queue(&next).unwrap();
    assert_eq!(conn.output, [&partial[prefix.len()..], &next].concat());
    assert!(!conn.flush().unwrap());
    let expected = [prefix, tail, partial, next].concat();
    let mut received = Vec::new();
    let mut buffer = [0; 4096];
    let receive_deadline = Instant::now() + Duration::from_secs(5);
    while received.len() < expected.len() {
        match client_tls.read_tls(&mut client) {
            Ok(0) => panic!("TLS connection closed before the queued bytes arrived"),
            Ok(_) => {
                client_tls.process_new_packets().unwrap();
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
            Err(error) => panic!("TLS receive failed: {error}"),
        }
        loop {
            match client_tls.reader().read(&mut buffer) {
                Ok(0) => panic!("TLS plaintext ended before the queued bytes arrived"),
                Ok(n) => received.extend_from_slice(&buffer[..n]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("TLS plaintext read failed: {error}"),
            }
        }
        assert!(
            Instant::now() < receive_deadline,
            "TLS payload drain timed out"
        );
        std::thread::yield_now();
    }
    assert_eq!(received, expected);
}

/// Two datagram clients with one allocation each, as the fixture for the
/// aggregate cap. Returns the server, each client's socket, each peer's
/// socket and each allocation's relay token and address.
#[cfg(all(feature = "connected-udp", unix))]
#[allow(clippy::type_complexity)]
fn two_allocations(
    aggregate: Option<u64>,
) -> (
    Server,
    Vec<std::net::UdpSocket>,
    Vec<std::net::UdpSocket>,
    Vec<(Token, SocketAddr)>,
) {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.aggregate_bytes_per_second = aggregate;
    let mut server = bind_server(config);
    let (mut clients, mut peers, mut relays) = (Vec::new(), Vec::new(), Vec::new());
    for index in 0..2 {
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let key = Client::Datagram(client.local_addr().unwrap());
        let relay_socket = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = relay_socket.local_addr().unwrap();
        let token = server.relays.reserve(key);
        let expires = Instant::now() + Duration::from_secs(60);
        server.insert_allocation(
            key,
            Allocation {
                socket: relay_socket,
                client_socket: None,
                token,
                bound_address: address,
                advertised_address: address,
                username: format!("aggregate-fixture-{index}"),
                transaction: [1; 12],
                expires,
                permissions: vec![Permission {
                    ip: peer.local_addr().unwrap().ip(),
                    expires,
                }],
                channels: Vec::new(),
                bandwidth: Bucket::new(64 * 1024 * 1024, 128 * 1024 * 1024, Instant::now()),
                requests: Bucket::new(
                    ALLOCATION_REQUESTS_PER_SECOND,
                    ALLOCATION_REQUEST_BURST,
                    Instant::now(),
                ),
            },
        );
        relays.push((token, address));
        clients.push(client);
        peers.push(peer);
    }
    (server, clients, peers, relays)
}

#[test]
fn new_allocations_reclaim_expired_capacity_before_the_periodic_sweep() {
    let _ports = no_child_starting();
    for resource in ["node", "user", "port"] {
        let (reserved, port) = reserve_relay_port();
        let mut config = Config::local(vec![1; 32]);
        config.listen.set_port(0);
        if resource == "node" {
            config.max_allocations = 1;
        } else if resource == "user" {
            config.max_per_user = 1;
        } else {
            config.relay_port_range = Some((port, port));
        }
        let mut server = bind_server(config);
        drop(reserved);
        let first = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let replacement = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        replacement
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let username = format!("{}:capacity-fixture", unix_time() + 300);
        let key = auth::key(
            &username,
            &server.config.realm,
            &auth::credential(&server.config.secret, &username),
        );
        let nonce = server.nonces.issue(
            unix_time(),
            first.local_addr().unwrap().ip(),
            &server.config.realm,
        );
        let mut request = Builder::new(ALLOCATE, 0, [7; 12]);
        request.attr(USERNAME, username.as_bytes());
        request.attr(REALM, b"spry-turn");
        request.attr(NONCE, nonce.as_bytes());
        request.attr(TRANSPORT, &[17, 0, 0, 0]);
        let request = request.finish(Some(&key));
        let address = first.local_addr().unwrap();
        server.receive(Client::Datagram(address), address, &request);
        assert_eq!(server.allocation_count(), 1);
        server
            .allocations
            .get_mut(&Client::Datagram(address))
            .unwrap()
            .expires = Instant::now();
        // A new NAT path can arrive between expiry and the next timer
        // sweep. Its authenticated Allocate must not count expired leases.
        let address = replacement.local_addr().unwrap();
        server.receive(Client::Datagram(address), address, &request);
        let mut bytes = [0; 2048];
        let length = replacement.recv(&mut bytes).unwrap();
        let answer = Message::parse(&bytes[..length]).unwrap();
        assert!(answer.verify(&key));
        assert_eq!(answer.class, 2, "expired {resource} capacity was refused");
        assert_eq!(server.allocation_count(), 1);
        assert!(server.allocations.contains_key(&Client::Datagram(address)));
        if resource == "port" {
            assert_eq!(server.allocated_relay_ports().collect::<Vec<_>>(), [port]);
        }
    }
}

#[test]
fn authenticated_capacity_refusals_have_distinct_aggregate_counters() {
    let _ports = no_child_starting();
    for resource in ["node", "user", "port"] {
        let (reserved, port) = reserve_relay_port();
        let mut config = Config::local(vec![1; 32]);
        config.listen.set_port(0);
        if resource == "node" {
            config.max_allocations = 1;
        } else if resource == "user" {
            config.max_per_user = 1;
        } else {
            config.relay_port_range = Some((port, port));
        }
        let mut server = bind_server(config);
        drop(reserved);
        let first = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let second = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for client in [&first, &second] {
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        let username = format!("{}:quota-fixture", unix_time() + 300);
        let key = auth::key(
            &username,
            &server.config.realm,
            &auth::credential(&server.config.secret, &username),
        );
        let nonce = server.nonces.issue(
            unix_time(),
            first.local_addr().unwrap().ip(),
            &server.config.realm,
        );
        let mut request = Builder::new(ALLOCATE, 0, [7; 12]);
        request.attr(USERNAME, username.as_bytes());
        request.attr(REALM, b"spry-turn");
        request.attr(NONCE, nonce.as_bytes());
        request.attr(TRANSPORT, &[17, 0, 0, 0]);
        let request = request.finish(Some(&key));
        // Retransmissions from the allocated tuple succeed, even at the
        // limit. Unauthenticated requests must not inflate the counters.
        for (client, bytes, expected, error_code) in [
            (&first, request.clone(), 2, None),
            (&first, request.clone(), 2, None),
            (
                &second,
                Builder::new(ALLOCATE, 0, [8; 12]).finish(None),
                3,
                Some(401),
            ),
            (
                &second,
                request,
                3,
                Some(if resource == "port" { 508 } else { 486 }),
            ),
        ] {
            let address = client.local_addr().unwrap();
            server.receive(Client::Datagram(address), address, &bytes);
            let mut answer = [0; 2048];
            let length = client.recv(&mut answer).unwrap();
            let answer = Message::parse(&answer[..length]).unwrap();
            assert_eq!(answer.class, expected);
            if let Some(expected_code) = error_code {
                let error = answer.attr(ERROR).unwrap();
                let code = u16::from(error[2]) * 100 + u16::from(error[3]);
                assert_eq!(code, expected_code);
                if code != 401 {
                    assert!(answer.verify(&key));
                }
            }
        }
        let metrics = server.relay_metrics();
        assert_eq!(
            metrics.allocation_quota_refusals,
            u64::from(resource == "node")
        );
        assert_eq!(metrics.user_quota_refusals, u64::from(resource == "user"));
        assert_eq!(metrics.relay_bind_failures, u64::from(resource == "port"));
        assert_eq!(metrics.refused_streams, 0);
        assert_eq!(server.allocation_count(), 1);
    }
}

#[test]
fn invalid_allocation_lifetime_caps_are_refused_before_binding() {
    for lifetime in [0, 3601] {
        let mut config = Config::local(vec![1; 32]);
        config.listen.set_port(0);
        config.max_allocation_lifetime = lifetime;
        assert!(Server::bind(config).is_err());
    }
}

#[test]
fn zero_lifetime_refresh_tears_down_before_ack_and_preserves_endpoint() {
    let _ports = no_child_starting();
    for wildcard in [false, true] {
        let mut config = Config::local(vec![1; 32]);
        config.listen = if wildcard { "0.0.0.0:0" } else { "127.0.0.1:0" }
            .parse()
            .unwrap();
        config.advertised_ip = Some("203.0.113.7".parse().unwrap());
        config.max_allocations = 1;
        config.max_allocation_lifetime = 60;
        // One port for the first allocation and its replacement, so the
        // second proves that teardown released it.
        let (reserved, relay_port) = reserve_relay_port();
        config.relay_port_range = Some((relay_port, relay_port));
        let mut server = bind_server(config);
        drop(reserved);
        let endpoint = SocketAddr::new(
            "127.0.0.1".parse().unwrap(),
            server.local_addr().unwrap().port(),
        );
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_nonblocking(true).unwrap();
        let address = client.local_addr().unwrap();
        let identity = Client::Datagram(address);
        let username = format!("{}:deallocation-fixture", unix_time() + 300);
        let key = auth::key(
            &username,
            &server.config.realm,
            &auth::credential(&server.config.secret, &username),
        );
        let nonce = server
            .nonces
            .issue(unix_time(), address.ip(), &server.config.realm);
        let request = |method, lifetime| {
            let mut value = Builder::new(method, 0, [7; 12]);
            value.attr(USERNAME, username.as_bytes());
            value.attr(REALM, b"spry-turn");
            value.attr(NONCE, nonce.as_bytes());
            value.attr(TRANSPORT, &[17, 0, 0, 0]);
            value.number(LIFETIME, lifetime);
            value.finish(Some(&key))
        };
        let answer = |server: &mut Server, phase, method, class, expected_lifetime, error_code| {
            let mut bytes = [0; 2048];
            let deadline = Instant::now() + Duration::from_secs(2);
            let (length, source) = loop {
                match client.recv_from(&mut bytes) {
                    Ok(answer) => break answer,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "{phase}, wildcard={wildcard}: reply did not arrive"
                        );
                        // A poll can first report another readiness edge,
                        // including the removed socket. Drive the event
                        // loop until the reply arrives; never resend.
                        server.poll_once(Duration::from_millis(10)).unwrap();
                    }
                    Err(error) => panic!("receive failed: {error}"),
                }
            };
            assert_eq!(
                source, endpoint,
                "the advertised peer IP is not the listener"
            );
            let response = Message::parse(&bytes[..length]).unwrap();
            assert_eq!(
                (response.method, response.class),
                (method, class),
                "{phase}, wildcard={wildcard}: unexpected TURN error {:?}",
                response
                    .attr(ERROR)
                    .map(|error| u16::from(error[2]) * 100 + u16::from(error[3]))
            );
            assert_eq!(response.transaction, [7; 12]);
            assert!(response.verify(&key));
            assert_eq!(response.number(LIFETIME), expected_lifetime);
            if let Some(expected) = error_code {
                let error = response.attr(ERROR).unwrap();
                assert_eq!(u16::from(error[2]) * 100 + u16::from(error[3]), expected);
            }
        };
        server.receive(identity, address, &request(ALLOCATE, 60));
        answer(&mut server, "initial", ALLOCATE, 2, Some(60), None);
        assert_eq!(
            server.allocations[&identity].bound_address.port(),
            relay_port
        );
        #[cfg(all(feature = "connected-udp", unix))]
        assert_eq!(
            server.allocations[&identity].client_socket.is_some(),
            !wildcard
        );
        // send_client's test-only assertion checks that teardown already
        // happened at the send boundary, deterministically rejecting the
        // previous response-before-close ordering without a timing race.
        server.receive(identity, address, &request(REFRESH, 0));
        answer(&mut server, "deallocation", REFRESH, 2, Some(0), None);
        assert_eq!(server.allocation_count(), 0);
        assert!(server.relay_ports.is_empty());
        assert!(server.own_public_to_local.is_empty());
        assert!(server.own_local_to_public.is_empty());
        client.send_to(&request(REFRESH, 60), endpoint).unwrap();
        answer(&mut server, "post-ack", REFRESH, 3, None, Some(437));
        client.send_to(&request(ALLOCATE, 60), endpoint).unwrap();
        answer(&mut server, "replacement", ALLOCATE, 2, Some(60), None);
        assert_eq!(
            server.allocations[&identity].bound_address.port(),
            relay_port
        );
    }
}

#[test]
fn short_allocation_leases_refresh_and_free_an_orphaned_stream_port() {
    let _ports = no_child_starting();
    let (reserved, port) = reserve_relay_port();
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.relay_port_range = Some((port, port));
    config.max_allocation_lifetime = 30;
    let mut server = bind_server(config);
    let mut client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    accept_stream(&mut server);
    let token = *server.connections.keys().next().unwrap();
    let address = client.local_addr().unwrap();
    drop(reserved);
    let username = format!("{}:lease-fixture", unix_time() + 300);
    let key = auth::key(
        &username,
        &server.config.realm,
        &auth::credential(&server.config.secret, &username),
    );
    let nonce = server
        .nonces
        .issue(unix_time(), address.ip(), &server.config.realm);
    let request = |method, lifetime| {
        let mut value = Builder::new(method, 0, [7; 12]);
        value.attr(USERNAME, username.as_bytes());
        value.attr(REALM, b"spry-turn");
        value.attr(NONCE, nonce.as_bytes());
        value.attr(TRANSPORT, &[17, 0, 0, 0]);
        value.number(LIFETIME, lifetime);
        value.finish(Some(&key))
    };
    let answer = |client: &mut std::net::TcpStream, method| {
        let mut header = [0; 20];
        client.read_exact(&mut header).unwrap();
        let mut bytes = header.to_vec();
        bytes.resize(
            20 + usize::from(u16::from_be_bytes([header[2], header[3]])),
            0,
        );
        client.read_exact(&mut bytes[20..]).unwrap();
        let value = Message::parse(&bytes).unwrap();
        assert_eq!((value.method, value.class), (method, 2));
        assert!(value.verify(&key));
        value.number(LIFETIME).unwrap()
    };
    server.receive(Client::Stream(token), address, &request(ALLOCATE, 3600));
    assert_eq!(answer(&mut client, ALLOCATE), 30);
    let allocation = server.allocations.get_mut(&Client::Stream(token)).unwrap();
    allocation.expires = Instant::now() + Duration::from_secs(1);
    server.receive(Client::Stream(token), address, &request(REFRESH, 3600));
    assert_eq!(answer(&mut client, REFRESH), 30);
    assert!(
        server.allocations[&Client::Stream(token)].expires
            > Instant::now() + Duration::from_secs(29)
    );
    // Model an abandoned transport after its thirty-second lease. Sweep
    // must release its one reserved port even though the client stays open.
    server
        .allocations
        .get_mut(&Client::Stream(token))
        .unwrap()
        .expires = Instant::now();
    server.connections.get_mut(&token).unwrap().created = Instant::now() - Duration::from_secs(31);
    server.sweep();
    assert_eq!(server.allocation_count(), 0);
    assert!(!server.connections.contains_key(&token));
    assert!(server.relay_ports.is_empty());
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    let mut replacement = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    replacement
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    accept_stream(&mut server);
    let token = *server.connections.keys().next().unwrap();
    let address = replacement.local_addr().unwrap();
    server.receive(Client::Stream(token), address, &request(ALLOCATE, 3600));
    assert_eq!(answer(&mut replacement, ALLOCATE), 30);
    assert_eq!(
        server.allocations[&Client::Stream(token)]
            .bound_address
            .port(),
        port
    );
    server.receive(Client::Stream(token), address, &request(REFRESH, 0));
    assert_eq!(answer(&mut replacement, REFRESH), 0);
    assert_eq!(server.allocation_count(), 0);
}

#[test]
fn revoked_cached_login_cannot_allocate_or_refresh_again() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let allowed = Arc::new(AtomicBool::new(true));
    let gate = allowed.clone();
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.allow_loopback_peers = true;
    config.credential_authorizer = Some(Arc::new(move |_| gate.load(Ordering::Acquire)));
    let mut server = bind_server(config);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = socket.local_addr().unwrap();
    let username = format!("{}:revocation-fixture", unix_time() + 300);
    let password = auth::credential(&server.config.secret, &username);
    let key = auth::key(&username, &server.config.realm, &password);
    let nonce = server
        .nonces
        .issue(unix_time(), peer.ip(), &server.config.realm);
    let request = |method, transaction| {
        let mut request = Builder::new(method, 0, [transaction; 12]);
        request.attr(USERNAME, username.as_bytes());
        request.attr(REALM, b"spry-turn");
        request.attr(NONCE, nonce.as_bytes());
        request.attr(TRANSPORT, &[17, 0, 0, 0]);
        request.finish(Some(&key))
    };
    server.receive(Client::Datagram(peer), peer, &request(ALLOCATE, 1));
    assert_eq!(server.allocation_count(), 1);
    allowed.store(false, Ordering::Release);
    server.poll_once(Duration::ZERO).unwrap();
    assert_eq!(server.allocation_count(), 0);
    for method in [ALLOCATE, REFRESH] {
        server.receive(Client::Datagram(peer), peer, &request(method, 2));
        assert_eq!(
            server.allocation_count(),
            0,
            "cached credential restored access"
        );
    }
}

#[test]
fn revocation_closes_the_stream_and_a_new_stream_cannot_reuse_its_login() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let allowed = Arc::new(AtomicBool::new(true));
    let gate = allowed.clone();
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.allow_loopback_peers = true;
    config.credential_authorizer = Some(Arc::new(move |_| gate.load(Ordering::Acquire)));
    let mut server = bind_server(config);
    let address = server.local_addr().unwrap();
    let mut client = std::net::TcpStream::connect(address).unwrap();
    accept_stream(&mut server);
    let username = format!("{}:stream-revocation-fixture", unix_time() + 300);
    let password = auth::credential(&server.config.secret, &username);
    let key = auth::key(&username, &server.config.realm, &password);
    let nonce = server.nonces.issue(
        unix_time(),
        client.local_addr().unwrap().ip(),
        &server.config.realm,
    );
    let mut request = Builder::new(ALLOCATE, 0, [7; 12]);
    request.attr(USERNAME, username.as_bytes());
    request.attr(REALM, b"spry-turn");
    request.attr(NONCE, nonce.as_bytes());
    request.attr(TRANSPORT, &[17, 0, 0, 0]);
    let request = request.finish(Some(&key));
    client.write_all(&request).unwrap();
    drive_until(&mut server, |server| server.allocation_count() == 1);
    allowed.store(false, Ordering::Release);
    server.poll_once(Duration::ZERO).unwrap();
    assert_eq!(server.allocation_count(), 0);
    assert!(server.connections.is_empty());
    let mut retry = std::net::TcpStream::connect(address).unwrap();
    retry
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    accept_stream(&mut server);
    retry.write_all(&request).unwrap();
    drive_until(&mut server, |server| {
        server
            .connections
            .values()
            .any(|c| c.last_active > c.created)
    });
    let mut header = [0; 20];
    retry.read_exact(&mut header).unwrap();
    let mut response = header.to_vec();
    response.resize(20 + u16::from_be_bytes([header[2], header[3]]) as usize, 0);
    retry.read_exact(&mut response[20..]).unwrap();
    let response = Message::parse(&response).unwrap();
    assert_eq!((response.method, response.class), (ALLOCATE, 3));
    assert_eq!(server.allocation_count(), 0);
}

#[test]
#[cfg(all(feature = "connected-udp", unix))]
fn a_live_credential_policy_removes_only_the_revoked_allocation() {
    let (mut server, _clients, _peers, _) = two_allocations(None);
    server.config.credential_authorizer =
        Some(Arc::new(|username| username == "aggregate-fixture-1"));
    server.poll_once(Duration::ZERO).unwrap();
    assert_eq!(server.allocation_count(), 1);
    assert_eq!(
        server.allocations.iter().next().unwrap().1.username,
        "aggregate-fixture-1"
    );
}

#[test]
#[cfg(all(feature = "connected-udp", unix))]
fn aggregate_cap_is_spent_by_all_allocations_together() {
    for (aggregate, forwarded, dropped) in [(Some(3000), 3000, 1), (None, 4000, 0)] {
        let (mut server, _clients, peers, relays) = two_allocations(aggregate);
        let payload = [0x42; 1000];
        // Two packets for each allocation: four thousand bytes in all,
        // far inside every allocation's own allowance.
        for (peer, (_, address)) in peers.iter().zip(&relays) {
            peer.send_to(&payload, address).unwrap();
            peer.send_to(&payload, address).unwrap();
        }
        std::thread::sleep(Duration::from_millis(50));
        let mut scratch = vec![0; MAX_PACKET + HEADROOM];
        for (token, _) in &relays {
            server.receive_peer(*token, &mut scratch);
        }
        assert_eq!(
            (server.stats.forwarded_bytes, server.stats.dropped_packets),
            (forwarded, dropped),
            "aggregate {aggregate:?}"
        );
        let metrics = server.relay_metrics();
        assert_eq!(metrics.udp_allocations, 2);
        assert_eq!(metrics.stream_allocations, 0);
        assert_eq!(metrics.udp_forwarded_bytes, forwarded);
        assert_eq!(metrics.stream_forwarded_bytes, 0);
        assert_eq!(metrics.dropped_packets, dropped);
        if aggregate.is_some() {
            // The second allocation was the one cut short, though it had
            // used nothing itself: the cap belongs to the total.
            assert_eq!(server.stats.forwarded_packets, 3);
        }
    }
}

#[test]
fn a_refusal_by_the_aggregate_returns_the_allocations_own_tokens() {
    let now = Instant::now();
    let mut allocation = Bucket::new(1000, 1000, now);
    let mut aggregate = Some(Bucket::new(500, 500, now));
    assert!(!Server::within_budget(
        &mut allocation,
        &mut aggregate,
        600,
        now
    ));
    // The allocation still holds its whole second, and the aggregate
    // was not charged for the packet it refused.
    assert!(Server::within_budget(&mut allocation, &mut None, 1000, now));
    assert!(Server::within_budget(
        &mut Bucket::new(1000, 1000, now),
        &mut aggregate,
        500,
        now
    ));
    // Without an aggregate only the allocation's own limit applies.
    assert!(!Server::within_budget(
        &mut Bucket::new(1000, 1000, now),
        &mut None,
        1001,
        now
    ));
}

#[test]
fn a_zero_aggregate_is_refused_at_bind() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.aggregate_bytes_per_second = Some(0);
    assert!(Server::bind(config).is_err());
}

#[test]
fn only_addresses_beyond_the_hosts_own_networks_count_as_remote() {
    let mut config = Config::local(vec![1; 32]);
    config.relay_ip = "198.51.100.20".parse().unwrap();
    config.advertised_ip = Some("203.0.113.7".parse().unwrap());
    for local in [
        "127.0.0.1",
        "0.0.0.0",
        "10.1.2.3",
        "172.16.0.9",
        "192.168.1.5",
        "169.254.7.7",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fd00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:192.168.1.5",
        "::ffff:127.0.0.1",
        // The host itself, through its router or on its own interface.
        "203.0.113.7",
        "198.51.100.20",
        "::ffff:203.0.113.7",
    ] {
        assert!(
            !remote_client(local.parse().unwrap(), &config),
            "{local} is local"
        );
    }
    for remote in ["198.51.100.99", "100.64.0.1", "8.8.8.8", "2001:db8::1"] {
        assert!(
            remote_client(remote.parse().unwrap(), &config),
            "{remote} is remote"
        );
    }
}

#[test]
#[cfg(all(feature = "connected-udp", unix))]
fn relay_overload_preserves_stream_and_resumes_both_framing_paths() {
    // Below macOS's 9216-byte UDP datagram limit. Socket capacity can
    // change while the test runs, so observe an actual drop in a bounded
    // non-reading burst rather than assuming its first frame must drop.
    const OVERLOAD_PAYLOAD: usize = 8192;
    for channel in [None, Some(0x4000_u16)] {
        let mut config = Config::local(vec![1; 32]);
        config.listen.set_port(0);
        let mut server = bind_server(config);
        // Small buffers reach real backpressure promptly, but neither
        // their requested size nor an earlier WouldBlock fixes how many
        // bytes a later retry flush can accept on every supported OS.
        let client = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        client.set_recv_buffer_size(2048).unwrap();
        client
            .connect(&server.local_addr().unwrap().into())
            .unwrap();
        let mut client = std::net::TcpStream::from(client);
        client.set_nonblocking(true).unwrap();
        accept_stream(&mut server);
        let token = *server.connections.keys().next().unwrap();
        let key = Client::Stream(token);
        socket2::SockRef::from(&server.connections[&token].socket)
            .set_send_buffer_size(1024)
            .unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_address = peer.local_addr().unwrap();
        let relay_socket = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = relay_socket.local_addr().unwrap();
        let relay_token = server.relays.reserve(key);
        let expires = Instant::now() + Duration::from_secs(60);
        // Generated authorised state isolates overload from the separately
        // tested authentication path; both actual UDP framing branches run.
        server.insert_allocation(
            key,
            Allocation {
                socket: relay_socket,
                client_socket: None,
                token: relay_token,
                bound_address: address,
                advertised_address: address,
                username: "overload-fixture".into(),
                transaction: [1; 12],
                expires,
                permissions: vec![Permission {
                    ip: peer_address.ip(),
                    expires,
                }],
                channels: channel
                    .map(|number| Channel {
                        number,
                        peer: peer_address,
                        expires,
                        dynamic_policy: true,
                    })
                    .into_iter()
                    .collect(),
                bandwidth: Bucket::new(64 * 1024 * 1024, 128 * 1024 * 1024, Instant::now()),
                requests: Bucket::new(
                    ALLOCATION_REQUESTS_PER_SECOND,
                    ALLOCATION_REQUEST_BURST,
                    Instant::now(),
                ),
            },
        );

        let block = vec![0x5a; 32_768];
        let mut expected = 0;
        for _ in 0..1024 {
            server.send_client(key, &block);
            expected += block.len();
            let conn = server
                .connections
                .get(&token)
                .expect("bounded fill stays connected");
            if conn.written < conn.output.len() {
                break;
            }
        }
        let conn = server.connections.get_mut(&token).unwrap();
        let pending = conn.output.len() - conn.written;
        assert!(pending != 0, "socket is genuinely backpressured");
        let fill = MAX_QUEUE - STREAM_CONTROL_RESERVE - pending;
        conn.queue(&vec![0x5a; fill]).unwrap();
        expected += fill;
        let prefix_len = expected;
        let payload = vec![0x7e; OVERLOAD_PAYLOAD];
        let mut scratch = vec![0; MAX_PACKET + HEADROOM];
        let wait_for_peer = |server: &Server| {
            let queued_by = Instant::now() + Duration::from_secs(2);
            let mut peek = vec![0; OVERLOAD_PAYLOAD];
            loop {
                match server.allocations[&key].socket.peek_from(&mut peek) {
                    Ok((n, from)) => {
                        assert_eq!((n, from), (payload.len(), peer_address));
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < queued_by, "peer datagram did not arrive");
                        std::thread::yield_now();
                    }
                    Err(e) => panic!("peer peek failed: {e}"),
                }
            }
        };
        let saturate_by = Instant::now() + Duration::from_secs(5);
        let mut admitted = 0_u64;
        let mut observed_drop = false;
        for attempt in 0..256 {
            assert!(
                Instant::now() < saturate_by,
                "saturation deadline at {attempt}"
            );
            let conn = &server.connections[&token];
            let queued = conn.output.clone();
            let written = conn.written;
            let forwarded = server.stats.forwarded_packets;
            let dropped = server.stats.dropped_packets;
            peer.send_to(&payload, address).unwrap();
            wait_for_peer(&server);
            server.receive_peer(relay_token, &mut scratch);
            assert!(
                server.connections.contains_key(&token),
                "UDP overload must retain control stream"
            );
            assert!(server.allocations.contains_key(&key));
            match (
                server.stats.forwarded_packets - forwarded,
                server.stats.dropped_packets - dropped,
            ) {
                (1, 0) => admitted += 1,
                (0, 1) => {
                    let conn = &server.connections[&token];
                    assert!(
                        conn.output == queued && conn.written >= written,
                        "drop cannot truncate or partly queue a new frame"
                    );
                    observed_drop = true;
                    break;
                }
                outcome => panic!("frame must be wholly admitted or dropped: {outcome:?}"),
            }
        }
        assert!(
            observed_drop,
            "bounded non-reading burst did not reach overload"
        );
        assert_eq!(server.stats.dropped_packets, 1);
        assert_eq!(
            (server.stats.forwarded_packets, server.stats.forwarded_bytes),
            (admitted, admitted * payload.len() as u64)
        );
        // Every admitted frame must survive, even if an earlier retry
        // flush legitimately freed enough capacity to accept it.
        let frame_len = if channel.is_some() {
            4 + payload.len()
        } else {
            let (_, address_len) = address_value(peer_address, &[0; 12]);
            (20 + 4 + address_len + 4 + payload.len() + 3) & !3
        };
        expected += admitted as usize * frame_len;

        // Ordinary control traffic still has space within the same cap.
        server.send_client(key, b"ctrl");
        expected += 4;
        assert!(server.connections.contains_key(&token));
        // Saturation is proven above. Restore send capacity so recovery
        // tests writable progress rather than OS delayed-ACK pacing.
        socket2::SockRef::from(&server.connections[&token].socket)
            .set_send_buffer_size(1_048_576)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut received = Vec::new();
        while received.len() < expected && Instant::now() < deadline {
            match client.read(&mut scratch) {
                Ok(0) => panic!("control stream closed while draining"),
                Ok(n) => received.extend_from_slice(&scratch[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => panic!("drain failed: {e}"),
            }
            server.poll_once(Duration::from_millis(1)).unwrap();
        }
        assert_eq!(received.len(), expected);
        assert!(received[..prefix_len].iter().all(|byte| *byte == 0x5a));
        let mut frames = &received[prefix_len..expected - 4];
        for _ in 0..admitted {
            let len = wire::frame_len(frames).expect("complete admitted frame");
            assert_eq!(len, frame_len);
            let frame = &frames[..len];
            if let Some(number) = channel {
                assert_eq!(wire::channel(frame), Some((number, payload.as_slice())));
            } else {
                let indication = Message::parse(frame).unwrap();
                assert_eq!((indication.method, indication.class), (DATA_METHOD, 1));
                assert_eq!(indication.attr(DATA), Some(payload.as_slice()));
            }
            frames = &frames[len..];
        }
        assert!(frames.is_empty(), "no truncated or extra admitted frames");
        assert_eq!(&received[expected - 4..], b"ctrl");
        assert!(server.connections[&token].output.is_empty());

        peer.send_to(&payload, address).unwrap();
        wait_for_peer(&server);
        server.receive_peer(relay_token, &mut scratch);
        assert_eq!(server.stats.dropped_packets, 1);
        assert_eq!(
            (server.stats.forwarded_packets, server.stats.forwarded_bytes),
            (admitted + 1, (admitted + 1) * payload.len() as u64)
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut bytes = Vec::new();
        loop {
            match client.read(&mut scratch) {
                Ok(0) => panic!("resumed stream closed"),
                Ok(n) => bytes.extend_from_slice(&scratch[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => panic!("resumed read failed: {e}"),
            }
            server.poll_once(Duration::from_millis(1)).unwrap();
            if wire::frame_len(&bytes).is_some_and(|len| len == bytes.len()) {
                break;
            }
            assert!(Instant::now() < deadline, "resumed frame did not drain");
        }
        if let Some(number) = channel {
            assert_eq!(wire::channel(&bytes), Some((number, payload.as_slice())));
        } else {
            let indication = Message::parse(&bytes).unwrap();
            assert_eq!((indication.method, indication.class), (DATA_METHOD, 1));
            assert_eq!(indication.attr(DATA), Some(payload.as_slice()));
        }
        // Control overload still uses the original full-cap close policy.
        server
            .connections
            .get_mut(&token)
            .unwrap()
            .queue(&vec![0; MAX_QUEUE])
            .unwrap();
        server.send_client(key, b"x");
        assert!(!server.connections.contains_key(&token));
        assert!(!server.allocations.contains_key(&key));
        assert_eq!(server.stats.dropped_packets, 1);
    }
}

#[cfg(all(feature = "connected-udp", unix))]
fn recovered_relay_packet(channel: Option<u16>) {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    let mut server = bind_server(config);
    let mut client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    client.set_nonblocking(true).unwrap();
    accept_stream(&mut server);
    let token = *server.connections.keys().next().unwrap();
    let key = Client::Stream(token);
    socket2::SockRef::from(&server.connections[&token].socket)
        .set_send_buffer_size(1024)
        .unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_address = peer.local_addr().unwrap();
    let relay_socket = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = relay_socket.local_addr().unwrap();
    let relay_token = server.relays.reserve(key);
    let expires = Instant::now() + Duration::from_secs(60);
    server.insert_allocation(
        key,
        Allocation {
            socket: relay_socket,
            client_socket: None,
            token: relay_token,
            bound_address: address,
            advertised_address: address,
            username: "recovered-stream-fixture".into(),
            transaction: [1; 12],
            expires,
            permissions: vec![Permission {
                ip: peer_address.ip(),
                expires,
            }],
            channels: channel
                .map(|number| Channel {
                    number,
                    peer: peer_address,
                    expires,
                    dynamic_policy: true,
                })
                .into_iter()
                .collect(),
            bandwidth: Bucket::new(64 * 1024 * 1024, 128 * 1024 * 1024, Instant::now()),
            requests: Bucket::new(
                ALLOCATION_REQUESTS_PER_SECOND,
                ALLOCATION_REQUEST_BURST,
                Instant::now(),
            ),
        },
    );

    // First reach genuine nonblocking socket backpressure, then fill
    // only the existing bounded application queue, as a relay burst can.
    let block = vec![0x5a; 32_768];
    let mut expected_prefix = 0;
    for _ in 0..1024 {
        server.send_client(key, &block);
        expected_prefix += block.len();
        let conn = &server.connections[&token];
        if conn.written < conn.output.len() {
            break;
        }
    }
    let conn = server.connections.get_mut(&token).unwrap();
    let pending = conn.output.len() - conn.written;
    assert!(pending != 0, "socket is genuinely backpressured");
    let fill = MAX_QUEUE - STREAM_CONTROL_RESERVE - pending;
    conn.queue(&vec![0x5a; fill]).unwrap();
    expected_prefix += fill;
    let queued = (conn.output.clone(), conn.written);
    let kernel_prefix = expected_prefix - (MAX_QUEUE - STREAM_CONTROL_RESERVE);

    // Recover kernel writability without servicing the server's stream
    // handler: the next ready event may instead be this relay socket.
    socket2::SockRef::from(&conn.socket)
        .set_send_buffer_size(1_048_576)
        .unwrap();
    let mut scratch = vec![0; MAX_PACKET + HEADROOM];
    let mut received = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while received.len() < kernel_prefix && Instant::now() < deadline {
        match client.read(&mut scratch) {
            Ok(0) => panic!("stream closed before writable recovery"),
            Ok(n) => received.extend_from_slice(&scratch[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
            Err(e) => panic!("recovery read failed: {e}"),
        }
    }
    assert_eq!(received.len(), kernel_prefix);
    let mut events = Events::with_capacity(16);
    let mut writable = false;
    while !writable && Instant::now() < deadline {
        server
            .poll
            .poll(&mut events, Some(Duration::from_millis(1)))
            .unwrap();
        writable = events
            .iter()
            .any(|event| event.token() == token && event.is_writable());
    }
    assert!(writable, "destination socket recovered write capacity");
    let conn = &server.connections[&token];
    assert_eq!((&conn.output, conn.written), (&queued.0, queued.1));
    assert!(conn.writable_interest);

    let payload = vec![0x7e; 2048];
    peer.send_to(&payload, address).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match server.allocations[&key].socket.peek_from(&mut scratch) {
            Ok((n, from)) => {
                assert_eq!((n, from), (payload.len(), peer_address));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "authorised relay packet did not arrive"
                );
                std::thread::yield_now();
            }
            Err(e) => panic!("relay peek failed: {e}"),
        }
    }
    server.receive_peer(relay_token, &mut scratch);
    assert_eq!(
        server.stats.dropped_packets, 0,
        "a recovered writable stream must retry queued output before dropping the new relay packet"
    );
    assert_eq!(
        (server.stats.forwarded_packets, server.stats.forwarded_bytes),
        (1, payload.len() as u64)
    );
    assert!(server.allocations.contains_key(&key));
    let metrics = server.relay_metrics();
    assert_eq!(
        (
            metrics.udp_allocations,
            metrics.stream_allocations,
            metrics.stream_connections
        ),
        (0, 1, 1)
    );
    assert_eq!(
        (metrics.udp_forwarded_bytes, metrics.stream_forwarded_bytes),
        (0, payload.len() as u64)
    );
    assert_eq!(metrics.stream_errors, 0);
    let conn = &server.connections[&token];
    assert!(conn.output.is_empty());
    assert!(
        !conn.writable_interest,
        "drained output returns to read interest"
    );

    // No new server poll/flush or inbound control data may rescue this
    // delivery. Both the old prefix and the new whole frame must arrive.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match client.read(&mut scratch) {
            Ok(0) => panic!("stream closed while reading the admitted frame"),
            Ok(n) => received.extend_from_slice(&scratch[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
            Err(e) => panic!("frame read failed: {e}"),
        }
        if received.len() >= expected_prefix
            && wire::frame_len(&received[expected_prefix..])
                .is_some_and(|len| len == received.len() - expected_prefix)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "admitted relay frame did not drain"
        );
    }
    assert!(received[..expected_prefix].iter().all(|byte| *byte == 0x5a));
    let frame = &received[expected_prefix..];
    if let Some(number) = channel {
        assert_eq!(wire::channel(frame), Some((number, payload.as_slice())));
    } else {
        let indication = Message::parse(frame).unwrap();
        assert_eq!((indication.method, indication.class), (DATA_METHOD, 1));
        assert_eq!(indication.attr(DATA), Some(payload.as_slice()));
    }
}

#[test]
#[cfg(all(feature = "connected-udp", unix))]
fn relay_indication_retries_recovered_stream_before_overload_drop() {
    recovered_relay_packet(None);
}

#[test]
#[cfg(all(feature = "connected-udp", unix))]
fn relay_channel_retries_recovered_stream_before_overload_drop() {
    recovered_relay_packet(Some(0x4000));
}

#[test]
#[cfg(all(feature = "connected-udp", unix))]
fn stream_backpressure_rearms_and_returns_to_read_interest() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    let mut server = bind_server(config);
    let mut client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    client.set_nonblocking(true).unwrap();
    let accepting = Instant::now() + Duration::from_secs(2);
    while server.connections.is_empty() {
        server.poll_once(Duration::from_millis(1)).unwrap();
        assert!(Instant::now() < accepting, "TCP client was not accepted");
    }
    let token = *server.connections.keys().next().unwrap();
    socket2::SockRef::from(&server.connections[&token].socket)
        .set_send_buffer_size(1024)
        .unwrap();
    let payload = vec![0x5a; 32_768];
    let mut expected = 0;
    // Fill the actual socket until the nonblocking writer queues data.
    // Stop as soon as it does, keeping the application queue bounded.
    for _ in 0..1024 {
        server.send_client(Client::Stream(token), &payload);
        expected += payload.len();
        let conn = server
            .connections
            .get(&token)
            .expect("queue remains bounded");
        if conn.writable_interest {
            assert!(conn.written < conn.output.len());
            break;
        }
    }
    assert!(server.connections[&token].writable_interest);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut received = 0;
    let mut buffer = [0; 65_536];
    while received < expected && Instant::now() < deadline {
        match client.read(&mut buffer) {
            Ok(n) => {
                assert!(n != 0, "connection stays open while draining");
                assert!(buffer[..n].iter().all(|byte| *byte == 0x5a));
                received += n;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
            Err(error) => panic!("drain failed: {error}"),
        }
        server.poll_once(Duration::from_millis(1)).unwrap();
    }
    assert_eq!(received, expected);
    let conn = &server.connections[&token];
    assert!(conn.output.is_empty());
    assert!(!conn.writable_interest);

    // A later response still progresses after write interest is removed.
    server.send_client(Client::Stream(token), b"resumed");
    client.set_nonblocking(false).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut resumed = [0; 7];
    client.read_exact(&mut resumed).unwrap();
    assert_eq!(&resumed, b"resumed");
}

#[test]
fn invalid_relay_ranges_are_refused_before_binding() {
    for range in [(0, 0), (0, 65535), (40001, 40000)] {
        let mut config = Config::local(vec![1; 32]);
        config.listen.set_port(0);
        config.relay_port_range = Some(range);
        assert!(Server::bind(config).is_err());
    }
}

#[test]
fn mapped_ports_validate_before_binding() {
    let pair = RelayPortMapping {
        local_port: 41000,
        advertised_port: 51000,
    };
    for case in 0..10 {
        let mut config = Config::local(vec![1; 32]);
        config.listen.set_port(0);
        config.relay_port_mappings = Some(vec![pair]);
        config.advertised_ip = Some("203.0.113.7".parse().unwrap());
        match case {
            0 => config.relay_port_mappings = Some(vec![]),
            1 => config.relay_port_mappings.as_mut().unwrap()[0].local_port = 0,
            2 => config.relay_port_mappings.as_mut().unwrap()[0].advertised_port = 0,
            3 => config
                .relay_port_mappings
                .as_mut()
                .unwrap()
                .push(RelayPortMapping {
                    local_port: pair.local_port,
                    advertised_port: 51001,
                }),
            4 => config
                .relay_port_mappings
                .as_mut()
                .unwrap()
                .push(RelayPortMapping {
                    local_port: 41001,
                    advertised_port: pair.advertised_port,
                }),
            5 => {
                config.relay_port_mappings = Some(
                    (0..=MAX_RELAY_PORT_MAPPINGS)
                        .map(|index| RelayPortMapping {
                            local_port: 10000 + index as u16,
                            advertised_port: 20000 + index as u16,
                        })
                        .collect(),
                );
            }
            6 => config.relay_port_range = Some((41000, 41001)),
            7 => config.local_peer_bridge = true,
            8 => config.listen.set_port(pair.local_port),
            _ => config.advertised_ip = Some("::1".parse().unwrap()),
        }
        assert!(Server::bind(config).is_err(), "case {case}");
    }
    let mut config = Config::local(vec![1; 32]);
    config.listen = "0.0.0.0:41000".parse().unwrap();
    config.relay_port_mappings = Some(vec![pair]);
    config.advertised_ip = Some("203.0.113.7".parse().unwrap());
    assert!(Server::bind(config).is_err());
}

#[test]
fn mapped_port_capacity_accepts_the_unique_maximum_without_prebinding_relays() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.advertised_ip = Some("203.0.113.7".parse().unwrap());
    config.relay_port_mappings = Some(
        (0..MAX_RELAY_PORT_MAPPINGS)
            .map(|index| RelayPortMapping {
                local_port: 10000 + index as u16,
                advertised_port: 20000 + index as u16,
            })
            .collect(),
    );
    let server = bind_server(config);
    assert_eq!(server.allocated_relay_ports().count(), 0);
}

#[test]
fn translated_ports_require_a_distinct_advertised_ip_but_identity_pairs_do_not() {
    for advertised_ip in [None, Some("127.0.0.1".parse().unwrap())] {
        let mut config = Config::local(vec![1; 32]);
        config.listen.set_port(0);
        config.advertised_ip = advertised_ip;
        config.relay_port_mappings = Some(vec![RelayPortMapping {
            local_port: 41000,
            advertised_port: 51000,
        }]);
        let error = Server::bind(config.clone())
            .err()
            .expect("translation refused");
        assert!(error.to_string().contains("translated relay ports"));
        config.relay_port_mappings = Some(vec![
            RelayPortMapping {
                local_port: 41000,
                advertised_port: 41000,
            },
            RelayPortMapping {
                local_port: 41002,
                advertised_port: 41002,
            },
        ]);
        let server = bind_server(config);
        assert_eq!(server.allocated_relay_ports().count(), 0);
    }
}

#[test]
fn mapped_loopback_endpoints_require_the_explicit_test_opt_in() {
    let mut config = Config::local(vec![1; 32]);
    config.advertised_ip = Some("127.0.0.2".parse().unwrap());
    config.relay_port_mappings = Some(vec![RelayPortMapping {
        local_port: 41000,
        advertised_port: 51000,
    }]);
    let local = HashSet::from([41000]);
    let public = HashSet::from([51000]);
    for endpoint in ["127.0.0.1:41000", "127.0.0.2:51000"] {
        let endpoint = endpoint.parse().unwrap();
        assert!(!policy::allowed_peer(&config, &local, &public, endpoint));
        config.allow_loopback_peers = true;
        assert!(policy::allowed_peer(&config, &local, &public, endpoint));
        config.allow_loopback_peers = false;
    }
    config.allow_loopback_peers = true;
    for endpoint in ["127.0.0.1:51000", "127.0.0.2:41000"] {
        assert!(!policy::allowed_peer(
            &config,
            &local,
            &public,
            endpoint.parse().unwrap()
        ));
    }
}

#[test]
fn mapped_own_addresses_require_matching_live_endpoint_pairs() {
    let mut config = Config::local(vec![1; 32]);
    config.relay_ip = "127.0.0.1".parse().unwrap();
    config.advertised_ip = Some("203.0.113.7".parse().unwrap());
    config.allow_loopback_peers = true;
    config.relay_port_mappings = Some(vec![RelayPortMapping {
        local_port: 41000,
        advertised_port: 51000,
    }]);
    let local = HashSet::from([41000]);
    let public = HashSet::from([51000]);
    for endpoint in ["127.0.0.1:41000", "203.0.113.7:51000"] {
        assert!(policy::allowed_peer(
            &config,
            &local,
            &public,
            endpoint.parse().unwrap()
        ));
        assert!(!policy::allowed_peer(
            &config,
            &HashSet::new(),
            &HashSet::new(),
            endpoint.parse().unwrap()
        ));
    }
    for endpoint in [
        "127.0.0.1:51000",
        "203.0.113.7:41000",
        "127.0.0.1:22",
        "203.0.113.7:22",
    ] {
        assert!(!policy::allowed_peer(
            &config,
            &local,
            &public,
            endpoint.parse().unwrap()
        ));
    }
}

#[test]
#[cfg(feature = "direct-index")]
fn recycled_slots_ignore_stale_events_and_stay_bounded() {
    let a = Client::Datagram("127.0.0.1:1234".parse().unwrap());
    let b = Client::Datagram("127.0.0.1:1235".parse().unwrap());
    let mut slots = RelaySlots::default();
    let old = slots.reserve(a);
    assert_eq!(slots.get(&Token(old.0 | 2)), Some(&a));
    assert_eq!(slots.remove(&old), Some(a));
    let current = slots.reserve(b);
    assert_ne!(old, current);
    assert_eq!(slots.get(&old), None);
    assert_eq!(slots.remove(&old), None);
    assert_eq!(slots.get(&current), Some(&b));
    slots.remove(&current);
    for _ in 0..10000 {
        let token = slots.reserve(a);
        assert_eq!(slots.remove(&token), Some(a));
    }
    assert_eq!(slots.entries.len(), 1);
    assert!(slots.get(&Token(0)).is_none());
    assert!(slots.get(&Token(1)).is_none());
    assert!(slots.get(&Token(2)).is_none());
    assert!(slots.get(&Token(usize::MAX)).is_none());
}

#[test]
fn local_bridge_domain_excludes_host_services_and_other_networks() {
    let mut config = Config::local(vec![1; 32]);
    config.local_peer_bridge = true;
    config.relay_ip = "127.64.1.1".parse().unwrap();
    config.relay_port_range = Some((49160, 49191));
    config.bridge_peer_ips = [
        "127.64.1.2".parse().unwrap(),
        "127.127.255.255".parse().unwrap(),
    ]
    .into();
    let ports = HashSet::from([49160]);
    for peer in ["127.64.1.2:49160", "127.127.255.255:49191"] {
        assert!(policy::allowed_peer(
            &config,
            &ports,
            &ports,
            peer.parse().unwrap()
        ));
    }
    assert!(policy::allowed_peer(
        &config,
        &ports,
        &ports,
        "127.64.1.1:49160".parse().unwrap()
    ));
    for peer in [
        "127.64.1.1:49161",
        "127.64.1.2:22",
        "127.64.1.2:49159",
        "127.64.1.2:49192",
        "127.64.1.3:49160",
        "127.0.0.1:49160",
        "127.128.0.1:49160",
        "10.0.0.1:49160",
        "203.0.113.2:49160",
        "[::1]:49160",
        "[::ffff:127.64.1.2]:49160",
    ] {
        assert!(
            !policy::allowed_peer(&config, &ports, &ports, peer.parse().unwrap()),
            "{peer}"
        );
    }
}

#[test]
fn local_bridge_requires_concrete_client_binding_and_explicit_peer_bounds() {
    for case in 0..5 {
        let mut config = Config::local(vec![1; 32]);
        config.listen.set_port(0);
        config.local_peer_bridge = true;
        config.relay_ip = "127.64.1.1".parse().unwrap();
        config.relay_port_range = Some((49160, 49191));
        match case {
            0 => config.listen.set_ip("0.0.0.0".parse().unwrap()),
            1 => config.relay_ip = "127.0.0.1".parse().unwrap(),
            2 => config.relay_port_range = None,
            3 => config.allow_loopback_peers = true,
            _ => config.advertised_ip = Some("203.0.113.1".parse().unwrap()),
        }
        assert!(Server::bind(config).is_err());
    }
}

#[test]
fn own_public_addresses_stay_on_the_host_both_ways() {
    let mut config = Config::local(vec![1; 32]);
    config.relay_ip = "192.168.1.20".parse().unwrap();
    config.advertised_ip = Some("203.0.113.7".parse().unwrap());
    let public_to_local = HashMap::from([(51000, 41000)]);
    let local_to_public = HashMap::from([(41000, 51000)]);
    let target = |config: &Config, peer: &str| {
        policy::own_local_target(config, &public_to_local, peer.parse().unwrap())
    };
    assert_eq!(
        target(&config, "203.0.113.7:51000"),
        "192.168.1.20:41000".parse().unwrap()
    );
    // Other public ports, other hosts and the local address pass through.
    for peer in [
        "203.0.113.7:51001",
        "198.51.100.1:51000",
        "192.168.1.20:41000",
    ] {
        assert_eq!(target(&config, peer), peer.parse().unwrap());
    }
    let now = Instant::now();
    let public = vec![Permission {
        ip: "203.0.113.7".parse().unwrap(),
        expires: now + Duration::from_secs(60),
    }];
    let source = |permissions: &[Permission], from: &str| {
        policy::own_public_source(
            &config,
            &local_to_public,
            permissions,
            now,
            from.parse().unwrap(),
        )
    };
    assert_eq!(
        source(&public, "192.168.1.20:41000"),
        "203.0.113.7:51000".parse().unwrap()
    );
    // Without a permission for the public IP, or from a port that is not
    // a live allocation, the real source is kept.
    assert_eq!(
        source(&[], "192.168.1.20:41000"),
        "192.168.1.20:41000".parse().unwrap()
    );
    assert_eq!(
        source(&public, "192.168.1.20:41001"),
        "192.168.1.20:41001".parse().unwrap()
    );
    assert_eq!(
        source(&public, "198.51.100.1:41000"),
        "198.51.100.1:41000".parse().unwrap()
    );
    // With no distinct advertised address there is nothing to translate.
    let mut plain = config.clone();
    plain.advertised_ip = None;
    assert_eq!(
        target(&plain, "203.0.113.7:51000"),
        "203.0.113.7:51000".parse().unwrap()
    );
}

#[test]
fn own_address_is_limited_to_live_relay_ports() {
    let mut config = Config::local(vec![1; 32]);
    config.relay_ip = "203.0.113.1".parse().unwrap();
    let mut ports = HashSet::from([50000]);
    assert!(policy::allowed_peer(
        &config,
        &ports,
        &ports,
        "203.0.113.1:50000".parse().unwrap()
    ));
    assert!(!policy::allowed_peer(
        &config,
        &ports,
        &ports,
        "203.0.113.1:22".parse().unwrap()
    ));
    ports.clear();
    assert!(!policy::allowed_peer(
        &config,
        &ports,
        &ports,
        "203.0.113.1:50000".parse().unwrap()
    ));
    assert!(!policy::allowed_peer(
        &config,
        &ports,
        &ports,
        "10.0.0.1:50000".parse().unwrap()
    ));
    assert!(!policy::allowed_peer(
        &config,
        &ports,
        &ports,
        "[::ffff:127.0.0.1]:22".parse().unwrap()
    ));
}

/// One instance relays one address family. This drives a native IPv6
/// instance end to end over real loopback sockets: the family rules on
/// Allocate, IPv6 XOR address encoding, and data in both directions.
#[test]
fn ipv6_instance_allocates_and_relays_both_directions() {
    let mut config = Config::local(vec![1; 32]);
    config.listen = "[::1]:0".parse().unwrap();
    config.relay_ip = "::1".parse().unwrap();
    config.allow_loopback_peers = true;
    let client = match std::net::UdpSocket::bind("[::1]:0") {
        Ok(socket) => socket,
        // A host without IPv6 loopback cannot run this; say so and stop.
        Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => {
            eprintln!("skipped: no IPv6 loopback on this host");
            return;
        }
        Err(error) => panic!("IPv6 client socket: {error}"),
    };
    let mut server = bind_server(config);
    let endpoint = server.local_addr().unwrap();
    assert!(endpoint.is_ipv6());
    client.set_nonblocking(true).unwrap();
    let address = client.local_addr().unwrap();
    let peer = std::net::UdpSocket::bind("[::1]:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let peer_address = peer.local_addr().unwrap();

    let username = format!("{}:ipv6-fixture", unix_time() + 300);
    let key = auth::key(
        &username,
        &server.config.realm,
        &auth::credential(&server.config.secret, &username),
    );
    let nonce = server
        .nonces
        .issue(unix_time(), address.ip(), &server.config.realm);
    let signed = |method, transaction, family: Option<u8>, to: Option<SocketAddr>| {
        let mut value = Builder::new(method, 0, transaction);
        value.attr(USERNAME, username.as_bytes());
        value.attr(REALM, server.config.realm.as_bytes());
        value.attr(NONCE, nonce.as_bytes());
        if method == ALLOCATE {
            value.attr(TRANSPORT, &[17, 0, 0, 0]);
        }
        if let Some(family) = family {
            value.attr(FAMILY, &[family, 0, 0, 0]);
        }
        if let Some(to) = to {
            value.address(PEER, to);
        }
        value.finish(Some(&key))
    };
    let allocate_v4 = signed(ALLOCATE, [1; 12], None, None);
    let allocate_v6 = signed(ALLOCATE, [2; 12], Some(2), None);
    let permit = signed(PERMISSION, [3; 12], None, Some(peer_address));
    // Drive the event loop until `socket` has a datagram; never resend.
    fn receive(
        server: &mut Server,
        socket: &std::net::UdpSocket,
        what: &str,
    ) -> (Vec<u8>, SocketAddr) {
        let mut bytes = [0; 2048];
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match socket.recv_from(&mut bytes) {
                Ok((length, source)) => return (bytes[..length].to_vec(), source),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "{what} did not arrive");
                    server.poll_once(Duration::from_millis(10)).unwrap();
                }
                Err(error) => panic!("{what}: {error}"),
            }
        }
    }
    let error_code = |message: &Message| {
        message
            .attr(ERROR)
            .map(|error| u16::from(error[2]) * 100 + u16::from(error[3]))
    };

    // The default family is IPv4, which this instance does not relay.
    client.send_to(&allocate_v4, endpoint).unwrap();
    let (bytes, _) = receive(&mut server, &client, "family refusal");
    let refused = Message::parse(&bytes).unwrap();
    assert_eq!((refused.method, refused.class), (ALLOCATE, 3));
    assert_eq!(error_code(&refused), Some(440));

    client.send_to(&allocate_v6, endpoint).unwrap();
    let (bytes, source) = receive(&mut server, &client, "allocation");
    assert_eq!(source, endpoint);
    let allocated = Message::parse(&bytes).unwrap();
    assert_eq!(
        (allocated.method, allocated.class),
        (ALLOCATE, 2),
        "unexpected TURN error {:?}",
        error_code(&allocated)
    );
    assert!(allocated.verify(&key));
    assert_eq!(allocated.address(MAPPED), Some(address));
    let relayed = allocated.address(RELAYED).unwrap();
    assert_eq!(relayed.ip(), endpoint.ip());
    assert_ne!(relayed.port(), 0);

    client.send_to(&permit, endpoint).unwrap();
    let (bytes, _) = receive(&mut server, &client, "permission");
    let permitted = Message::parse(&bytes).unwrap();
    assert_eq!(
        (permitted.method, permitted.class),
        (PERMISSION, 2),
        "unexpected TURN error {:?}",
        error_code(&permitted)
    );

    // Client to peer: a Send indication leaves from the relayed address.
    let mut send = Builder::new(SEND, 1, [4; 12]);
    send.address(PEER, peer_address);
    send.attr(DATA, b"to the peer over IPv6");
    client.send_to(&send.finish(None), endpoint).unwrap();
    let (bytes, source) = receive(&mut server, &peer, "relayed payload");
    assert_eq!(bytes, b"to the peer over IPv6");
    assert_eq!(source, relayed);

    // Peer to client: a Data indication names the IPv6 peer.
    peer.send_to(b"back to the client", relayed).unwrap();
    let (bytes, source) = receive(&mut server, &client, "data indication");
    assert_eq!(source, endpoint);
    let data = Message::parse(&bytes).unwrap();
    assert_eq!((data.method, data.class), (DATA_METHOD, 1));
    assert_eq!(data.address(PEER), Some(peer_address));
    assert_eq!(data.attr(DATA), Some(&b"back to the client"[..]));
}

#[test]
fn ipv6_peers_are_global_unicast_without_embedded_or_translated_ipv4() {
    let mut config = Config::local(vec![1; 32]);
    config.relay_ip = "2a00:1450:4009::1".parse().unwrap();
    let none = HashSet::new();
    let allowed = |peer: &str| {
        let address = SocketAddr::new(peer.parse().unwrap(), 3478);
        policy::allowed_peer(&config, &none, &none, address)
    };
    for peer in [
        "2606:4700::1111",
        "2a00:1450:4009::2",
        "2001:200::1",
        "2001:4860::8888",
        "3fef:ffff::1",
        "3000::1",
    ] {
        assert!(allowed(peer), "{peer} is ordinary global unicast");
    }
    for (peer, why) in [
        ("::ffff:10.0.0.1", "IPv4-mapped"),
        ("::10.0.0.1", "IPv4-compatible"),
        ("64:ff9b::10.0.0.1", "NAT64 to a private address"),
        ("64:ff9b::127.0.0.1", "NAT64 to loopback"),
        ("64:ff9b::169.254.169.254", "NAT64 to link-local"),
        ("64:ff9b::8.8.8.8", "NAT64 to any IPv4"),
        ("64:ff9b:1::10.0.0.1", "local-use NAT64"),
        ("2002:a00:1::1", "6to4 embedding 10.0.0.1"),
        ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "Teredo"),
        ("2001:1ff:ffff::1", "end of the IETF special block"),
        ("2001:db8::1", "documentation"),
        ("3fff::1", "documentation, RFC 9637"),
        (
            "3fff:fff:ffff::1",
            "end of the RFC 9637 documentation range",
        ),
        ("4000::1", "outside global unicast"),
        ("fd00::1", "unique local"),
        ("fe80::1", "link-local"),
        ("fec0::1", "site-local"),
        ("100::1", "discard-only"),
        ("::1", "loopback"),
        ("::", "unspecified"),
        ("ff02::1", "multicast"),
    ] {
        assert!(!allowed(peer), "{peer} ({why}) must be refused");
    }
}

#[test]
fn create_permission_accepts_port_zero_for_valid_peers_while_targets_still_require_a_port() {
    let mut config = Config::local(vec![1; 32]);
    let none = HashSet::new();
    let live = HashSet::from([41000]);

    // External IPv4/IPv6 peers admit port 0 for CreatePermission, never for Send/ChannelBind.
    for addr in ["100.128.0.7:0", "8.8.8.8:0"] {
        let addr: SocketAddr = addr.parse().unwrap();
        assert!(policy::allowed_permission(&config, &none, &none, addr));
        assert!(!policy::allowed_peer(&config, &none, &none, addr));
    }
    let mut v6 = Config::local(vec![1; 32]);
    v6.relay_ip = "2a00:1450:4009::1".parse().unwrap();
    let v6_peer: SocketAddr = "[2606:4700::1111]:0".parse().unwrap();
    assert!(policy::allowed_permission(&v6, &none, &none, v6_peer));
    assert!(!policy::allowed_peer(&v6, &none, &none, v6_peer));

    // Private, loopback (without opt-in), multicast, and unowned own-IP stay refused even at port 0.
    for addr in ["10.0.0.1:0", "127.0.0.1:0", "224.0.0.1:0", "0.0.0.0:0"] {
        assert!(!policy::allowed_permission(
            &config,
            &none,
            &none,
            addr.parse().unwrap()
        ));
    }

    // Own public IP allows port 0 only while a live allocation port exists, and non-zero still
    // requires exact port ownership.
    config.relay_ip = "203.0.113.1".parse().unwrap();
    assert!(!policy::allowed_permission(
        &config,
        &none,
        &none,
        "203.0.113.1:0".parse().unwrap()
    ));
    assert!(policy::allowed_permission(
        &config,
        &live,
        &none,
        "203.0.113.1:0".parse().unwrap()
    ));
    assert!(!policy::allowed_permission(
        &config,
        &live,
        &none,
        "203.0.113.1:22".parse().unwrap()
    ));

    // Mapped loopback own-IP enforces the same boundary.
    let mut mapped = Config::local(vec![1; 32]);
    mapped.advertised_ip = Some("127.0.0.2".parse().unwrap());
    mapped.allow_loopback_peers = true;
    mapped.relay_port_mappings = Some(vec![RelayPortMapping {
        local_port: 41000,
        advertised_port: 51000,
    }]);
    let pub_live = HashSet::from([51000]);
    assert!(!policy::allowed_permission(
        &mapped,
        &none,
        &none,
        "127.0.0.1:0".parse().unwrap()
    ));
    assert!(policy::allowed_permission(
        &mapped,
        &live,
        &pub_live,
        "127.0.0.1:0".parse().unwrap()
    ));
    assert!(policy::allowed_permission(
        &mapped,
        &live,
        &pub_live,
        "127.0.0.2:0".parse().unwrap()
    ));
    assert!(!policy::allowed_permission(
        &mapped,
        &live,
        &pub_live,
        "127.0.0.1:22".parse().unwrap()
    ));
}

/// An unauthenticated flood may spend the budget every source shares, but
/// not the control requests of a client that already holds an allocation.
#[test]
fn an_allocated_client_keeps_control_requests_when_the_shared_budget_is_spent() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    let mut server = bind_server(config);
    let endpoint = server.local_addr().unwrap();
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_nonblocking(true).unwrap();
    let address = client.local_addr().unwrap();
    let username = format!("{}:budget-fixture", unix_time() + 300);
    let key = auth::key(
        &username,
        &server.config.realm,
        &auth::credential(&server.config.secret, &username),
    );
    let nonce = server
        .nonces
        .issue(unix_time(), address.ip(), &server.config.realm);
    let signed = |method, transaction: u8| {
        let mut value = Builder::new(method, 0, [transaction; 12]);
        value.attr(USERNAME, username.as_bytes());
        value.attr(REALM, server.config.realm.as_bytes());
        value.attr(NONCE, nonce.as_bytes());
        if method == ALLOCATE {
            value.attr(TRANSPORT, &[17, 0, 0, 0]);
        }
        value.finish(Some(&key))
    };
    let allocate = signed(ALLOCATE, 1);
    let refresh = signed(REFRESH, 2);
    fn reply(server: &mut Server, socket: &std::net::UdpSocket, wait: u64) -> Option<(u16, u8)> {
        let mut bytes = [0; 2048];
        let deadline = Instant::now() + Duration::from_millis(wait);
        loop {
            match socket.recv_from(&mut bytes) {
                Ok((length, _)) => {
                    let message = Message::parse(&bytes[..length]).unwrap();
                    return Some((message.method, message.class));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    server.poll_once(Duration::from_millis(5)).unwrap();
                }
                Err(error) => panic!("receive failed: {error}"),
            }
        }
    }
    client.send_to(&allocate, endpoint).unwrap();
    assert_eq!(reply(&mut server, &client, 2_000), Some((ALLOCATE, 2)));

    // Another source spends the budget for requests without a nonce.
    let stranger: SocketAddr = "198.51.100.9:40000".parse().unwrap();
    let binding = Builder::new(BINDING, 0, [3; 12]).finish(None);
    for _ in 0..8_000 {
        server.receive(Client::Datagram(stranger), stranger, &binding);
    }
    // Hold both shared budgets empty, so the test does not depend on
    // outrunning their refill.
    server.requests = Bucket::new(0, 0, Instant::now());
    server.unverified = Bucket::new(0, 0, Instant::now());

    // A newcomer shares those budgets and gets nothing.
    let newcomer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    newcomer.set_nonblocking(true).unwrap();
    newcomer.send_to(&binding, endpoint).unwrap();
    assert_eq!(reply(&mut server, &newcomer, 100), None);

    // The allocated client is still answered, for the whole of its burst.
    // Its own budget is frozen too, so the count is exact.
    let allocation = server.allocations.values_mut().next().unwrap();
    allocation.requests = Bucket::new(0, ALLOCATION_REQUEST_BURST, Instant::now());
    for _ in 0..ALLOCATION_REQUEST_BURST {
        client.send_to(&refresh, endpoint).unwrap();
        assert_eq!(reply(&mut server, &client, 2_000), Some((REFRESH, 2)));
    }
    // That budget is bounded: once spent it falls back to the shared ones,
    // which are empty.
    client.send_to(&refresh, endpoint).unwrap();
    assert_eq!(reply(&mut server, &client, 100), None);
}

/// Keep the table small: each connection is two descriptors here, and macOS
/// gives a process 256 for all the tests running at once.
fn source_cap_server(max_connections: usize) -> Server {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.max_connections = max_connections;
    bind_server(config)
}

/// Opens `count` real connections to the relay and waits until it holds them.
fn open_streams(server: &mut Server, count: usize) -> Vec<std::net::TcpStream> {
    let mut clients = Vec::new();
    for _ in 0..count {
        clients.push(std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap());
        accept_stream(server);
    }
    clients
}

/// Presents every connection the relay holds as coming from `ip`, so a test
/// can model a second source without a second local address.
fn relabel_sources(server: &mut Server, ip: IpAddr) {
    for conn in server.connections.values_mut() {
        conn.peer = SocketAddr::new(ip, conn.peer.port());
    }
}

fn allocation_fixture(server: &Server) -> Allocation {
    let socket = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap();
    let now = Instant::now();
    Allocation {
        socket,
        #[cfg(feature = "connected-udp")]
        client_socket: None,
        token: Token(usize::MAX),
        bound_address: address,
        advertised_address: address,
        username: "source-cap-fixture".into(),
        transaction: [1; 12],
        expires: now + Duration::from_secs(60),
        permissions: Vec::new(),
        channels: Vec::new(),
        bandwidth: Bucket::new(server.config.bytes_per_second, 1, now),
        requests: Bucket::new(
            ALLOCATION_REQUESTS_PER_SECOND,
            ALLOCATION_REQUEST_BURST,
            now,
        ),
    }
}

#[test]
fn one_source_is_limited_to_half_the_connection_table_without_allocations() {
    let mut server = source_cap_server(16);
    let mut clients = open_streams(&mut server, 8);
    let refused = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    drive_until(&mut server, |server| {
        server.relay_metrics().refused_streams == 1
    });
    assert_eq!(server.connections.len(), 8, "the ninth was not admitted");
    let mut refused = refused;
    refused
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    assert_eq!(refused.read(&mut [0u8; 1]).unwrap(), 0);
    // Closing one connection releases its share.
    drop(clients.pop());
    drive_until(&mut server, |server| server.connections.len() == 7);
    clients.push(std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap());
    accept_stream(&mut server);
    assert_eq!(server.connections.len(), 8);
    assert_eq!(server.relay_metrics().refused_streams, 1);
}

#[test]
fn a_second_source_connects_while_the_first_is_at_its_cap() {
    let mut server = source_cap_server(16);
    let _first = open_streams(&mut server, 8);
    relabel_sources(&mut server, "192.0.2.10".parse().unwrap());
    assert!(server.source_at_unauthenticated_cap("192.0.2.10".parse().unwrap()));
    assert!(!server.source_at_unauthenticated_cap("192.0.2.11".parse().unwrap()));
    let second = open_streams(&mut server, 1);
    assert_eq!(server.connections.len(), 9);
    assert_eq!(server.relay_metrics().refused_streams, 0);
    drop(second);
}

#[test]
fn ipv6_sources_share_a_cap_by_prefix_and_mapped_addresses_count_as_ipv4() {
    let mut server = source_cap_server(4);
    let _clients = open_streams(&mut server, 2);
    let tokens: Vec<_> = server.connections.keys().copied().collect();
    for (token, ip) in tokens
        .iter()
        .zip(["2001:db8:1:2::1", "2001:db8:1:2:ffff::9"])
    {
        let conn = server.connections.get_mut(token).unwrap();
        conn.peer = SocketAddr::new(ip.parse().unwrap(), 4000);
    }
    assert!(server.source_at_unauthenticated_cap("2001:db8:1:2:1::1".parse().unwrap()));
    assert!(!server.source_at_unauthenticated_cap("2001:db8:1:3::1".parse().unwrap()));
    assert!(!server.source_at_unauthenticated_cap("192.0.2.1".parse().unwrap()));
    relabel_sources(&mut server, "192.0.2.1".parse().unwrap());
    assert!(server.source_at_unauthenticated_cap("::ffff:192.0.2.1".parse().unwrap()));
}

#[test]
fn a_connection_with_an_allocation_stops_counting_and_counts_again_without_one() {
    let mut server = source_cap_server(16);
    let _clients = open_streams(&mut server, 8);
    let source: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(server.source_at_unauthenticated_cap(source));
    let token = *server.connections.keys().next().unwrap();
    server
        .allocations
        .insert(Client::Stream(token), allocation_fixture(&server));
    assert!(!server.source_at_unauthenticated_cap(source));
    server.remove_allocation(Client::Stream(token));
    assert!(server.source_at_unauthenticated_cap(source));
}

#[test]
fn the_source_cap_is_half_the_table_and_never_below_one() {
    for (max, cap) in [
        (1, 1),
        (2, 1),
        (3, 1),
        (16, 8),
        (32, 16),
        (64, 32),
        (512, 256),
    ] {
        assert_eq!(unauthenticated_cap(max), cap, "max_connections {max}");
    }
    let mut server = source_cap_server(1);
    let _only = open_streams(&mut server, 1);
    assert!(server.source_at_unauthenticated_cap("127.0.0.1".parse().unwrap()));
}

fn budget_server() -> Server {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    bind_server(config)
}

/// Whether `bytes` from `peer` over a datagram transport is admitted.
fn admitted(server: &mut Server, peer: &str, bytes: &[u8], now: Instant, unix: u64) -> bool {
    let peer: SocketAddr = peer.parse().unwrap();
    let message = Message::parse(bytes).unwrap();
    server.admit_request(Client::Datagram(peer), peer, &message, now, || unix)
}

fn request(transaction: u8, nonce: Option<&str>) -> Vec<u8> {
    let mut builder = Builder::new(ALLOCATE, 0, [transaction; 12]);
    if let Some(nonce) = nonce {
        builder.attr(NONCE, nonce.as_bytes());
    }
    builder.finish(None)
}

/// Addresses whose slots in the per-source tables are distinct from each
/// other and from every earlier pick, under this server's own hasher, so a
/// test never depends on two sources not colliding.
struct SourcePicker(std::collections::HashSet<usize>, u32);

impl SourcePicker {
    fn new() -> Self {
        Self(Default::default(), 0)
    }
    fn next(&mut self, server: &Server) -> String {
        loop {
            self.1 += 1;
            let ip = IpAddr::from(std::net::Ipv4Addr::from(0xc612_0000 + self.1));
            if self.0.insert(server.source_slot(ip)) {
                return format!("{ip}:40000");
            }
        }
    }
    /// Reserves the slot of a fixed address so that no pick shares it.
    fn avoid(&mut self, server: &Server, peer: &str) {
        let peer: SocketAddr = peer.parse().unwrap();
        self.0.insert(server.source_slot(peer.ip()));
    }
}

#[test]
fn one_unconfirmed_source_is_held_to_its_allowance() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    let repeat = "198.51.100.9:40000";
    let request = request(1, None);
    let taken = (0..5_000)
        .filter(|_| admitted(&mut server, repeat, &request, t0, unix))
        .count();
    assert_eq!(taken, UNVERIFIED_SOURCE_BURST as usize);
    let mut picker = SourcePicker::new();
    picker.avoid(&server, repeat);
    let newcomer = picker.next(&server);
    assert!(admitted(&mut server, &newcomer, &request, t0, unix));
    // The allowance refills at its per-second rate: after 200 ms, a fifth of
    // that many more requests (four at 20 a second).
    let later = t0 + Duration::from_millis(200);
    let again = (0..100)
        .filter(|_| admitted(&mut server, repeat, &request, later, unix))
        .count();
    assert_eq!(again as u64, UNVERIFIED_SOURCE_PER_SECOND / 5);
}

/// Pins the shipped allowance by value. Every other test goes through the
/// constants, so a later change would otherwise pass silently. The values bound
/// what one address (IPv6: one /64) can have reflected at a spoofed victim:
/// 20 challenges a second, burst 100, each 88 bytes plus the realm (100 with
/// the default realm, so about 2 kB a second sustained and 10 kB at once).
/// The relay-wide unverified budget is unchanged.
#[test]
fn the_unverified_source_allowance_is_pinned() {
    assert_eq!(
        (UNVERIFIED_SOURCE_PER_SECOND, UNVERIFIED_SOURCE_BURST),
        (20, 100)
    );
    assert_eq!(
        (UNVERIFIED_REQUESTS_PER_SECOND, UNVERIFIED_REQUEST_BURST),
        (2000, 2000)
    );
}

/// The whole receive path: requests past a source's burst are dropped without
/// a reply, so the challenges one address draws are bounded by its burst plus
/// what the allowance refills while the test runs.
#[test]
fn one_unconfirmed_address_draws_a_bounded_number_of_challenges() {
    let mut server = budget_server();
    // Replies go to a real loopback socket; the source the relay classifies
    // is a synthetic address that is not on loopback.
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let real = Client::Datagram(socket.local_addr().unwrap());
    let peer: SocketAddr = "203.0.113.50:40000".parse().unwrap();
    let sent = UNVERIFIED_SOURCE_BURST + 50;
    let started = Instant::now();
    for transaction in 0..sent {
        server.receive(real, peer, &request(transaction as u8, None));
    }
    let mut challenges = 0u64;
    let mut reply = [0; 2048];
    while let Ok((length, _)) = socket.recv_from(&mut reply) {
        let message = Message::parse(&reply[..length]).unwrap();
        assert_eq!((message.method, message.class), (ALLOCATE, 3));
        assert_eq!(length, 100);
        challenges += 1;
    }
    let elapsed = started.elapsed().as_secs_f64();
    let most = UNVERIFIED_SOURCE_BURST + (elapsed * UNVERIFIED_SOURCE_PER_SECOND as f64) as u64 + 1;
    assert!(
        challenges >= UNVERIFIED_SOURCE_BURST,
        "{challenges} challenges for a burst of {UNVERIFIED_SOURCE_BURST}"
    );
    assert!(
        challenges <= most,
        "{challenges} challenges, more than the allowance gives in {elapsed:.3} s ({most})"
    );
}

/// A cluster of renewals from devices behind one address, in virtual time.
/// Each new TURN port sends a first Allocate without a nonce, then retries
/// with the nonce the challenge carried.
#[test]
fn a_renewal_burst_behind_one_address_is_admitted() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    let realm = server.config.realm.clone();
    let ip = "203.0.113.40";
    let ip_addr: IpAddr = ip.parse().unwrap();
    let port = |index: u64| format!("{ip}:{}", 40_000 + index);
    // Seven devices renewing in step, 12 first requests each at most.
    let cluster = 84u64;
    assert!(cluster <= UNVERIFIED_SOURCE_BURST);
    for index in 0..cluster {
        assert!(
            admitted(
                &mut server,
                &port(index),
                &request(index as u8, None),
                t0,
                unix
            ),
            "first request {index}"
        );
    }
    // The retries carry the nonce and take the verified lane.
    let nonce = server.nonces.issue(unix, ip_addr, &realm);
    for index in 0..cluster {
        assert!(
            admitted(
                &mut server,
                &port(index),
                &request(index as u8, Some(&nonce)),
                t0,
                unix
            ),
            "retry {index}"
        );
    }
    // The next renewal, 240 s on, is admitted in full.
    let (t1, unix1) = (t0 + Duration::from_secs(240), unix + 240);
    for index in 0..cluster {
        assert!(
            admitted(
                &mut server,
                &port(index),
                &request(index as u8, None),
                t1,
                unix1
            ),
            "second cluster {index}"
        );
    }
    assert_eq!(server.relay_metrics().unverified_request_refusals, 0);
}

/// Past the burst, the excess waits for the client's retransmits and is
/// admitted as the allowance refills.
#[test]
fn an_overrun_past_the_burst_clears_on_retransmits() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    let port = |index: u64| format!("203.0.113.41:{}", 40_000 + index);
    let over = 12u64;
    let mut waiting: Vec<u64> = (0..UNVERIFIED_SOURCE_BURST + over)
        .filter(|index| {
            !admitted(
                &mut server,
                &port(*index),
                &request(*index as u8, None),
                t0,
                unix,
            )
        })
        .collect();
    assert_eq!(waiting.len() as u64, over);
    // Retransmits at +250 ms and +750 ms. The allowance has refilled a
    // quarter of its rate by the first and half of it more by the second.
    let mut retransmit = |waiting: &mut Vec<u64>, after_ms: u64| {
        let at = t0 + Duration::from_millis(after_ms);
        waiting.retain(|index| {
            !admitted(
                &mut server,
                &port(*index),
                &request(*index as u8, None),
                at,
                unix,
            )
        });
    };
    retransmit(&mut waiting, 250);
    assert_eq!(
        waiting.len() as u64,
        over - UNVERIFIED_SOURCE_PER_SECOND / 4
    );
    retransmit(&mut waiting, 750);
    assert!(waiting.is_empty(), "{waiting:?} still refused");
}

/// Ports do not buy a second allowance: one address on many ports is one
/// source, which a design that exempted a new port's first request would not
/// preserve.
#[test]
fn many_ports_from_one_address_share_one_allowance() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    let plain = request(1, None);
    let taken = (0..1_000u64)
        .filter(|port| {
            admitted(
                &mut server,
                &format!("203.0.113.42:{}", 40_000 + port),
                &plain,
                t0,
                unix,
            )
        })
        .count();
    assert_eq!(taken as u64, UNVERIFIED_SOURCE_BURST);
}

/// Sources each within their allowance still cannot take more than the shared
/// unverified budget holds: once its burst is spent, a second of fresh
/// sources at full rate is admitted only as far as the budget refills.
#[test]
fn many_sources_cannot_take_more_than_the_shared_budget_refills() {
    const _: () = assert!(UNVERIFIED_REQUEST_BURST.is_multiple_of(UNVERIFIED_SOURCE_BURST));
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    let plain = request(1, None);
    let mut picker = SourcePicker::new();
    for _ in 0..UNVERIFIED_REQUEST_BURST / UNVERIFIED_SOURCE_BURST {
        let source = picker.next(&server);
        for _ in 0..UNVERIFIED_SOURCE_BURST {
            assert!(admitted(&mut server, &source, &plain, t0, unix));
        }
    }
    let newcomer = picker.next(&server);
    assert!(!admitted(&mut server, &newcomer, &plain, t0, unix));
    // 200 fresh sources, each far inside its own allowance, over one second.
    let fresh: Vec<String> = (0..200).map(|_| picker.next(&server)).collect();
    let mut taken = 0;
    for tick in 1..=10u64 {
        let now = t0 + Duration::from_millis(100 * tick);
        for source in &fresh {
            for _ in 0..10 {
                taken += u64::from(admitted(&mut server, source, &plain, now, unix));
            }
        }
    }
    assert_eq!(taken, UNVERIFIED_REQUESTS_PER_SECOND);
}

#[test]
fn a_nonce_holder_is_admitted_when_the_unconfirmed_budget_is_spent() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    let realm = server.config.realm.clone();
    let mut picker = SourcePicker::new();
    let holder = "203.0.113.20:40000";
    let other = "203.0.113.21:40000";
    let other_value = "203.0.113.22:40000";
    for fixed in [holder, other, other_value] {
        picker.avoid(&server, fixed);
    }
    // Enough distinct sources to spend the whole unconfirmed budget. The
    // budget must divide exactly by one source's burst, or the last source
    // would be refused part-way and the loop below would fail for a reason
    // that has nothing to do with nonce holders.
    const _: () = assert!(UNVERIFIED_REQUEST_BURST.is_multiple_of(UNVERIFIED_SOURCE_BURST));
    let plain = request(1, None);
    let sources = UNVERIFIED_REQUEST_BURST / UNVERIFIED_SOURCE_BURST;
    for _ in 0..sources {
        let source = picker.next(&server);
        for _ in 0..UNVERIFIED_SOURCE_BURST {
            assert!(admitted(&mut server, &source, &plain, t0, unix));
        }
    }
    let newcomer = picker.next(&server);
    assert!(!admitted(&mut server, &newcomer, &plain, t0, unix));
    let nonce = server
        .nonces
        .issue(unix, "203.0.113.20".parse().unwrap(), &realm);
    assert!(admitted(
        &mut server,
        holder,
        &request(2, Some(&nonce)),
        t0,
        unix
    ));
    // The same nonce from another address, and an arbitrary value, are both
    // unconfirmed.
    assert!(!admitted(
        &mut server,
        other,
        &request(3, Some(&nonce)),
        t0,
        unix
    ));
    let arbitrary = "A".repeat(32);
    assert!(!admitted(
        &mut server,
        other_value,
        &request(4, Some(&arbitrary)),
        t0,
        unix
    ));
    // Neither refusal spent the holder's nonce or the verified budget.
    assert!(admitted(
        &mut server,
        holder,
        &request(5, Some(&nonce)),
        t0,
        unix
    ));
}

#[test]
fn a_source_over_its_allowance_uses_only_the_surplus_above_the_reserve() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    server.requests = Bucket::new(0, VERIFIED_REQUEST_BURST, t0);
    let plain = request(1, None);
    let mut picker = SourcePicker::new();
    let from = |server: &mut Server, peer: &str, token: usize| {
        let peer: SocketAddr = peer.parse().unwrap();
        let message = Message::parse(&plain).unwrap();
        server.admit_request(Client::Stream(Token(token)), peer, &message, t0, || unix)
    };
    let a = picker.next(&server);
    let b = picker.next(&server);
    let a_taken = (0..5_000).filter(|_| from(&mut server, &a, 10)).count();
    // Its own allowance, then what the budget holds above the reserve.
    assert_eq!(
        a_taken as u64,
        VERIFIED_SOURCE_BURST + (VERIFIED_REQUEST_BURST - VERIFIED_RESERVE - VERIFIED_SOURCE_BURST)
    );
    assert_eq!(a_taken, 4_000);
    // Another source still has its own allowance from the reserve.
    let b_taken = (0..100).filter(|_| from(&mut server, &b, 11)).count();
    assert_eq!(b_taken as u64, VERIFIED_SOURCE_BURST);
}

/// With the verified budget refilling, a source over its allowance takes
/// the surplus above the reserve and no more, and a source within its
/// allowance that arrives in the same interval is still admitted.
#[test]
fn sources_within_their_allowance_keep_priority_as_the_budget_refills() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    server.requests = Bucket::new(VERIFIED_REQUESTS_PER_SECOND, VERIFIED_REQUEST_BURST, t0);
    let plain = request(1, None);
    let mut picker = SourcePicker::new();
    let (a, b) = (picker.next(&server), picker.next(&server));
    let from = |server: &mut Server, peer: &str, now: Instant| {
        let peer: SocketAddr = peer.parse().unwrap();
        let message = Message::parse(&plain).unwrap();
        server.admit_request(Client::Stream(Token(10)), peer, &message, now, || unix)
    };
    // One source on its own can use its allowance and everything above the
    // reserve.
    let first = (0..10_000).filter(|_| from(&mut server, &a, t0)).count();
    assert_eq!(first, 4_000);
    // 100 ms refills 200 requests. The same source may take that surplus.
    let t1 = t0 + Duration::from_millis(100);
    let surplus = (0..10_000).filter(|_| from(&mut server, &a, t1)).count();
    assert_eq!(surplus, 200);
    // A source within its allowance is still admitted in that interval, from
    // the reserve, and the first source is not admitted again.
    let own = (0..100).filter(|_| from(&mut server, &b, t1)).count();
    assert_eq!(own as u64, VERIFIED_SOURCE_BURST);
    assert!(!from(&mut server, &a, t1));
}

#[test]
fn streams_and_loopback_are_address_verified() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    server.unverified = Bucket::new(0, 0, t0);
    let plain = request(1, None);
    let message = Message::parse(&plain).unwrap();
    let stream: SocketAddr = "203.0.113.5:40000".parse().unwrap();
    assert!(server.admit_request(Client::Stream(Token(10)), stream, &message, t0, || unix));
    for loopback in ["127.0.0.1:40000", "[::ffff:127.0.0.1]:40000", "[::1]:40000"] {
        assert!(
            admitted(&mut server, loopback, &plain, t0, unix),
            "{loopback}"
        );
    }
    assert!(!admitted(
        &mut server,
        "203.0.113.5:40000",
        &plain,
        t0,
        unix
    ));
}

#[test]
fn source_keys_canonicalise_and_group_ipv6_by_64() {
    let server = budget_server();
    let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
    let key = |text: &str| connection_source(ip(text));
    assert_eq!(key("203.0.113.5"), key("::ffff:203.0.113.5"));
    assert_eq!(
        key("2001:db8:1:2::1"),
        key("2001:db8:1:2:ffff:ffff:ffff:ffff")
    );
    assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
    assert_ne!(key("203.0.113.5"), key("203.0.113.6"));
    // Equal keys share a slot whatever the port, and the slot is in range.
    assert_eq!(
        server.source_slot(ip("203.0.113.5")),
        server.source_slot(ip("::ffff:203.0.113.5"))
    );
    assert_eq!(
        server.source_slot(ip("2001:db8:1:2::1")),
        server.source_slot(ip("2001:db8:1:2:aaaa::7"))
    );
    assert!(server.source_slot(ip("2001:db8::1")) < SOURCE_SLOTS);
}

/// A client that has spent its own budget falls back to the verified one,
/// which requests without a nonce cannot reach.
#[test]
fn an_allocated_client_falls_back_to_the_verified_budget() {
    let mut server = budget_server();
    let endpoint = server.local_addr().unwrap();
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_nonblocking(true).unwrap();
    let address = client.local_addr().unwrap();
    let username = format!("{}:fallback-fixture", unix_time() + 300);
    let key = auth::key(
        &username,
        &server.config.realm,
        &auth::credential(&server.config.secret, &username),
    );
    let nonce = server
        .nonces
        .issue(unix_time(), address.ip(), &server.config.realm);
    let signed = |method, transaction: u8| {
        let mut value = Builder::new(method, 0, [transaction; 12]);
        value.attr(USERNAME, username.as_bytes());
        value.attr(REALM, server.config.realm.as_bytes());
        value.attr(NONCE, nonce.as_bytes());
        if method == ALLOCATE {
            value.attr(TRANSPORT, &[17, 0, 0, 0]);
        }
        value.finish(Some(&key))
    };
    let allocate = signed(ALLOCATE, 1);
    let refresh = signed(REFRESH, 2);
    let reply = |server: &mut Server, wait: u64| -> Option<(u16, u8)> {
        let mut bytes = [0; 2048];
        let deadline = Instant::now() + Duration::from_millis(wait);
        loop {
            match client.recv_from(&mut bytes) {
                Ok((length, _)) => {
                    let message = Message::parse(&bytes[..length]).unwrap();
                    return Some((message.method, message.class));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    server.poll_once(Duration::from_millis(5)).unwrap();
                }
                Err(error) => panic!("receive failed: {error}"),
            }
        }
    };
    client.send_to(&allocate, endpoint).unwrap();
    assert_eq!(reply(&mut server, 2_000), Some((ALLOCATE, 2)));

    // Requests without a nonce spend their own budget and nothing else.
    // The verified budget does not refill, so the outcome does not depend on
    // timing.
    server.requests = Bucket::new(0, VERIFIED_REQUEST_BURST, Instant::now());
    let unconfirmed: SocketAddr = "198.51.100.9:40000".parse().unwrap();
    let binding = Builder::new(BINDING, 0, [3; 12]).finish(None);
    for _ in 0..8_000 {
        server.receive(Client::Datagram(unconfirmed), unconfirmed, &binding);
    }
    server.unverified = Bucket::new(0, 0, Instant::now());

    let allocation = server.allocations.values_mut().next().unwrap();
    allocation.requests = Bucket::new(0, ALLOCATION_REQUEST_BURST, Instant::now());
    for _ in 0..ALLOCATION_REQUEST_BURST {
        client.send_to(&refresh, endpoint).unwrap();
        assert_eq!(reply(&mut server, 2_000), Some((REFRESH, 2)));
    }
    // Its own budget is spent; the verified one still answers, within the
    // client's allowance at that budget.
    for _ in 0..10 {
        client.send_to(&refresh, endpoint).unwrap();
        assert_eq!(reply(&mut server, 2_000), Some((REFRESH, 2)));
    }
}

#[test]
fn the_unauthenticated_challenge_is_100_bytes() {
    let mut server = budget_server();
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_nonblocking(true).unwrap();
    // The smallest request: a header and no attributes.
    let mut request = Vec::from(message_type(ALLOCATE, 0).to_be_bytes());
    request.extend_from_slice(&[0, 0]);
    request.extend_from_slice(&COOKIE.to_be_bytes());
    request.extend_from_slice(&[1; 12]);
    assert_eq!(request.len(), 20);
    client
        .send_to(&request, server.local_addr().unwrap())
        .unwrap();
    let mut bytes = [0; 2048];
    let deadline = Instant::now() + Duration::from_secs(2);
    let length = loop {
        match client.recv_from(&mut bytes) {
            Ok((length, _)) => break length,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "no challenge");
                server.poll_once(Duration::from_millis(5)).unwrap();
            }
            Err(error) => panic!("receive failed: {error}"),
        }
    };
    let message = Message::parse(&bytes[..length]).unwrap();
    assert_eq!((message.method, message.class), (ALLOCATE, 3));
    assert_eq!(message.attr(NONCE).unwrap().len(), 32);
    assert_eq!(length, 100);
}

#[test]
fn refusals_are_counted_per_lane() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    assert_eq!(server.relay_metrics().unverified_request_refusals, 0);
    assert_eq!(server.relay_metrics().verified_request_refusals, 0);
    let plain = request(1, None);
    // The burst plus 5 requests from one unverified source: the burst is
    // admitted and 5 are refused.
    for _ in 0..UNVERIFIED_SOURCE_BURST + 5 {
        admitted(&mut server, "203.0.113.5:40000", &plain, t0, unix);
    }
    let metrics = server.relay_metrics();
    assert_eq!(metrics.unverified_request_refusals, 5);
    assert_eq!(metrics.verified_request_refusals, 0);
    // The shared unverified budget refusing is counted too, and the source
    // allowance it did not use is restored.
    server.unverified = Bucket::new(0, 0, t0);
    assert!(!admitted(
        &mut server,
        "203.0.113.6:40000",
        &plain,
        t0,
        unix
    ));
    assert_eq!(server.relay_metrics().unverified_request_refusals, 6);
    // Verified: the shared budget empty, then a source over its allowance.
    server.requests = Bucket::new(0, 0, t0);
    for _ in 0..3 {
        assert!(!admitted(&mut server, "127.0.0.1:40000", &plain, t0, unix));
    }
    let metrics = server.relay_metrics();
    assert_eq!(metrics.verified_request_refusals, 3);
    assert_eq!(metrics.unverified_request_refusals, 6);
}

/// The slot a source took is given back when the shared budget refuses, so
/// a refusal does not also spend the source's allowance.
#[test]
fn a_refusal_by_a_shared_budget_restores_the_source_allowance() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    let plain = request(1, None);
    server.unverified = Bucket::new(0, 0, t0);
    for _ in 0..1_000 {
        assert!(!admitted(
            &mut server,
            "203.0.113.5:40000",
            &plain,
            t0,
            unix
        ));
    }
    server.unverified = Bucket::new(0, 5, t0);
    let taken = (0..100)
        .filter(|_| admitted(&mut server, "203.0.113.5:40000", &plain, t0, unix))
        .count();
    assert_eq!(taken, 5);
    server.requests = Bucket::new(0, 0, t0);
    for _ in 0..1_000 {
        assert!(!admitted(&mut server, "127.0.0.1:40000", &plain, t0, unix));
    }
    // Below the reserve only a source's own allowance is admitted.
    server.requests = Bucket::new(0, 100, t0);
    let taken = (0..100)
        .filter(|_| admitted(&mut server, "127.0.0.1:40000", &plain, t0, unix))
        .count();
    assert_eq!(taken as u64, VERIFIED_SOURCE_BURST);
}

/// What the load harness sends from one loopback address while it sets up
/// 512 clients, on a fresh server.
#[test]
fn loader_setup_fits_the_verified_budget() {
    let mut server = budget_server();
    let (t0, unix) = (Instant::now(), unix_time());
    let nonce = server
        .nonces
        .issue(unix, "127.0.0.1".parse().unwrap(), &server.config.realm);
    for index in 0..512u16 {
        let transaction = index as u8;
        assert!(admitted(
            &mut server,
            "127.0.0.1:40000",
            &request(transaction, None),
            t0,
            unix
        ));
        assert!(admitted(
            &mut server,
            "127.0.0.1:40000",
            &request(transaction, Some(&nonce)),
            t0,
            unix
        ));
    }
}

/// The whole receive path for a source that is not on loopback: a request
/// without a nonce is answered with a challenge, a request carrying that
/// challenge's nonce is admitted when the budget for unconfirmed sources is
/// empty, and the same nonce from another address is not.
#[test]
fn a_challenge_nonce_verifies_the_address_it_was_sent_to() {
    let mut server = budget_server();
    // Replies go to a real loopback socket; the source the relay classifies
    // is a synthetic address that is not on loopback.
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let real = Client::Datagram(socket.local_addr().unwrap());
    let peer: SocketAddr = "203.0.113.30:40000".parse().unwrap();
    let elsewhere: SocketAddr = "203.0.113.31:40000".parse().unwrap();
    let challenge = |server: &mut Server, peer: SocketAddr, bytes: &[u8]| {
        server.receive(real, peer, bytes);
        let mut reply = [0; 2048];
        socket.recv_from(&mut reply).ok().map(|(length, _)| {
            let message = Message::parse(&reply[..length]).unwrap();
            assert_eq!((message.method, message.class), (ALLOCATE, 3));
            String::from_utf8(message.attr(NONCE).unwrap().to_vec()).unwrap()
        })
    };

    let nonce = challenge(&mut server, peer, &request(1, None)).expect("a challenge");
    // Only requests carrying the nonce get through once the unconfirmed
    // budget is empty.
    server.unverified = Bucket::new(0, 0, Instant::now());
    assert_eq!(challenge(&mut server, peer, &request(2, None)), None);
    assert!(challenge(&mut server, peer, &request(3, Some(&nonce))).is_some());
    assert_eq!(
        challenge(&mut server, elsewhere, &request(4, Some(&nonce))),
        None
    );
    assert_eq!(
        challenge(&mut server, peer, &request(5, Some(&"A".repeat(32)))),
        None
    );
    // A nonce with a flipped check byte is not enough either.
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut altered = URL_SAFE_NO_PAD.decode(&nonce).unwrap();
    altered[5] ^= 1;
    let altered = URL_SAFE_NO_PAD.encode(altered);
    assert_eq!(
        challenge(&mut server, peer, &request(6, Some(&altered))),
        None
    );
}

#[test]
fn connection_slots_invalidate_stale_tokens_across_reuse() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.max_connections = 2;
    let mut server = bind_server(config);

    let first = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    accept_stream(&mut server);
    let old_token = *server.connections.keys().next().unwrap();
    assert_eq!(old_token.0 & 3, 3);
    assert!(server.connections.contains_key(&old_token));

    drop(first);
    server.close(old_token);
    assert!(!server.connections.contains_key(&old_token));

    let _second = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    accept_stream(&mut server);
    let new_token = *server.connections.keys().next().unwrap();
    assert_ne!(new_token, old_token);
    assert_eq!(
        ConnectionSlots::index(new_token),
        ConnectionSlots::index(old_token)
    );
    assert!(server.connections.get(&old_token).is_none());
    assert!(server.connections.remove(&old_token).is_none());
    server.stream(old_token, &mut [0; MAX_PACKET + HEADROOM]);
    assert_eq!(server.connections.len(), 1);
}

#[test]
fn transaction_rng_produces_distinct_nonzero_data_indication_ids() {
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.allow_loopback_peers = true;
    let mut server = bind_server(config);

    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let key = Client::Datagram(client.local_addr().unwrap());
    let relay_socket = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let relay_addr = relay_socket.local_addr().unwrap();
    #[cfg(feature = "direct-index")]
    let relay_token = server.relays.reserve(key);
    #[cfg(not(feature = "direct-index"))]
    let relay_token = {
        let token = server.token();
        server.relays.insert(token, key);
        token
    };
    let expires = Instant::now() + Duration::from_secs(60);
    server.insert_allocation(
        key,
        Allocation {
            socket: relay_socket,
            #[cfg(feature = "connected-udp")]
            client_socket: None,
            token: relay_token,
            bound_address: relay_addr,
            advertised_address: relay_addr,
            username: "rng-fixture".into(),
            transaction: [1; 12],
            expires,
            permissions: vec![Permission {
                ip: peer.local_addr().unwrap().ip(),
                expires,
            }],
            channels: Vec::new(),
            bandwidth: Bucket::new(64 * 1024 * 1024, 128 * 1024 * 1024, Instant::now()),
            requests: Bucket::new(
                ALLOCATION_REQUESTS_PER_SECOND,
                ALLOCATION_REQUEST_BURST,
                Instant::now(),
            ),
        },
    );

    let mut ids = Vec::new();
    let mut scratch = vec![0; MAX_PACKET + HEADROOM];
    for seq in 0..4u8 {
        peer.send_to(&[seq; 16], relay_addr).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut peek = [0; 16];
        loop {
            match server.allocations[&key].socket.peek_from(&mut peek) {
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    std::thread::yield_now();
                }
                Err(e) => panic!("peek_from failed: {e}"),
            }
        }
        server.receive_peer(relay_token, &mut scratch);
        let mut reply = [0; 256];
        let (n, _) = client.recv_from(&mut reply).unwrap();
        let message = Message::parse(&reply[..n]).unwrap();
        assert_eq!((message.method, message.class), (DATA_METHOD, 1));
        assert_ne!(message.transaction, [0; 12]);
        assert!(!ids.contains(&message.transaction));
        ids.push(message.transaction);
    }
}

#[test]
fn aligned_stream_channel_round_trip_keeps_zero_connection_buffer_growth() {
    let (mut server, mut clients, tokens) = batch_output_fixture(1);
    let token = tokens[0];
    let key = Client::Stream(token);
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let (relay_token, _) = batch_output_relay(&mut server, key, peer_addr);
    server
        .poll
        .registry()
        .register(
            &mut server.allocations.get_mut(&key).unwrap().socket,
            relay_token,
            Interest::READABLE,
        )
        .unwrap();
    server.connections.get_mut(&token).unwrap().allocation = server.allocations.slot_of(&key);

    let mut frame = Vec::new();
    frame.extend_from_slice(&0x4000u16.to_be_bytes());
    frame.extend_from_slice(&12u16.to_be_bytes());
    frame.extend_from_slice(b"aligned-ping");
    clients[0].set_nonblocking(false).unwrap();
    clients[0]
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    clients[0].write_all(&frame).unwrap();

    let mut peer_buf = [0u8; 64];
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        server.poll_once(Duration::from_millis(5)).unwrap();
        match peer.recv_from(&mut peer_buf) {
            Ok((n, from)) => {
                assert_eq!(&peer_buf[..n], b"aligned-ping");
                peer.send_to(b"aligned-pong", from).unwrap();
                break;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                assert!(Instant::now() < deadline, "peer never received ping");
            }
            Err(e) => panic!("peer recv failed: {e}"),
        }
    }

    let mut reply = [0u8; 16];
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        server.poll_once(Duration::from_millis(5)).unwrap();
        match clients[0].read_exact(&mut reply) {
            Ok(()) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                assert!(Instant::now() < deadline, "client never received pong");
            }
            Err(e) => panic!("client read failed: {e}"),
        }
    }
    assert_eq!(
        wire::channel(&reply),
        Some((0x4000, b"aligned-pong".as_slice()))
    );
    let conn = &server.connections[&token];
    assert_eq!(conn.input.capacity(), 0);
    assert_eq!(conn.output.capacity(), 0);
    assert!(server.is_relay(relay_token));
}

#[test]
fn own_allocation_hairpin_delivers_in_process_across_udp_and_tcp_with_policy_and_budgets() {
    let _ports = no_child_starting();
    let (reserved, local_ports): (Vec<_>, Vec<_>) = (0..2).map(|_| reserve_relay_port()).unzip();
    drop(reserved);
    let public_ip: IpAddr = "203.0.113.7".parse().unwrap();
    let mut config = Config::local(vec![1; 32]);
    config.listen.set_port(0);
    config.advertised_ip = Some(public_ip);
    config.allow_loopback_peers = false;
    config.aggregate_bytes_per_second = Some(100_000);
    config.relay_port_mappings = Some(vec![
        RelayPortMapping {
            local_port: local_ports[0],
            advertised_port: 51_000,
        },
        RelayPortMapping {
            local_port: local_ports[1],
            advertised_port: 51_001,
        },
    ]);
    let mut server = bind_server(config);
    let endpoint = server.local_addr().unwrap();

    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    udp.connect(endpoint).unwrap();
    let mut tcp = std::net::TcpStream::connect_timeout(&endpoint, Duration::from_secs(2)).unwrap();
    tcp.set_nodelay(true).unwrap();
    tcp.set_nonblocking(true).unwrap();
    accept_stream(&mut server);

    let username = format!("{}:hairpin-fixture", unix_time() + 300);
    let key = auth::key(
        &username,
        &server.config.realm,
        &auth::credential(&server.config.secret, &username),
    );
    let realm = server.config.realm.clone();
    let nonce_a = server
        .nonces
        .issue(unix_time(), udp.local_addr().unwrap().ip(), &realm);
    let nonce_b = server
        .nonces
        .issue(unix_time(), tcp.local_addr().unwrap().ip(), &realm);

    let signed = |method, tx: [u8; 12], nonce: &str, attrs: &[(u16, Vec<u8>)]| {
        let mut b = Builder::new(method, 0, tx);
        b.attr(USERNAME, username.as_bytes());
        b.attr(REALM, realm.as_bytes());
        b.attr(NONCE, nonce.as_bytes());
        for (k, v) in attrs {
            b.attr(*k, v);
        }
        b.finish(Some(&key))
    };

    let udp_recv = |server: &mut Server| {
        drive_until(server, |_| udp.peek(&mut [0u8; 1024]).is_ok());
        let mut buf = [0u8; 1024];
        let n = udp.recv(&mut buf).unwrap();
        buf[..n].to_vec()
    };
    let tcp_recv = |server: &mut Server, tcp: &mut std::net::TcpStream| {
        drive_until(server, |_| tcp.peek(&mut [0u8; 4]).unwrap_or(0) == 4);
        let mut header = [0u8; 4];
        tcp.read_exact(&mut header).unwrap();
        let total = if header[0] >> 6 == 1 {
            4 + ((u16::from_be_bytes([header[2], header[3]]) as usize + 3) & !3)
        } else {
            20 + u16::from_be_bytes([header[2], header[3]]) as usize
        };
        let mut buf = vec![0u8; total];
        buf[..4].copy_from_slice(&header);
        while let Err(e) = tcp.read_exact(&mut buf[4..]) {
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
            server.poll_once(Duration::from_millis(5)).unwrap();
        }
        buf
    };

    udp.send(&signed(
        ALLOCATE,
        [1; 12],
        &nonce_a,
        &[(TRANSPORT, vec![17, 0, 0, 0])],
    ))
    .unwrap();
    let alloc_a = udp_recv(&mut server);
    let m_a = Message::parse(&alloc_a).unwrap();
    assert_eq!((m_a.method, m_a.class), (ALLOCATE, 2));
    let rel_a = m_a.address(RELAYED).unwrap();

    tcp.write_all(&signed(
        ALLOCATE,
        [2; 12],
        &nonce_b,
        &[(TRANSPORT, vec![17, 0, 0, 0])],
    ))
    .unwrap();
    let alloc_b = tcp_recv(&mut server, &mut tcp);
    let m_b = Message::parse(&alloc_b).unwrap();
    assert_eq!((m_b.method, m_b.class), (ALLOCATE, 2));
    let rel_b = m_b.address(RELAYED).unwrap();
    assert_ne!(rel_a, rel_b);

    // Deregister both relay UDP sockets from poll so only in-process hairpinning can deliver.
    for client_key in server
        .allocations
        .iter()
        .map(|(c, _)| *c)
        .collect::<Vec<_>>()
    {
        server
            .poll
            .registry()
            .deregister(&mut server.allocations.get_mut(&client_key).unwrap().socket)
            .unwrap();
    }

    // Permit public_ip on Client A only; Client B lacks permission so inbound hairpin must drop.
    let (pa_bytes, pa_len) = address_value(rel_b, &[3; 12]);
    udp.send(&signed(
        PERMISSION,
        [3; 12],
        &nonce_a,
        &[(PEER, pa_bytes[..pa_len].to_vec())],
    ))
    .unwrap();
    assert_eq!(Message::parse(&udp_recv(&mut server)).unwrap().class, 2);

    let mut ind = Builder::new(SEND, 1, [4; 12]);
    ind.address(PEER, rel_b).attr(DATA, b"no-perm");
    udp.send(&ind.finish(None)).unwrap();
    drive_until(&mut server, |s| s.stats().dropped_packets == 1);
    assert_eq!(server.stats().forwarded_packets, 1);

    // Permit public_ip on Client B and verify bidirectional Send/Data indications.
    let (pb_bytes, pb_len) = address_value(rel_a, &[5; 12]);
    tcp.write_all(&signed(
        PERMISSION,
        [5; 12],
        &nonce_b,
        &[(PEER, pb_bytes[..pb_len].to_vec())],
    ))
    .unwrap();
    assert_eq!(
        Message::parse(&tcp_recv(&mut server, &mut tcp))
            .unwrap()
            .class,
        2
    );

    let mut ind_ab = Builder::new(SEND, 1, [6; 12]);
    ind_ab
        .address(PEER, rel_b)
        .attr(DATA, b"hairpin-ind-a-to-b");
    udp.send(&ind_ab.finish(None)).unwrap();
    let got_b = tcp_recv(&mut server, &mut tcp);
    let m_ind_b = Message::parse(&got_b).unwrap();
    assert_eq!((m_ind_b.method, m_ind_b.class), (DATA_METHOD, 1));
    assert_eq!(m_ind_b.address(PEER), Some(rel_a));
    assert_eq!(m_ind_b.attr(DATA), Some(b"hairpin-ind-a-to-b".as_slice()));

    let mut ind_ba = Builder::new(SEND, 1, [7; 12]);
    ind_ba
        .address(PEER, rel_a)
        .attr(DATA, b"hairpin-ind-b-to-a");
    tcp.write_all(&ind_ba.finish(None)).unwrap();
    let got_a = udp_recv(&mut server);
    let m_ind_a = Message::parse(&got_a).unwrap();
    assert_eq!((m_ind_a.method, m_ind_a.class), (DATA_METHOD, 1));
    assert_eq!(m_ind_a.address(PEER), Some(rel_b));
    assert_eq!(m_ind_a.attr(DATA), Some(b"hairpin-ind-b-to-a".as_slice()));

    // Bind channels both ways and exchange ChannelData frames across UDP <-> TCP.
    let (ca_peer, ca_len) = address_value(rel_b, &[8; 12]);
    udp.send(&signed(
        CHANNEL_BIND,
        [8; 12],
        &nonce_a,
        &[
            (CHANNEL, vec![0x40, 0x00, 0, 0]),
            (PEER, ca_peer[..ca_len].to_vec()),
        ],
    ))
    .unwrap();
    assert_eq!(Message::parse(&udp_recv(&mut server)).unwrap().class, 2);

    let (cb_peer, cb_len) = address_value(rel_a, &[9; 12]);
    tcp.write_all(&signed(
        CHANNEL_BIND,
        [9; 12],
        &nonce_b,
        &[
            (CHANNEL, vec![0x40, 0x01, 0, 0]),
            (PEER, cb_peer[..cb_len].to_vec()),
        ],
    ))
    .unwrap();
    assert_eq!(
        Message::parse(&tcp_recv(&mut server, &mut tcp))
            .unwrap()
            .class,
        2
    );

    let mut ch_ab = Vec::new();
    ch_ab.extend_from_slice(&0x4000u16.to_be_bytes());
    ch_ab.extend_from_slice(&(17u16).to_be_bytes());
    ch_ab.extend_from_slice(b"hairpin-ch-a-to-b");
    udp.send(&ch_ab).unwrap();
    let r_b = tcp_recv(&mut server, &mut tcp);
    assert_eq!(
        wire::channel(&r_b),
        Some((0x4001, b"hairpin-ch-a-to-b".as_slice()))
    );

    let mut ch_ba = Vec::new();
    ch_ba.extend_from_slice(&0x4001u16.to_be_bytes());
    ch_ba.extend_from_slice(&(17u16).to_be_bytes());
    ch_ba.extend_from_slice(b"hairpin-ch-b-to-a");
    ch_ba.resize((ch_ba.len() + 3) & !3, 0);
    tcp.write_all(&ch_ba).unwrap();
    let r_a = udp_recv(&mut server);
    assert_eq!(
        wire::channel(&r_a),
        Some((0x4000, b"hairpin-ch-b-to-a".as_slice()))
    );

    let metrics = server.relay_metrics();
    assert_eq!(metrics.dropped_packets, 1);
    assert_eq!(metrics.forwarded_packets, 9);
    assert!(metrics.udp_forwarded_bytes > 0 && metrics.stream_forwarded_bytes > 0);

    // Deallocate B and confirm subsequent hairpin from A is dropped, never hitting a stale slot.
    tcp.write_all(&signed(
        REFRESH,
        [10; 12],
        &nonce_b,
        &[(LIFETIME, vec![0, 0, 0, 0])],
    ))
    .unwrap();
    assert_eq!(
        Message::parse(&tcp_recv(&mut server, &mut tcp))
            .unwrap()
            .class,
        2
    );
    assert!(!server.own_public_targets.contains_key(&rel_b.port()));
    udp.send(&ch_ab).unwrap();
    drive_until(&mut server, |s| s.stats().dropped_packets == 2);
}

#[test]
fn local_listen_rejects_non_loopback_collisions_and_peer_bridge() {
    let mut non_loopback = Config::local(vec![1; 32]);
    non_loopback.local_listen = Some("192.0.2.5:3479".parse().unwrap());
    assert!(Server::bind(non_loopback).is_err());

    let mut clash_listen = Config::local(vec![1; 32]);
    clash_listen.listen = "127.0.0.1:41234".parse().unwrap();
    clash_listen.local_listen = Some("127.0.0.1:41234".parse().unwrap());
    assert!(Server::bind(clash_listen).is_err());

    let mut clash_map = Config::local(vec![1; 32]);
    clash_map.listen = "127.0.0.1:0".parse().unwrap();
    clash_map.local_listen = Some("127.0.0.1:41235".parse().unwrap());
    clash_map.relay_port_mappings = Some(vec![RelayPortMapping {
        local_port: 41235,
        advertised_port: 41235,
    }]);
    assert!(Server::bind(clash_map).is_err());

    let mut bridge = Config::local(vec![1; 32]);
    bridge.relay_ip = "127.64.0.1".parse().unwrap();
    bridge.relay_port_range = Some((40_000, 40_009));
    bridge.local_peer_bridge = true;
    bridge.local_listen = Some("127.0.0.1:0".parse().unwrap());
    assert!(Server::bind(bridge).is_err());
}

#[test]
fn local_client_listener_enforces_auth_policy_and_bridges_hairpin_traffic() {
    let _ports = no_child_starting();
    let (reserved, local_ports): (Vec<_>, Vec<_>) = (0..3).map(|_| reserve_relay_port()).unzip();
    drop(reserved);

    let allowed = Arc::new(AtomicBool::new(true));
    let gate = allowed.clone();
    let public_ip: IpAddr = "198.51.100.10".parse().unwrap();
    let mut config = Config::local(vec![7; 32]);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.local_listen = Some("127.0.0.1:0".parse().unwrap());
    config.advertised_ip = Some(public_ip);
    config.allow_loopback_peers = false;
    config.aggregate_bytes_per_second = Some(100_000);
    config.credential_authorizer = Some(Arc::new(move |name| {
        !name.ends_with(":local-b") || gate.load(Ordering::Acquire)
    }));
    config.relay_port_mappings = Some(vec![
        RelayPortMapping {
            local_port: local_ports[0],
            advertised_port: 52_000,
        },
        RelayPortMapping {
            local_port: local_ports[1],
            advertised_port: 52_001,
        },
        RelayPortMapping {
            local_port: local_ports[2],
            advertised_port: 52_002,
        },
    ]);
    let mut server = bind_server(config);
    let primary_ep = server.local_addr().unwrap();
    let local_ep = server.local_client_addr().unwrap().unwrap();
    assert_ne!(primary_ep, local_ep);

    let udp_recv = |server: &mut Server, sock: &std::net::UdpSocket| {
        drive_until(server, |_| sock.peek(&mut [0u8; 1024]).is_ok());
        let mut buf = [0u8; 1024];
        let n = sock.recv(&mut buf).unwrap();
        buf[..n].to_vec()
    };
    let tcp_recv = |server: &mut Server, tcp: &mut std::net::TcpStream| {
        drive_until(server, |_| tcp.peek(&mut [0u8; 4]).unwrap_or(0) == 4);
        let mut header = [0u8; 4];
        tcp.read_exact(&mut header).unwrap();
        let total = if header[0] >> 6 == 1 {
            4 + ((u16::from_be_bytes([header[2], header[3]]) as usize + 3) & !3)
        } else {
            20 + u16::from_be_bytes([header[2], header[3]]) as usize
        };
        let mut buf = vec![0u8; total];
        buf[..4].copy_from_slice(&header);
        while let Err(e) = tcp.read_exact(&mut buf[4..]) {
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
            server.poll_once(Duration::from_millis(5)).unwrap();
        }
        buf
    };

    let udp_primary = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_primary.set_nonblocking(true).unwrap();
    udp_primary.connect(primary_ep).unwrap();

    let udp_local = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_local.set_nonblocking(true).unwrap();
    udp_local.connect(local_ep).unwrap();

    // Unauthenticated Allocate on local_listen is rejected with 401.
    let mut unauth = Builder::new(ALLOCATE, 0, [1; 12]);
    unauth.attr(TRANSPORT, &[17, 0, 0, 0]);
    udp_local.send(&unauth.finish(None)).unwrap();
    let raw_challenge = udp_recv(&mut server, &udp_local);
    let challenge = Message::parse(&raw_challenge).unwrap();
    assert_eq!((challenge.method, challenge.class), (ALLOCATE, 3));
    let nonce_local = std::str::from_utf8(challenge.attr(NONCE).unwrap())
        .unwrap()
        .to_owned();

    let realm = server.config.realm.clone();
    let user_a = format!("{}:primary-a", unix_time() + 300);
    let key_a = auth::key(
        &user_a,
        &realm,
        &auth::credential(&server.config.secret, &user_a),
    );
    let nonce_a = server
        .nonces
        .issue(unix_time(), udp_primary.local_addr().unwrap().ip(), &realm);

    let user_b = format!("{}:local-b", unix_time() + 300);
    let key_b = auth::key(
        &user_b,
        &realm,
        &auth::credential(&server.config.secret, &user_b),
    );

    let signed = |user: &str,
                  key: &[u8; 16],
                  method,
                  tx: [u8; 12],
                  nonce: &str,
                  attrs: &[(u16, Vec<u8>)]| {
        let mut b = Builder::new(method, 0, tx);
        b.attr(USERNAME, user.as_bytes());
        b.attr(REALM, realm.as_bytes());
        b.attr(NONCE, nonce.as_bytes());
        for (k, v) in attrs {
            b.attr(*k, v);
        }
        b.finish(Some(key))
    };

    udp_primary
        .send(&signed(
            &user_a,
            &key_a,
            ALLOCATE,
            [2; 12],
            &nonce_a,
            &[(TRANSPORT, vec![17, 0, 0, 0])],
        ))
        .unwrap();
    let rel_a = Message::parse(&udp_recv(&mut server, &udp_primary))
        .unwrap()
        .address(RELAYED)
        .unwrap();

    udp_local
        .send(&signed(
            &user_b,
            &key_b,
            ALLOCATE,
            [3; 12],
            &nonce_local,
            &[(TRANSPORT, vec![17, 0, 0, 0])],
        ))
        .unwrap();
    let rel_b = Message::parse(&udp_recv(&mut server, &udp_local))
        .unwrap()
        .address(RELAYED)
        .unwrap();
    assert_ne!(rel_a, rel_b);
    assert_eq!(server.last_remote_allocation(), None);

    // Loopback/private peers stay forbidden on local_listen (403).
    for forbidden_ip in ["127.0.0.1", "10.2.0.1"] {
        let addr: SocketAddr = format!("{forbidden_ip}:40000").parse().unwrap();
        let (pb, plen) = address_value(addr, &[4; 12]);
        udp_local
            .send(&signed(
                &user_b,
                &key_b,
                PERMISSION,
                [4; 12],
                &nonce_local,
                &[(PEER, pb[..plen].to_vec())],
            ))
            .unwrap();
        let raw_reply = udp_recv(&mut server, &udp_local);
        let reply = Message::parse(&raw_reply).unwrap();
        assert_eq!((reply.method, reply.class), (PERMISSION, 3));
    }

    // Permit each other's public relayed endpoints and deregister relay sockets so
    // only in-process hairpinning can carry traffic.
    for client_key in server
        .allocations
        .iter()
        .map(|(c, _)| *c)
        .collect::<Vec<_>>()
    {
        server
            .poll
            .registry()
            .deregister(&mut server.allocations.get_mut(&client_key).unwrap().socket)
            .unwrap();
    }

    let (pa_bytes, pa_len) = address_value(rel_b, &[5; 12]);
    udp_primary
        .send(&signed(
            &user_a,
            &key_a,
            PERMISSION,
            [5; 12],
            &nonce_a,
            &[(PEER, pa_bytes[..pa_len].to_vec())],
        ))
        .unwrap();
    assert_eq!(
        Message::parse(&udp_recv(&mut server, &udp_primary))
            .unwrap()
            .class,
        2
    );
    let (pb_bytes, pb_len) = address_value(rel_a, &[6; 12]);
    udp_local
        .send(&signed(
            &user_b,
            &key_b,
            PERMISSION,
            [6; 12],
            &nonce_local,
            &[(PEER, pb_bytes[..pb_len].to_vec())],
        ))
        .unwrap();
    assert_eq!(
        Message::parse(&udp_recv(&mut server, &udp_local))
            .unwrap()
            .class,
        2
    );

    // Bidirectional UDP <-> local UDP Send/Data indications.
    let mut ind_ab = Builder::new(SEND, 1, [7; 12]);
    ind_ab.address(PEER, rel_b).attr(DATA, b"primary-to-local");
    udp_primary.send(&ind_ab.finish(None)).unwrap();
    let raw_b = udp_recv(&mut server, &udp_local);
    let got_b = Message::parse(&raw_b).unwrap();
    assert_eq!((got_b.method, got_b.class), (DATA_METHOD, 1));
    assert_eq!(got_b.address(PEER), Some(rel_a));
    assert_eq!(got_b.attr(DATA), Some(b"primary-to-local".as_slice()));

    let mut ind_ba = Builder::new(SEND, 1, [8; 12]);
    ind_ba.address(PEER, rel_a).attr(DATA, b"local-to-primary");
    udp_local.send(&ind_ba.finish(None)).unwrap();
    let raw_a = udp_recv(&mut server, &udp_primary);
    let got_a = Message::parse(&raw_a).unwrap();
    assert_eq!((got_a.method, got_a.class), (DATA_METHOD, 1));
    assert_eq!(got_a.address(PEER), Some(rel_b));
    assert_eq!(got_a.attr(DATA), Some(b"local-to-primary".as_slice()));

    // Bind channels and verify ChannelData both ways.
    let (ca, ca_len) = address_value(rel_b, &[9; 12]);
    udp_primary
        .send(&signed(
            &user_a,
            &key_a,
            CHANNEL_BIND,
            [9; 12],
            &nonce_a,
            &[
                (CHANNEL, vec![0x40, 0x00, 0, 0]),
                (PEER, ca[..ca_len].to_vec()),
            ],
        ))
        .unwrap();
    assert_eq!(
        Message::parse(&udp_recv(&mut server, &udp_primary))
            .unwrap()
            .class,
        2
    );
    let (cb, cb_len) = address_value(rel_a, &[10; 12]);
    udp_local
        .send(&signed(
            &user_b,
            &key_b,
            CHANNEL_BIND,
            [10; 12],
            &nonce_local,
            &[
                (CHANNEL, vec![0x40, 0x01, 0, 0]),
                (PEER, cb[..cb_len].to_vec()),
            ],
        ))
        .unwrap();
    assert_eq!(
        Message::parse(&udp_recv(&mut server, &udp_local))
            .unwrap()
            .class,
        2
    );
    let mut ch = Vec::new();
    ch.extend_from_slice(&0x4001u16.to_be_bytes());
    ch.extend_from_slice(&(10u16).to_be_bytes());
    ch.extend_from_slice(b"ch-to-prim");
    udp_local.send(&ch).unwrap();
    assert_eq!(
        wire::channel(&udp_recv(&mut server, &udp_primary)),
        Some((0x4000, b"ch-to-prim".as_slice()))
    );

    // Also open a TCP allocation on local_listen and exchange with UDP primary.
    let mut tcp_local =
        std::net::TcpStream::connect_timeout(&local_ep, Duration::from_secs(2)).unwrap();
    tcp_local.set_nodelay(true).unwrap();
    tcp_local.set_nonblocking(true).unwrap();
    accept_stream(&mut server);
    let nonce_tcp = server
        .nonces
        .issue(unix_time(), tcp_local.local_addr().unwrap().ip(), &realm);
    tcp_local
        .write_all(&signed(
            &user_b,
            &key_b,
            ALLOCATE,
            [11; 12],
            &nonce_tcp,
            &[(TRANSPORT, vec![17, 0, 0, 0])],
        ))
        .unwrap();
    let rel_tcp = Message::parse(&tcp_recv(&mut server, &mut tcp_local))
        .unwrap()
        .address(RELAYED)
        .unwrap();
    assert_ne!(rel_tcp, rel_a);
    let (pt_bytes, pt_len) = address_value(rel_a, &[12; 12]);
    tcp_local
        .write_all(&signed(
            &user_b,
            &key_b,
            PERMISSION,
            [12; 12],
            &nonce_tcp,
            &[(PEER, pt_bytes[..pt_len].to_vec())],
        ))
        .unwrap();
    assert_eq!(
        Message::parse(&tcp_recv(&mut server, &mut tcp_local))
            .unwrap()
            .class,
        2
    );
    let mut ind_tcp = Builder::new(SEND, 1, [13; 12]);
    ind_tcp
        .address(PEER, rel_a)
        .attr(DATA, b"local-tcp-to-primary");
    tcp_local.write_all(&ind_tcp.finish(None)).unwrap();
    let raw_tcp = udp_recv(&mut server, &udp_primary);
    let got_from_tcp = Message::parse(&raw_tcp).unwrap();
    assert_eq!(got_from_tcp.address(PEER), Some(rel_tcp));
    assert_eq!(
        got_from_tcp.attr(DATA),
        Some(b"local-tcp-to-primary".as_slice())
    );

    let metrics = server.relay_metrics();
    assert_eq!(metrics.forwarded_packets, 8);
    assert!(metrics.udp_forwarded_bytes > 0);
    assert_eq!(server.allocation_count(), 3);

    // Revoking local-b removes both local_listen allocations while primary-a stays.
    allowed.store(false, Ordering::Release);
    server.revoke_unauthorised(Instant::now());
    assert_eq!(server.allocation_count(), 1);
}

#[test]
fn the_routing_lookup_recognises_this_hosts_own_addresses() {
    assert!(policy::routes_to_this_host("127.0.0.1".parse().unwrap()));
    // The address this host would send from is one of its own, when it has a
    // route at all. A documentation address never is.
    let own = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|socket| {
        socket.connect("192.0.2.1:9")?;
        socket.local_addr()
    });
    if let Ok(own) = own.map(|own| own.ip()) {
        if !own.is_unspecified() {
            assert!(policy::routes_to_this_host(own), "{own}");
        }
    }
    assert!(!policy::routes_to_this_host("192.0.2.1".parse().unwrap()));
}

#[test]
fn only_a_missing_route_rules_an_address_out() {
    use std::io::ErrorKind;
    for kind in [
        ErrorKind::NetworkUnreachable,
        ErrorKind::HostUnreachable,
        ErrorKind::AddrNotAvailable,
        ErrorKind::NetworkDown,
    ] {
        assert!(policy::no_route(kind), "{kind:?}");
    }
    // Running out of descriptors or memory, or being denied, answers nothing
    // about the address, so the peer is refused.
    for error in [
        std::io::Error::from_raw_os_error(24),
        ErrorKind::OutOfMemory.into(),
        ErrorKind::PermissionDenied.into(),
        ErrorKind::InvalidInput.into(),
        ErrorKind::Other.into(),
    ] {
        assert!(!policy::no_route(error.kind()), "{error:?}");
    }
}

#[test]
fn only_public_addresses_that_are_not_the_relays_own_are_looked_up() {
    let mut config = Config::local(vec![7; 32]);
    config.relay_ip = "203.0.113.5".parse().unwrap();
    config.advertised_ip = Some("198.51.100.5".parse().unwrap());
    let needs = |config: &Config, ip: &str| policy::needs_host_check(config, ip.parse().unwrap());
    assert!(needs(&config, "9.9.9.9"));
    // The relay's own addresses are admitted per live port instead.
    assert!(!needs(&config, "203.0.113.5"));
    assert!(!needs(&config, "198.51.100.5"));
    // Loopback is refused or explicitly allowed before any lookup.
    assert!(!needs(&config, "127.0.0.1"));
    config.local_peer_bridge = true;
    assert!(!needs(&config, "9.9.9.9"));
}

#[test]
fn a_peer_on_the_relay_hosts_own_address_is_refused() {
    // One public address is declared to be the host's own. It is neither the
    // relay address nor in a refused range, so only the lookup stands between
    // an authenticated client and the host's own UDP services.
    let mut config = Config::local(vec![7; 32]);
    config.listen = "127.0.0.1:0".parse().unwrap();
    let mut server = bind_server(config);
    server.host_probe = |ip| ip == "9.9.9.9".parse::<IpAddr>().unwrap();
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_nonblocking(true).unwrap();
    client.connect(server.local_addr().unwrap()).unwrap();
    let realm = server.config.realm.clone();
    let user = format!("{}:host-check", unix_time() + 300);
    let key = auth::key(
        &user,
        &realm,
        &auth::credential(&server.config.secret, &user),
    );
    let nonce = server
        .nonces
        .issue(unix_time(), client.local_addr().unwrap().ip(), &realm);
    // Sends one signed request and returns the reply's class and error code.
    let mut number = 0u8;
    let mut request = |server: &mut Server, method, attrs: &[(u16, Vec<u8>)]| {
        number += 1;
        let mut b = Builder::new(method, 0, [number; 12]);
        b.attr(USERNAME, user.as_bytes());
        b.attr(REALM, realm.as_bytes());
        b.attr(NONCE, nonce.as_bytes());
        for (kind, value) in attrs {
            b.attr(*kind, value);
        }
        client.send(&b.finish(Some(&key))).unwrap();
        drive_until(server, |_| client.peek(&mut [0u8; 1024]).is_ok());
        let mut reply = [0u8; 1024];
        let n = client.recv(&mut reply).unwrap();
        let reply = Message::parse(&reply[..n]).unwrap();
        let code = reply
            .attr(ERROR)
            .map(|value| u16::from(value[2]) * 100 + u16::from(value[3]));
        (reply.class, code)
    };
    let peer = |address: &str| {
        let (bytes, len) = address_value(address.parse().unwrap(), &[0; 12]);
        (PEER, bytes[..len].to_vec())
    };
    // XOR-PEER-ADDRESS for IPv4 depends on the cookie alone, so one encoding
    // serves every transaction here.
    let channel = |number: u16| (CHANNEL, vec![(number >> 8) as u8, number as u8, 0, 0]);

    assert_eq!(
        request(&mut server, ALLOCATE, &[(TRANSPORT, vec![17, 0, 0, 0])]),
        (2, None)
    );
    assert_eq!(
        request(&mut server, PERMISSION, &[peer("9.9.9.9:40000")]),
        (3, Some(403))
    );
    // Port 0 asks about the address alone and is refused all the same.
    assert_eq!(
        request(&mut server, PERMISSION, &[peer("9.9.9.9:0")]),
        (3, Some(403))
    );
    // One refused address refuses the whole request.
    assert_eq!(
        request(
            &mut server,
            PERMISSION,
            &[peer("9.9.9.10:40000"), peer("9.9.9.9:40000")]
        ),
        (3, Some(403))
    );
    assert_eq!(
        request(
            &mut server,
            CHANNEL_BIND,
            &[channel(0x4000), peer("9.9.9.9:40000")]
        ),
        (3, Some(403))
    );
    let allocation = Client::Datagram(client.local_addr().unwrap());
    assert!(server.allocations[&allocation].permissions.is_empty());
    assert!(server.allocations[&allocation].channels.is_empty());

    // Another public address is unaffected.
    assert_eq!(
        request(&mut server, PERMISSION, &[peer("9.9.9.10:40000")]),
        (2, None)
    );
    assert_eq!(
        request(
            &mut server,
            CHANNEL_BIND,
            &[channel(0x4001), peer("9.9.9.11:40000")]
        ),
        (2, None)
    );

    // With no permission, a Send indication to the host's address is dropped.
    let dropped = server.stats().dropped_packets;
    let mut send = Builder::new(SEND, 1, [99; 12]);
    send.address(PEER, "9.9.9.9:40000".parse().unwrap())
        .attr(DATA, b"to the host itself");
    client.send(&send.finish(None)).unwrap();
    drive_until(&mut server, |server| {
        server.stats().dropped_packets == dropped + 1
    });
}

#[test]
fn a_request_naming_too_many_addresses_gets_a_bounded_number_of_lookups() {
    use std::sync::atomic::AtomicUsize;
    static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
    let mut config = Config::local(vec![7; 32]);
    config.listen = "127.0.0.1:0".parse().unwrap();
    let mut server = bind_server(config);
    server.host_probe = |_| {
        LOOKUPS.fetch_add(1, Ordering::Relaxed);
        false
    };
    let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = held.local_addr().unwrap();
    let realm = server.config.realm.clone();
    let user = format!("{}:lookups", unix_time() + 300);
    let key = auth::key(
        &user,
        &realm,
        &auth::credential(&server.config.secret, &user),
    );
    let nonce = server.nonces.issue(unix_time(), client.ip(), &realm);
    let signed = |method, transaction: [u8; 12], attrs: &[(u16, Vec<u8>)]| {
        let mut b = Builder::new(method, 0, transaction);
        b.attr(USERNAME, user.as_bytes());
        b.attr(REALM, realm.as_bytes());
        b.attr(NONCE, nonce.as_bytes());
        for (kind, value) in attrs {
            b.attr(*kind, value);
        }
        b.finish(Some(&key))
    };
    server.receive(
        Client::Datagram(client),
        client,
        &signed(ALLOCATE, [1; 12], &[(TRANSPORT, vec![17, 0, 0, 0])]),
    );
    assert_eq!(server.allocation_count(), 1);
    // More distinct public addresses than an allocation may hold, each named
    // twice. The codec accepts at most 128 attributes in one message.
    let peers: Vec<_> = (0..MAX_PEERS + 8)
        .flat_map(|index| [index, index])
        .map(|index| {
            let address = SocketAddr::new(IpAddr::V4([9, 9, 8, index as u8].into()), 40_000);
            let (bytes, len) = address_value(address, &[2; 12]);
            (PEER, bytes[..len].to_vec())
        })
        .collect();
    server.receive(
        Client::Datagram(client),
        client,
        &signed(PERMISSION, [2; 12], &peers),
    );
    assert_eq!(LOOKUPS.load(Ordering::Relaxed), MAX_PEERS);
    assert!(
        server.allocations[&Client::Datagram(client)]
            .permissions
            .is_empty()
    );
}

#[test]
fn the_store_counts_allocations_by_username_without_scanning() {
    let mut config = Config::local(vec![7; 32]);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.max_per_user = 2;
    let mut server = bind_server(config);
    let realm = server.config.realm.clone();
    // One expiry for every username: two calls a second apart would otherwise
    // name two different credentials.
    let expiry = unix_time() + 300;
    let held: Vec<_> = (0..5)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let allocate = |server: &mut Server, index: usize, label: &str| {
        let client = held[index].local_addr().unwrap();
        let user = format!("{expiry}:{label}");
        let key = auth::key(
            &user,
            &realm,
            &auth::credential(&server.config.secret, &user),
        );
        let nonce = server.nonces.issue(unix_time(), client.ip(), &realm);
        let mut b = Builder::new(ALLOCATE, 0, [index as u8 + 1; 12]);
        b.attr(USERNAME, user.as_bytes());
        b.attr(REALM, realm.as_bytes());
        b.attr(NONCE, nonce.as_bytes());
        b.attr(TRANSPORT, &[17, 0, 0, 0]);
        server.receive(Client::Datagram(client), client, &b.finish(Some(&key)));
        (Client::Datagram(client), user)
    };
    let (first, shared) = allocate(&mut server, 0, "shared");
    let (second, _) = allocate(&mut server, 1, "shared");
    let (third, _) = allocate(&mut server, 2, "shared");
    let (_, other) = allocate(&mut server, 3, "other");
    // The third exceeds the per-credential quota; another credential does not.
    assert!(!server.allocations.contains_key(&third));
    assert_eq!(server.allocations.user_count(&shared), 2);
    assert_eq!(server.allocations.user_count(&other), 1);
    assert_eq!(server.relay_metrics().user_quota_refusals, 1);

    // A lease that has ended is dropped before the quota refuses a new one,
    // without waiting for the sweep.
    server
        .allocations
        .get_mut(&first)
        .expect("first allocation")
        .expires = Instant::now();
    let (fourth, _) = allocate(&mut server, 4, "shared");
    assert!(server.allocations.contains_key(&fourth));
    assert!(!server.allocations.contains_key(&first));
    assert_eq!(server.allocations.user_count(&shared), 2);

    server.remove_allocation(second);
    server.remove_allocation(fourth);
    assert_eq!(server.allocations.user_count(&shared), 0);
    assert!(!server.allocations.by_user.contains_key(&shared));
    assert_eq!(server.allocations.user_count(&other), 1);
}

#[cfg(feature = "fixture-counts")]
#[test]
fn fixture_counts_separate_transports_and_ignore_inner_checks() {
    let mut config = Config::local(vec![7; 32]);
    config.listen.set_port(0);
    let mut server = bind_server(config);
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = receiver.local_addr().unwrap();
    let udp = Client::Datagram(peer);
    let stream = Client::Stream(Token(3));
    let binding = Builder::new(BINDING, 0, [2; 12]).finish(None);
    let allocate = Builder::new(ALLOCATE, 0, [3; 12]).finish(None);
    let mut inner = Builder::new(SEND, 1, [4; 12]);
    inner.attr(DATA, &binding);
    server.receive(udp, peer, &inner.finish(None));
    let mut channel = vec![0x40, 0];
    channel.extend_from_slice(&u16::try_from(binding.len()).unwrap().to_be_bytes());
    channel.extend_from_slice(&binding);
    assert_eq!(wire::channel(&channel), Some((0x4000, binding.as_slice())));
    server.receive(stream, peer, &channel);
    server.receive(udp, peer, &binding[..8]);
    server.receive(
        stream,
        peer,
        &Builder::new(BINDING, 2, [5; 12]).finish(None),
    );
    assert_eq!(server.fixture_counts(), [0; 4]);
    server.receive(udp, peer, &binding);
    assert_eq!(server.fixture_counts(), [1, 0, 0, 0]);
    server.receive(stream, peer, &binding);
    server.receive(udp, peer, &allocate);
    server.receive(stream, peer, &allocate);
    server.receive(stream, peer, &allocate);
    assert_eq!(server.fixture_counts(), [1, 1, 1, 2]);
}
