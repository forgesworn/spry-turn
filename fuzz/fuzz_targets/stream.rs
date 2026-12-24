#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use spry_turn::{
    turn::{Config, Server},
    wire::{self, Message},
};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::Duration,
};

/// The largest frame the relay accepts on a stream.
const MAX_PACKET: usize = 65_536;
/// Polls allowed for the relay to catch up with what was written.
const PATIENCE: usize = 2_000;

fn server() -> Server {
    let mut config = Config::local(vec![0x5a; 32]);
    config.listen = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
    config.max_connections = 4;
    for _ in 0..8 {
        match Server::bind(config.clone()) {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => (),
            bound => return bound.expect("relay on loopback"),
        }
    }
    Server::bind(config).expect("relay on loopback")
}

/// What a correct relay does with `stream`, whatever pieces it arrives in:
/// the transactions it answers, in order, and whether it then closes the
/// connection over a frame no client may send.
fn expected(stream: &[u8]) -> (Vec<[u8; 12]>, bool) {
    let mut answered = Vec::new();
    let mut rest = stream;
    while let Some(length) = wire::frame_len(rest) {
        if length == 0 || length > MAX_PACKET {
            return (answered, true);
        }
        if rest.len() < length {
            break;
        }
        let (frame, after) = rest.split_at(length);
        // ChannelData and indications get no answer, and neither does a
        // message the codec refuses. A connection without an allocation can
        // relay nothing. Every request is answered once: a Binding request
        // with the mapped address, any other with a challenge.
        if frame[0] >> 6 == 0 {
            if let Some(request) = Message::parse(frame).filter(|message| message.class == 0) {
                answered.push(request.transaction);
            }
        }
        rest = after;
    }
    (answered, false)
}

struct Client {
    socket: TcpStream,
    received: Vec<u8>,
}

impl Client {
    fn read(&mut self) {
        let mut buffer = [0; 16_384];
        loop {
            match self.socket.read(&mut buffer) {
                Ok(0) => return,
                Ok(length) => self.received.extend_from_slice(&buffer[..length]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(_) => return,
            }
        }
    }

    /// The transactions of the complete replies received so far.
    fn answers(&self) -> Vec<[u8; 12]> {
        let mut answers = Vec::new();
        let mut rest = self.received.as_slice();
        while let Some(length) = wire::frame_len(rest).filter(|length| *length <= rest.len()) {
            let (frame, after) = rest.split_at(length);
            let reply = Message::parse(frame).expect("the relay sent a malformed frame");
            assert!(matches!(reply.class, 2 | 3), "an unasked-for message");
            answers.push(reply.transaction);
            rest = after;
        }
        answers
    }
}

// Stream framing as a client without credentials reaches it: STUN messages
// and ChannelData split across reads at any byte, over a real loopback TCP
// connection, checked against the reference reading in `expected`.
fuzz_target!(|data: &[u8]| {
    let [first, second, stream @ ..] = data else {
        return;
    };
    let mut server = server();
    let socket = TcpStream::connect(server.local_addr().expect("bound relay")).expect("loopback");
    socket.set_nonblocking(true).expect("non-blocking socket");
    // Close with a reset, so no connection lingers in the kernel after an
    // input and a long campaign cannot run the host out of ports.
    socket2::SockRef::from(&socket)
        .set_linger(Some(Duration::ZERO))
        .expect("linger");
    let mut client = Client {
        socket,
        received: Vec::new(),
    };
    for _ in 0..PATIENCE {
        if server.relay_metrics().stream_connections == 1 {
            break;
        }
        server.poll_once(Duration::from_millis(1)).expect("poll");
    }
    assert_eq!(server.relay_metrics().stream_connections, 1);

    // Sixteen pieces of two sizes the input chooses, one small enough to
    // split a header and one large enough to split a frame, then the rest.
    let sizes = [usize::from(*first) + 1, (usize::from(*second) + 1) * 97];
    let mut rest = stream;
    let mut piece = 0;
    while !rest.is_empty() {
        let length = if piece < 16 {
            sizes[piece % 2]
        } else {
            rest.len()
        };
        let (mut now, after) = rest.split_at(length.min(rest.len()));
        rest = after;
        piece += 1;
        let mut waits = 0;
        while !now.is_empty() {
            match client.socket.write(now) {
                Ok(written) => now = &now[written..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && waits < PATIENCE => {
                    waits += 1;
                    server.poll_once(Duration::from_millis(1)).expect("poll");
                    client.read();
                }
                // The relay has closed the connection; `expected` says whether
                // it was right to.
                Err(_) => {
                    rest = &[];
                    break;
                }
            }
        }
        server.poll_once(Duration::ZERO).expect("poll");
        client.read();
    }

    let (answered, refused) = expected(stream);
    for _ in 0..PATIENCE {
        let open = server.relay_metrics().stream_connections == 1;
        if (refused && !open) || (!refused && client.answers().len() >= answered.len()) {
            break;
        }
        server.poll_once(Duration::from_millis(1)).expect("poll");
        client.read();
    }
    // Anything still on its way would be one answer too many.
    for _ in 0..4 {
        server.poll_once(Duration::ZERO).expect("poll");
        client.read();
    }
    let answers = client.answers();
    let metrics = server.relay_metrics();
    if refused {
        assert_eq!(
            metrics.stream_connections, 0,
            "a refused frame left the connection open"
        );
        assert_eq!(metrics.stream_errors, 1);
        // Answers queued behind the refused frame may be lost with the
        // connection, but none may be invented or reordered.
        assert!(
            answered.starts_with(&answers),
            "an answer no request asked for"
        );
    } else {
        assert_eq!(
            metrics.stream_connections, 1,
            "a well-formed stream was closed"
        );
        assert_eq!(metrics.stream_errors, 0);
        assert_eq!(answers, answered, "requests and answers differ");
    }
    assert_eq!(metrics.udp_allocations + metrics.stream_allocations, 0);
    assert_eq!(metrics.forwarded_packets, 0);
});
