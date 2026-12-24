#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use spry_turn::turn::{Config, RelayPortMapping, policy};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

/// IPv4 ranges that are not public unicast, written out from the IANA
/// special-purpose registry instead of the standard library's predicates the
/// relay uses, so the two can disagree.
const SPECIAL_V4: [(u32, u32); 14] = [
    (0x0000_0000, 8),  // this network
    (0x0a00_0000, 8),  // private
    (0x6440_0000, 10), // shared address space
    (0x7f00_0000, 8),  // loopback
    (0xa9fe_0000, 16), // link local
    (0xac10_0000, 12), // private
    (0xc000_0000, 24), // IETF protocol assignments
    (0xc000_0200, 24), // documentation
    (0xc0a8_0000, 16), // private
    (0xc612_0000, 15), // benchmarking
    (0xc633_6400, 24), // documentation
    (0xcb00_7100, 24), // documentation
    (0xe000_0000, 4),  // multicast
    (0xf000_0000, 4),  // reserved and broadcast
];

/// The only IPv6 block with public unicast addresses, and what is carved out
/// of it: IETF assignments including Teredo, documentation, 6to4, and the
/// unassigned 3ff0::/12 around the second documentation range.
const GLOBAL_V6: (u128, u32) = (0x2000 << 112, 3);
const SPECIAL_V6: [(u128, u32); 4] = [
    (0x2001_0000 << 96, 23),
    (0x2001_0db8 << 96, 32),
    (0x2002 << 112, 16),
    (0x3ff0 << 112, 12),
];

fn within<T>(address: T, (network, prefix): (T, u32), bits: u32) -> bool
where
    T: Copy + PartialEq + std::ops::Shr<u32, Output = T>,
{
    address >> (bits - prefix) == network >> (bits - prefix)
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !SPECIAL_V4
            .iter()
            .any(|range| within(u32::from(ip), *range, 32)),
        IpAddr::V6(ip) => {
            let ip = u128::from(ip);
            within(ip, GLOBAL_V6, 128) && !SPECIAL_V6.iter().any(|range| within(ip, *range, 128))
        }
    }
}

fn bridge_alias(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if within(u32::from(ip), (0x7f40_0000, 10), 32))
}

// The peer policy for any address, any option and any set of live relay
// ports. It reads no clock and opens no socket, so every input is exact.
fuzz_target!(|data: &[u8]| {
    let Some((head, ports)) = data.split_first_chunk::<28>() else {
        return;
    };
    let options = head[0];
    let v4 = |at: usize| Ipv4Addr::new(head[at], head[at + 1], head[at + 2], head[at + 3]);
    let relay_ip = IpAddr::V4(v4(1));
    let advertised_ip = (options & 1 != 0).then(|| IpAddr::V4(v4(5)));
    let embedded = v4(9);
    let sixteen: [u8; 16] = head[9..25].try_into().expect("sixteen bytes");
    // The address under test: free, one of the relay's own, or an IPv4
    // address carried inside an IPv6 one a translator would unwrap.
    let [a, b, c, d] = embedded.octets().map(u16::from);
    let (high, low) = ((a << 8) | b, (c << 8) | d);
    let ip = match head[25] % 9 {
        0 => IpAddr::V4(embedded),
        1 => IpAddr::V6(Ipv6Addr::from(sixteen)),
        2 => relay_ip,
        3 => advertised_ip.unwrap_or(relay_ip),
        4 => IpAddr::V6(embedded.to_ipv6_mapped()),
        5 => IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, high, low)),
        6 => IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, high, low)),
        7 => IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, high, low)),
        _ => IpAddr::V6(Ipv6Addr::new(0x2002, high, low, 0, 0, 0, 0, 1)),
    };
    let port = u16::from_be_bytes([head[26], head[27]]);
    let address = SocketAddr::new(ip, port);

    // Live allocations: bound and advertised relay port pairs.
    let pairs: Vec<(u16, u16)> = ports
        .chunks_exact(4)
        .take(16)
        .map(|pair| {
            (
                u16::from_be_bytes([pair[0], pair[1]]),
                u16::from_be_bytes([pair[2], pair[3]]),
            )
        })
        .collect();
    let bound: HashSet<u16> = pairs.iter().map(|pair| pair.0).collect();
    let advertised: HashSet<u16> = pairs.iter().map(|pair| pair.1).collect();

    let mut config = Config::local(vec![1; 32]);
    config.relay_ip = relay_ip;
    config.advertised_ip = advertised_ip;
    config.allow_loopback_peers = options & 2 != 0;
    config.local_peer_bridge = options & 4 != 0;
    if options & 8 != 0 {
        config.relay_port_mappings = Some(vec![RelayPortMapping {
            local_port: 40_000,
            advertised_port: 50_000,
        }]);
    }
    if options & 16 != 0 {
        config.relay_port_range = Some((port.max(1), port.max(1).saturating_add(8)));
    }
    if options & 32 != 0 {
        config.bridge_peer_ips.insert(embedded);
    }

    let permission = policy::allowed_permission(&config, &bound, &advertised, address);
    let peer = policy::allowed_peer(&config, &bound, &advertised, address);

    // A peer needs a port, and whatever may be sent to may be permitted.
    assert!(!peer || port != 0);
    assert!(!peer || permission);

    let own = ip == relay_ip || Some(ip) == advertised_ip;
    if config.local_peer_bridge {
        // A bridge reaches its own aliases and nothing else.
        assert!(!permission || bridge_alias(ip));
        assert!(
            !permission
                || ip == relay_ip
                || matches!(ip, IpAddr::V4(ip) if config.bridge_peer_ips.contains(&ip))
        );
    } else {
        assert!(!permission || !(ip.is_unspecified() || ip.is_multicast()));
        assert!(!permission || !ip.is_loopback() || config.allow_loopback_peers);
        if !own {
            // An address that is not the relay's is admitted exactly when it
            // is public, or loopback under the local-test option.
            let expected = public(ip) || (ip.is_loopback() && config.allow_loopback_peers);
            assert_eq!(permission, expected, "{ip}");
            assert_eq!(peer, expected && port != 0, "{address}");
        } else if !ip.is_loopback() || config.relay_port_mappings.is_some() {
            // One of the relay's own addresses is reached only on a live
            // allocation's port, and not at all while there is none.
            assert!(!peer || bound.contains(&port) || advertised.contains(&port));
            assert!(!permission || !pairs.is_empty());
        }
        // The local-test option changes the answer for loopback alone.
        if !ip.is_loopback() {
            let mut other = config.clone();
            other.allow_loopback_peers = !config.allow_loopback_peers;
            assert_eq!(
                policy::allowed_permission(&other, &bound, &advertised, address),
                permission
            );
            assert_eq!(
                policy::allowed_peer(&other, &bound, &advertised, address),
                peer
            );
        }
    }

    // The public-address rule on its own, and through every wrapping of an
    // IPv4 address that must never be read as public.
    assert_eq!(policy::allowed_external_ip(ip), public(ip), "{ip}");
    if head[25] % 9 >= 4 {
        assert!(!policy::allowed_external_ip(ip), "{ip} wraps {embedded}");
    }
});
