//! Peer address policy: which addresses an allocation may hold a permission
//! for or send to, and how the relay's own advertised addresses map to its
//! local sockets.
//!
//! Everything except `routes_to_this_host` is a pure function of the
//! configuration and the live relay ports. Nothing here reads the clock or
//! keeps state.
use super::{Config, Permission};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::Instant,
};

/// The virtual addresses of a local peer bridge: 127.64.0.0/10.
pub(super) fn local_bridge_address(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if v.octets()[0] == 127 && (64..=127).contains(&v.octets()[1]))
}

/// One of this relay's own relay addresses, where only a live allocation's
/// port may be reached. A loopback relay address counts only with an explicit
/// port map: there the local-test loopback opt-in must not bypass the exact
/// ownership check. Otherwise loopback is governed by that opt-in alone.
fn own_relay_address(config: &Config, ip: IpAddr) -> bool {
    (config.relay_port_mappings.is_some() || !ip.is_loopback())
        && (ip == config.relay_ip || Some(ip) == config.advertised_ip)
}

impl Config {
    /// Whether the answer for `ip` depends on which allocations are live, so
    /// a channel bound to it must be checked again on every packet.
    pub(super) fn is_dynamic_peer_policy(&self, ip: IpAddr) -> bool {
        self.local_peer_bridge || own_relay_address(self, ip)
    }
}

/// Whether `port` on one of the relay's own addresses belongs to a live
/// allocation: a bound port on the local relay address, an advertised port on
/// the advertised one. `None` is CreatePermission's port 0, which asks about
/// the address alone.
fn own_port_allowed(
    config: &Config,
    ports: &HashSet<u16>,
    advertised_ports: &HashSet<u16>,
    ip: IpAddr,
    port: Option<u16>,
) -> bool {
    match port {
        None => {
            (ip == config.relay_ip && !ports.is_empty())
                || (Some(ip) == config.advertised_ip && !advertised_ports.is_empty())
        }
        Some(port) => {
            (ip == config.relay_ip && ports.contains(&port))
                || (ip == config.advertised_ip.unwrap_or(config.relay_ip)
                    && advertised_ports.contains(&port))
        }
    }
}

fn allowed(
    config: &Config,
    ports: &HashSet<u16>,
    advertised_ports: &HashSet<u16>,
    ip: IpAddr,
    port: Option<u16>,
) -> bool {
    if config.local_peer_bridge {
        if !local_bridge_address(ip) {
            return false;
        }
        if ip == config.relay_ip {
            return match port {
                None => !ports.is_empty(),
                Some(port) => ports.contains(&port),
            };
        }
        if !matches!(ip, IpAddr::V4(peer) if config.bridge_peer_ips.contains(&peer)) {
            return false;
        }
        return port.is_none_or(|port| {
            config
                .relay_port_range
                .is_some_and(|(first, last)| (first..=last).contains(&port))
        });
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if ip.is_loopback() && !config.allow_loopback_peers {
        return false;
    }
    if own_relay_address(config, ip) {
        return own_port_allowed(config, ports, advertised_ports, ip, port);
    }
    // Only reached with the local-test opt-in; refused above without it.
    ip.is_loopback() || allowed_external_ip(ip)
}

/// Whether an address that is not the relay's own is a public unicast one.
pub fn allowed_external_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(v.is_private()
                || v.is_loopback()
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
            // range 2001:db8::/32, 6to4 2002::/16, which embeds IPv4, and
            // 3ff0::/12, which holds the documentation range 3fff::/20 and
            // the retired 6bone 3ffe::/16 and has no other assignment.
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
pub fn allowed_permission(
    config: &Config,
    ports: &HashSet<u16>,
    advertised_ports: &HashSet<u16>,
    address: SocketAddr,
) -> bool {
    let port = (address.port() != 0).then_some(address.port());
    allowed(config, ports, advertised_ports, address.ip(), port)
}

/// Whether an allocation may send to, or bind a channel to, `address`.
/// `ports` and `advertised_ports` are the live allocations' bound and
/// advertised relay ports.
pub fn allowed_peer(
    config: &Config,
    ports: &HashSet<u16>,
    advertised_ports: &HashSet<u16>,
    address: SocketAddr,
) -> bool {
    address.port() != 0
        && allowed(
            config,
            ports,
            advertised_ports,
            address.ip(),
            Some(address.port()),
        )
}

/// Whether a permission for `ip` still needs `routes_to_this_host`: every
/// address the rules above admit on being public. The relay's own relay
/// addresses are admitted per live port, and loopback and bridge aliases only
/// by an explicit opt-in, so none of those is looked up.
pub(super) fn needs_host_check(config: &Config, ip: IpAddr) -> bool {
    !config.local_peer_bridge
        && !ip.is_loopback()
        && ip != config.relay_ip
        && Some(ip) != config.advertised_ip
}

/// Whether this host would deliver a packet for `ip` to itself, or cannot
/// rule that out.
///
/// A host with several public addresses, which is ordinary with IPv6, has
/// addresses that are neither its relay address nor refused as private. A
/// peer there would let an authenticated client reach the host's own UDP
/// services from a local source address. Connecting a UDP socket sends
/// nothing: it asks the routing table which source address a packet for `ip`
/// would leave from, and a host addresses itself from the destination.
///
/// A host always has a route to its own addresses, so "no route" means the
/// address belongs to another machine. Any other failure, such as having no
/// descriptor left to ask with, leaves the question open and counts as yes:
/// a client that exhausts the relay must not switch this check off.
pub fn routes_to_this_host(ip: IpAddr) -> bool {
    let any: IpAddr = match ip {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let asked = UdpSocket::bind((any, 0)).and_then(|socket| {
        socket.connect((ip, 9))?;
        socket.local_addr()
    });
    match asked {
        Ok(local) => local.ip() == ip,
        Err(error) => !no_route(error.kind()),
    }
}

/// The failures that say a destination is not reachable from here at all.
pub(super) fn no_route(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkDown
    )
}

/// Where to send a packet addressed to `peer`. A router without NAT
/// loopback drops what the host sends to its own public address, so a
/// packet for another live allocation's advertised address goes straight
/// to that allocation's local socket instead. Policy and permissions are
/// still checked against the advertised address.
pub(super) fn own_local_target(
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
pub(super) fn own_public_source(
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
