//! Entry points for the in-process fuzz targets under `fuzz/`.
//!
//! Compiled only when cargo-fuzz passes `--cfg fuzzing`. No ordinary build of
//! the relay contains any of it.
use super::{Client, MAX_PEERS, Server, policy, unix_time};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    time::Instant,
};

/// One live datagram allocation, as a fuzz target may see it.
pub struct FuzzAllocation {
    pub client: SocketAddr,
    pub relay: SocketAddr,
    /// Addresses with a permission that has not ended.
    pub permissions: Vec<IpAddr>,
    /// Channel numbers and peers whose binding has not ended.
    pub channels: Vec<(u16, SocketAddr)>,
}

impl Server {
    /// Handles `bytes` as one datagram from `source` at `now`.
    pub fn fuzz_datagram(&mut self, source: SocketAddr, bytes: &[u8], now: Instant) {
        self.receive_at(Client::Datagram(source), source, bytes, now);
    }

    /// A nonce the relay accepts from `ip`.
    pub fn fuzz_nonce(&self, ip: IpAddr) -> String {
        self.nonces.issue(unix_time(), ip, &self.config.realm)
    }

    /// Runs the periodic sweep as if the clock read `now`.
    pub fn fuzz_sweep(&mut self, now: Instant) {
        self.sweep_at(now);
    }

    /// Reads what peers have sent to the relay socket of `source`'s
    /// allocation, as a readiness event would.
    pub fn fuzz_peer_return(&mut self, source: SocketAddr, now: Instant) {
        let Some(token) = self
            .allocations
            .get(&Client::Datagram(source))
            .map(|allocation| allocation.token)
        else {
            return;
        };
        let mut input = std::mem::take(&mut self.input);
        self.receive_peer_at(token, &mut input, now);
        self.input = input;
    }

    /// The datagram allocations whose lease has not ended at `now`, in client
    /// address order.
    pub fn fuzz_allocations(&self, now: Instant) -> Vec<FuzzAllocation> {
        let mut live: Vec<_> = self
            .allocations
            .iter()
            .filter_map(|(client, allocation)| match client {
                Client::Datagram(address) if allocation.expires > now => Some(FuzzAllocation {
                    client: *address,
                    relay: allocation.bound_address,
                    permissions: allocation
                        .permissions
                        .iter()
                        .filter(|permission| permission.expires > now)
                        .map(|permission| permission.ip)
                        .collect(),
                    channels: allocation
                        .channels
                        .iter()
                        .filter(|channel| channel.expires > now)
                        .map(|channel| (channel.number, channel.peer))
                        .collect(),
                }),
                _ => None,
            })
            .collect();
        live.sort_by_key(|allocation| allocation.client);
        live
    }

    /// Panics unless the relay's bookkeeping agrees with the allocations it
    /// describes and every stored peer is one the policy admits.
    pub fn fuzz_check(&self) {
        assert!(self.allocations.len() <= self.config.max_allocations);
        let mut users: HashMap<&str, usize> = HashMap::new();
        let mut ports = HashSet::new();
        for (_, allocation) in self.allocations.iter() {
            *users.entry(&allocation.username).or_default() += 1;
            assert!(
                ports.insert(allocation.bound_address.port()),
                "two allocations share a relay port"
            );
            assert!(allocation.permissions.len() <= MAX_PEERS);
            assert!(allocation.channels.len() <= MAX_PEERS);
            for (index, channel) in allocation.channels.iter().enumerate() {
                assert!((0x4000..=0x4fff).contains(&channel.number));
                assert!(
                    allocation.channels[..index]
                        .iter()
                        .all(|other| other.number != channel.number && other.peer != channel.peer),
                    "a channel number or peer is bound twice"
                );
            }
            // An address whose answer does not depend on which allocations
            // are live was admitted once and must be admitted still.
            let stored = allocation
                .permissions
                .iter()
                .map(|permission| permission.ip)
                .chain(allocation.channels.iter().map(|channel| channel.peer.ip()));
            for ip in stored {
                assert!(
                    self.config.is_dynamic_peer_policy(ip)
                        || policy::allowed_permission(
                            &self.config,
                            &self.relay_ports,
                            &self.advertised_relay_ports,
                            SocketAddr::new(ip, 0),
                        ),
                    "a stored peer {ip} is outside the policy"
                );
            }
        }
        for (user, count) in &users {
            assert!(*count <= self.config.max_per_user);
            assert_eq!(self.allocations.user_count(user), *count);
        }
        assert_eq!(self.allocations.by_user.len(), users.len());
        assert_eq!(self.relay_ports, ports);
        assert_eq!(
            self.transport.udp_allocations,
            self.allocations
                .iter()
                .filter(|(client, _)| client.is_datagram())
                .count()
        );
    }
}
