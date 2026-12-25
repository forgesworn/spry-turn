//! Host lifecycle and authority integration for the optional peer adapter.
use crate::{
    mesh::{Mesh, MeshConfig},
    signalling::{ControlHandler, RelayControl, RelayOptions, SignallingRuntime},
};
use serde_json::{Value, json};
use spry_access::{Authority, MAX_BODY, Refusal, Refused, Result, hash};
use spry_link::{
    control::{AcceptedRequest, ControlEndpoint, RelayPolicy},
    identity::{Event, Identity},
    registry::PeerRegistry,
};
use std::{
    env,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
    sync::{Arc, Mutex, OnceLock, RwLock},
    time::Duration,
};

pub(crate) struct ServiceState {
    authority: Mutex<Authority>,
    checks: Mutex<crate::owner_check::Checks>,
    private: RwLock<Option<Arc<PrivateBridge>>>,
    pub(crate) node_policy: Option<Arc<crate::node_profile::Policy>>,
    pub(crate) proxies: crate::proxy::ProxyPolicy,
}
impl ServiceState {
    pub(crate) fn new(authority: Authority) -> Self {
        Self {
            authority: Mutex::new(authority),
            checks: Mutex::default(),
            private: RwLock::new(None),
            node_policy: None,
            proxies: crate::proxy::ProxyPolicy::Loopback,
        }
    }
    pub(crate) fn node(authority: Authority, pairing: String) -> Self {
        Self::live(
            authority,
            Arc::new(crate::node_profile::Policy::new(Some(pairing))),
        )
    }
    pub(crate) fn supervised(
        authority: Authority,
        policy: Arc<crate::node_profile::Policy>,
    ) -> Self {
        Self::live(authority, policy)
    }
    /// A standalone relay whose owner and paired apps end access at once.
    pub(crate) fn standalone(authority: Authority) -> Self {
        Self::live(
            authority,
            Arc::new(crate::node_profile::Policy::for_standalone()),
        )
    }
    fn live(authority: Authority, policy: Arc<crate::node_profile::Policy>) -> Self {
        Self {
            node_policy: Some(policy),
            ..Self::new(authority)
        }
    }
    pub(crate) fn keeper(&self) -> bool {
        self.node_policy
            .as_ref()
            .is_some_and(|policy| policy.keeper())
    }
    /// Whether the owner of this standalone relay can end issued logins.
    pub(crate) fn live_revocation(&self) -> bool {
        self.node_policy
            .as_ref()
            .is_some_and(|policy| policy.standalone())
    }
    /// Serve behind the given proxies instead of the loopback default.
    pub(crate) fn behind(mut self, proxies: crate::proxy::ProxyPolicy) -> Self {
        self.proxies = proxies;
        self
    }
    pub(crate) fn lock(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, Authority>> {
        self.authority.lock()
    }
    pub(crate) fn private(&self) -> Result<Option<Arc<PrivateBridge>>> {
        Ok(self
            .private
            .read()
            .map_err(|_| Refused(503, "Spry is temporarily unavailable."))?
            .clone())
    }
    /// Only a standalone standard relay, with or without live revocation.
    pub(crate) fn supports_owner_check(&self, auth: &Authority) -> Result<bool> {
        Ok((self.node_policy.is_none() || self.live_revocation())
            && auth.config.ready
            && auth.config.audience.is_none()
            && auth.config.transport_endpoint.is_none()
            && self.private()?.is_none())
    }
    pub(crate) fn api(
        &self,
        key: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> std::result::Result<Value, Refusal> {
        if serde_json::to_vec(body)
            .map_err(|_| Refused(400, "Invalid request."))?
            .len()
            > MAX_BODY
        {
            return Err(Refused(413, "Request too large.").into());
        }
        let mut authority = self
            .lock()
            .map_err(|_| Refused(503, "Spry is temporarily unavailable."))?;
        authority.key_rate(key, now)?;
        if let Some(policy) = &self.node_policy {
            if let Some(answer) = policy.before(&authority, key, path, body, now)? {
                return Ok(answer);
            }
        }
        let private = self.private()?;
        if matches!(path, "/v1/pairings/check-owner" | "/v1/owner/confirm") {
            if !self.supports_owner_check(&authority)? {
                return Err(Refused(404, "Not found.").into());
            }
            let answer = self
                .checks
                .lock()
                .map_err(|_| Refused(503, "Owner check unavailable."))?
                .handle(&mut authority, key, path, body, now, self.live_revocation())?;
            // Publish removals to the packet loop before returning success.
            if let Some(policy) = &self.node_policy {
                policy.synchronise(&authority, key, path, body, &answer, now)?;
            }
            return Ok(answer);
        }
        if path == "/v1/owner/stats" {
            if !authority.config.owners.contains(key) {
                return Err(Refused(403, "Node approval required.").into());
            }
            let Some(private) = private else {
                return Ok(json!({"available":false}));
            };
            let stats = private
                .mesh
                .stats()
                .map_err(|_| Refused(503, "Relay statistics are unavailable."))?;
            return Ok(json!({
                "available":true,
                "activeAllocations":stats.active_allocations,
                "allocationLimit":stats.allocation_limit,
                "perDeviceAllocationLimit":stats.per_device_allocation_limit,
                "connectedPeers":stats.connected_peers,
                "forwardedPackets":stats.forwarded_packets,
                "forwardedBytes":stats.forwarded_bytes,
                "droppedPackets":stats.dropped_packets,
                "startedAt":stats.started_at,
            }));
        }
        if path == "/v1/peers" {
            let private = private.ok_or(Refused(404, "Not found."))?;
            let pair = body["pairing"]
                .as_str()
                .ok_or(Refused(400, "Invalid request."))?;
            if !authority.pairing_authorises(pair, key) {
                return Err(Refused(403, "Spry is no longer paired. Pair it again.").into());
            }
            let scope = body["scope"]
                .as_str()
                .ok_or(Refused(400, "Invalid request."))?;
            let device = body["device"]
                .as_str()
                .ok_or(Refused(400, "Invalid request."))?;
            if !opaque(scope) || !opaque(device) {
                return Err(Refused(400, "Invalid request.").into());
            }
            let events: Vec<Event> = serde_json::from_value(body["peers"].clone())
                .map_err(|_| Refused(400, "Invalid peer routes."))?;
            let mut registry = private
                .registry
                .lock()
                .map_err(|_| Refused(503, "Spry is temporarily unavailable."))?;
            let mut next = registry.clone();
            let revision = body["revision"]
                .as_u64()
                .ok_or(Refused(400, "Invalid peer revision."))?;
            next.update_revision(
                &format!("{pair}:{}", hash(format!("{scope}:{device}"))),
                revision,
                &events,
                now,
            )
            .map_err(|_| Refused(403, "Peer routes were refused."))?;
            private
                .mesh
                .set_peers(next.active(now))
                .map_err(|_| Refused(503, "Your node is connecting."))?;
            *registry = next;
            return Ok(json!({"ok":true,"connectedPeers":private.mesh.connected_peers()}));
        }
        let deadline = if path == "/v1/credentials" {
            self.node_policy
                .as_ref()
                .map(|policy| policy.deadline(&authority, key, body, now))
                .transpose()?
        } else {
            None
        };
        let mut request_body = body.clone();
        if self.keeper() && path == "/v1/grants/devices" {
            if let Some(body) = request_body.as_object_mut() {
                body.remove("expiration");
            }
        }
        let mut value = authority.handle_limited(path, key, &request_body, now, deadline)?;
        if let Some(policy) = &self.node_policy {
            policy.synchronise(&authority, key, path, body, &value, now)?;
        }
        if let Some(private) = private {
            if matches!(path, "/v1/pairings/remove" | "/v1/pairings/remove-self") {
                let mut registry = private
                    .registry
                    .lock()
                    .map_err(|_| Refused(503, "Spry is temporarily unavailable."))?;
                registry.retain_scopes(|scope| {
                    scope
                        .split_once(':')
                        .is_some_and(|(pair, _)| authority.has_pairing(pair))
                });
                let _ = private.mesh.set_peers(registry.active(now));
            }
            if matches!(path, "/v1/grants" | "/v1/credentials") {
                value["node"] = serde_json::to_value(
                    private
                        .mesh
                        .card()
                        .map_err(|_| Refused(503, "Your node is connecting."))?,
                )
                .map_err(|_| Refused(503, "Unavailable."))?;
            }
        }
        Ok(value)
    }
    pub(crate) fn clear_private(&self) {
        if let Ok(mut private) = self.private.write() {
            private.take();
        }
        if let Ok(mut authority) = self.lock() {
            authority.config.ready = false;
            authority.config.readiness = "Waiting for your node’s network.";
        }
    }
}
impl ControlHandler for ServiceState {
    fn handle(&self, request: &AcceptedRequest, now: u64) -> (u16, Value) {
        match self.api(&request.key, &request.path, &request.body, now) {
            Ok(body) => (200, body),
            Err(refusal) => refusal_body(refusal),
        }
    }
}
/// A refusal as a control reply: the unchanged `error` text, and `code` when
/// the refusal has one.
pub(crate) fn refusal_body(Refusal(status, message, code): Refusal) -> (u16, Value) {
    let mut body = json!({"error":message});
    if let Some(code) = code {
        body["code"] = json!(code);
    }
    (status, body)
}
fn opaque(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn pairing_endpoint(
    public_key: String,
    saved: Option<&str>,
    requested: Option<&Value>,
    preset: &[String],
    policy: RelayPolicy,
) -> Result<ControlEndpoint> {
    if let Some(requested) = requested {
        let relays = serde_json::from_value(requested.clone())
            .map_err(|_| Refused(400, "Invalid relay settings."))?;
        return ControlEndpoint::new(public_key, relays, policy).map_err(|_| {
            Refused(
                400,
                "Your node needs a selected Nostr relay before pairing.",
            )
        });
    }
    if let Some(endpoint) = saved {
        return ControlEndpoint::parse(endpoint, policy)
            .map_err(|_| Refused(503, "Relay settings are unavailable."));
    }
    ControlEndpoint::new(public_key, preset.to_vec(), policy).map_err(|_| {
        Refused(
            400,
            "Your node needs a selected Nostr relay before pairing.",
        )
    })
}

pub(crate) struct PrivateBridge {
    pub(crate) mesh: Mesh,
    registry: Mutex<PeerRegistry>,
    control: OnceLock<RelayControl>,
    policy: RelayPolicy,
    preset_relays: Vec<String>,
}
impl PrivateBridge {
    pub(crate) fn control_ready(&self) -> bool {
        self.control
            .get()
            .is_some_and(|control| control.active_relays() > 0)
    }
    pub(crate) async fn prepare_pairing(
        &self,
        state: &ServiceState,
        key: &str,
        body: &Value,
    ) -> Result<()> {
        let endpoint = {
            let authority = state
                .lock()
                .map_err(|_| Refused(503, "Spry is temporarily unavailable."))?;
            if !authority.config.owners.contains(key) {
                return Err(Refused(403, "Choose one of this relay’s owner identities."));
            }
            if !authority.config.ready || !self.mesh.healthy() {
                return Err(Refused(503, "Your node is connecting."));
            }
            pairing_endpoint(
                self.mesh.public_key(),
                authority.config.transport_endpoint.as_deref(),
                body.get("relays"),
                &self.preset_relays,
                self.policy,
            )?
        };
        if endpoint.public_key != self.mesh.public_key() {
            return Err(Refused(
                503,
                "The pairing identity has changed. Check your node settings.",
            ));
        }
        let control = self
            .control
            .get()
            .ok_or(Refused(503, "Your node is connecting."))?;
        eprintln!("Spry pairing relays: {}", endpoint.relays.join(", "));
        control.configure(endpoint.clone());
        tokio::time::timeout(Duration::from_secs(15), async {
            while control.active_relays() == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| {
            Refused(
                503,
                "Spry could not reach your selected relays. Try again shortly.",
            )
        })?;
        state
            .lock()
            .map_err(|_| Refused(503, "Spry is temporarily unavailable."))?
            .set_transport_endpoint(
                key,
                endpoint
                    .uri()
                    .map_err(|_| Refused(400, "Invalid relay settings."))?,
            )
    }
}

pub(crate) struct PrivateSettings {
    bind: Option<SocketAddrV6>,
    interface: Option<String>,
    client_ip: Option<Ipv4Addr>,
    client_host: Option<String>,
    port: u16,
    peer_name: Option<String>,
    resolver: Option<crate::resolver::PeerResolver>,
    secret: Vec<u8>,
    options: RelayOptions,
    preset_relays: Vec<String>,
}
impl PrivateSettings {
    pub(crate) fn from_environment(
        secret: &[u8],
    ) -> std::result::Result<Option<Self>, Box<dyn std::error::Error>> {
        let bind = env::var("SPRY_PEER_BIND")
            .ok()
            .filter(|value| !value.is_empty())
            .map(|value| value.parse())
            .transpose()?;
        let interface = env::var("SPRY_PEER_INTERFACE")
            .ok()
            .filter(|value| !value.is_empty());
        if bind.is_none() && interface.is_none() {
            return Ok(None);
        }
        if interface.as_ref().is_some_and(|value| {
            value.len() > 16
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        }) {
            return Err("Invalid peer interface".into());
        }
        let peer_name = env::var("SPRY_PEER_NAME")
            .ok()
            .filter(|name| !name.is_empty());
        let resolver = env::var("SPRY_PEER_RESOLVER")
            .ok()
            .map(
                |server| -> std::result::Result<_, Box<dyn std::error::Error>> {
                    Ok(crate::resolver::PeerResolver::new(
                        server.parse()?,
                        env::var("SPRY_PEER_ZONE")?,
                    )?)
                },
            )
            .transpose()?;
        if peer_name.as_deref().is_some_and(|name| {
            !spry_link::peer::valid_name(name)
                || resolver
                    .as_ref()
                    .is_some_and(|resolver| !resolver.accepts(name))
        }) {
            return Err("Invalid private peer name".into());
        }
        let client_ip = env::var("SPRY_RELAY_IP")
            .ok()
            .map(|value| value.parse())
            .transpose()?;
        let client_host = env::var("SPRY_CLIENT_HOST")
            .ok()
            .filter(|value| !value.is_empty());
        if let Some(host) = &client_host {
            let url = url::Url::parse(&format!("http://{host}"))?;
            if host.len() > 253
                || !url.username().is_empty()
                || url.password().is_some()
                || url.port().is_some()
                || url.path() != "/"
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err("Invalid client host".into());
            }
        }
        let port = env::var("SPRY_TURN_PORT").map_or(Ok(3478), |value| value.parse())?;
        if port < 1024 {
            return Err("Invalid client port".into());
        }
        let options = relay_options_from_environment()?;
        let preset_relays = env::var("SPRY_CONTROL_RELAYS")
            .ok()
            .filter(|value| !value.is_empty())
            .map(|value| serde_json::from_str(&value))
            .transpose()?
            .unwrap_or_default();
        Ok(Some(Self {
            bind,
            interface,
            client_ip,
            client_host,
            port,
            peer_name,
            resolver,
            secret: secret.to_vec(),
            options,
            preset_relays,
        }))
    }
    pub(crate) fn audience(&self) -> Result<String> {
        Identity::derive(&self.secret)
            .map(|identity| identity.public_key())
            .map_err(|_| Refused(503, "Invalid node identity."))
    }
    pub(crate) async fn start(
        &self,
        state: Arc<ServiceState>,
    ) -> Result<Option<SignallingRuntime>> {
        if self.resolver.is_some() && self.peer_name.is_none() {
            return Ok(None);
        }
        let address = self.bind.or_else(|| {
            self.interface
                .as_ref()
                .and_then(|interface| interface_address(interface))
                .map(|ip| SocketAddrV6::new(ip, 3745, 0, 0))
        });
        let Some(address) = address else {
            return Ok(None);
        };
        let Some(ip) = self.client_ip.or_else(client_address) else {
            return Ok(None);
        };
        let mesh = Mesh::start(MeshConfig {
            peer_name: self.peer_name.clone(),
            resolver: self.resolver.clone(),
            client_listen: SocketAddrV4::new(ip, self.port),
            peer_listen: address,
            secret: self.secret.clone(),
        })
        .await
        .map_err(|_| Refused(503, "Your node’s relay could not start."))?;
        let identity = mesh.identity();
        let registry = PeerRegistry::new(mesh.public_key())
            .map_err(|_| Refused(503, "Invalid node identity."))?;
        let private = Arc::new(PrivateBridge {
            mesh,
            registry: Mutex::new(registry),
            control: OnceLock::new(),
            policy: self.options.policy,
            preset_relays: self.preset_relays.clone(),
        });
        let endpoint = {
            let authority = state.lock().map_err(|_| Refused(503, "Unavailable."))?;
            authority
                .config
                .transport_endpoint
                .as_ref()
                .map(|endpoint| ControlEndpoint::parse(endpoint, self.options.policy))
                .transpose()
                .map_err(|_| Refused(503, "Relay settings are unavailable."))?
        };
        if endpoint
            .as_ref()
            .is_some_and(|endpoint| endpoint.public_key != identity.public_key())
        {
            return Err(Refused(503, "The pairing identity has changed."));
        }
        let runtime = SignallingRuntime::start(identity, state.clone(), self.options.clone());
        let _ = private.control.set(runtime.control.clone());
        *state
            .private
            .write()
            .map_err(|_| Refused(503, "Unavailable."))? = Some(private);
        {
            let mut authority = state.lock().map_err(|_| Refused(503, "Unavailable."))?;
            let host = self.client_host.clone().unwrap_or_else(|| ip.to_string());
            authority.config.urls = vec![
                format!("turn:{host}:{}?transport=udp", self.port),
                format!("turn:{host}:{}?transport=tcp", self.port),
            ];
            if env::var("SPRY_TLS_GATE").as_deref() == Ok("true") {
                if let Ok(url) = url::Url::parse(&authority.config.endpoint) {
                    if let Some(host) = url.host_str() {
                        authority
                            .config
                            .urls
                            .push(format!("turns:{host}:5349?transport=tcp"));
                    }
                }
            }
            authority.config.ready = true;
        }
        if let Some(endpoint) = endpoint {
            runtime.control.configure(endpoint);
        }
        Ok(Some(runtime))
    }
}
/// Outbound Nostr relay rules shared by private control and public adverts:
/// certificate validation, the optional SOCKS proxy and public-address checks.
pub(crate) fn relay_options_from_environment()
-> std::result::Result<RelayOptions, Box<dyn std::error::Error>> {
    relay_options(
        env::var("SPRY_LOCAL_TEST").as_deref() == Ok("true"),
        env::var("SPRY_SOCKS_PROXY").ok(),
        env::var("SPRY_CONTROL_CA_FILE").ok(),
    )
}
/// The same rules from values a host supplies, for a node that must not read
/// its process environment (supervised mode inside a host's own process).
pub(crate) fn relay_options(
    local_test: bool,
    socks_proxy: Option<String>,
    control_ca_file: Option<String>,
) -> std::result::Result<RelayOptions, Box<dyn std::error::Error>> {
    let policy = if local_test {
        RelayPolicy::LocalFixture
    } else {
        RelayPolicy::Public
    };
    let socks_proxy = socks_proxy
        .filter(|value| !value.is_empty())
        .map(|value| value.parse())
        .transpose()?;
    let tls = control_ca_file
        .map(
            |path| -> std::result::Result<_, Box<dyn std::error::Error>> {
                use rustls::pki_types::{CertificateDer, pem::PemObject};
                let bytes = std::fs::read(path)?;
                if bytes.len() > 262_144 {
                    return Err("Control CA file is too large".into());
                }
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let mut count = 0;
                for certificate in CertificateDer::pem_slice_iter(&bytes) {
                    roots.add(certificate?)?;
                    count += 1;
                    if count > 16 {
                        return Err("Too many control CA certificates".into());
                    }
                }
                if count == 0 {
                    return Err("No control CA certificate".into());
                }
                let config =
                    rustls::ClientConfig::builder_with_provider(spry_turn::tls::provider())
                        .with_safe_default_protocol_versions()?
                        .with_root_certificates(roots)
                        .with_no_client_auth();
                Ok(Arc::new(config))
            },
        )
        .transpose()?;
    Ok(RelayOptions {
        policy,
        socks_proxy,
        tls,
    })
}
fn interface_address(name: &str) -> Option<Ipv6Addr> {
    let contents = std::fs::read_to_string("/proc/net/if_inet6").ok()?;
    if contents.len() > 65_536 {
        return None;
    }
    contents
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() != 6 || fields[5] != name {
                return None;
            }
            let ip = Ipv6Addr::from(u128::from_str_radix(fields[0], 16).ok()?);
            (ip.octets()[0] & 0xfe == 0xfc).then_some(ip)
        })
        .next()
}
fn client_address() -> Option<Ipv4Addr> {
    let output = std::process::Command::new("ip")
        .args(["-j", "-4", "address", "show", "scope", "global"])
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > 65_536 {
        return None;
    }
    let interfaces: Value = serde_json::from_slice(&output.stdout).ok()?;
    interfaces
        .as_array()?
        .iter()
        .filter_map(|interface| interface["addr_info"].as_array())
        .flatten()
        .filter_map(|info| info["local"].as_str()?.parse::<Ipv4Addr>().ok())
        .find(|ip| {
            !IpAddr::V4(*ip).is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_link_local()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use spry_access::Config;

    #[test]
    fn public_stats_are_owner_only_and_never_fabricated() {
        let owner = "a".repeat(64);
        let config = Config::new(
            "https://relay.example:3744",
            "https://calls.example/j/",
            &owner,
            &[7; 32],
            None,
        )
        .expect("public fixture");
        let state = ServiceState::new(Authority::new(config));
        let stats = state
            .api(&owner, "/v1/owner/stats", &json!({}), 1_800_000_000)
            .expect("owner statistics");
        assert_eq!(stats, json!({"available":false}));
        assert_eq!(
            state
                .api(
                    &"b".repeat(64),
                    "/v1/owner/stats",
                    &json!({}),
                    1_800_000_000,
                )
                .expect_err("non-owner")
                .0,
            403
        );
    }

    #[test]
    fn an_owner_relay_selection_replaces_the_saved_choice_and_survives_later_restarts() {
        let identity = Identity::from_secret(&[9; 32]).unwrap();
        let old = "ws://127.0.0.1:8080/".to_string();
        let new = "ws://127.0.0.1:8081/".to_string();
        let saved = ControlEndpoint::new(
            identity.public_key(),
            vec![old.clone()],
            RelayPolicy::LocalFixture,
        )
        .unwrap()
        .uri()
        .unwrap();
        let requested = json!({"relays":[new]});
        let refreshed = pairing_endpoint(
            identity.public_key(),
            Some(&saved),
            requested.get("relays"),
            &[],
            RelayPolicy::LocalFixture,
        )
        .unwrap();
        assert_eq!(refreshed.relays, vec![new]);
        let restarted = pairing_endpoint(
            identity.public_key(),
            Some(&refreshed.uri().unwrap()),
            None,
            &[],
            RelayPolicy::LocalFixture,
        )
        .unwrap();
        assert_eq!(restarted, refreshed);
    }
}

#[cfg(test)]
mod owner_confirmation {
    use super::*;
    use spry_access::Config;

    const DEVICE: &str = "/v1/pairings/check-owner";
    const OWNER: &str = "/v1/owner/confirm";
    const NOW: u64 = 1_800_000_000;
    fn fixture() -> (ServiceState, String, String, String) {
        let owner = Identity::from_secret(&[4; 32]).unwrap().public_key();
        let key = Identity::from_secret(&[5; 32]).unwrap().public_key();
        let mut config = Config::new(
            "https://relay.example",
            "https://calls.example/j/",
            &owner,
            &[7; 32],
            None,
        )
        .unwrap();
        config.ready = true;
        let mut auth = Authority::new(config);
        let id = auth.trust_pairing(&key, NOW).unwrap();
        (ServiceState::new(auth), owner, key, id)
    }

    #[test]
    fn owner_code_fits_the_client_window_with_a_slightly_slow_clock() {
        let (service, owner, key, id) = fixture();
        let start = json!({"pairing":id,"challenge":"b".repeat(64),"action":"start"});
        let request = service.api(&key, DEVICE, &start, NOW).unwrap();
        let expires = request["expiresAt"].as_u64().unwrap();
        for client_now in [NOW, NOW - 1, NOW - 5] {
            assert!(client_now < expires && expires <= client_now + 120);
        }
        let confirm = json!({"code":request["code"]});
        assert!(service.api(&owner, OWNER, &confirm, expires).is_err());
    }

    #[test]
    fn only_a_separate_owner_can_confirm_once_for_the_requesting_device() {
        let (service, owner, key, id) = fixture();
        let start = json!({"pairing":id,"challenge":"b".repeat(64),"action":"start"});
        let check = json!({"pairing":id,"challenge":"b".repeat(64),"action":"check"});
        let request = service.api(&key, DEVICE, &start, NOW).unwrap();
        assert_eq!(request["challenge"], start["challenge"]);
        assert_eq!(request["expiresAt"], NOW + 115);
        let code = request["code"].as_str().unwrap();
        assert_eq!(code.len(), 8);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
        let answer = json!({"code": code});
        assert_eq!(service.api(&key, OWNER, &answer, NOW).unwrap_err().0, 403);
        assert!(
            service
                .api(&owner, OWNER, &json!({"code":"123 45678"}), NOW)
                .is_err()
        );
        assert_eq!(
            service.api(&key, DEVICE, &check, NOW).unwrap()["confirmed"],
            false
        );
        assert_eq!(
            service.api(&owner, OWNER, &answer, NOW).unwrap(),
            json!({"confirmed":true})
        );
        assert!(service.api(&owner, OWNER, &answer, NOW).is_err());
        assert!(service.api(&owner, DEVICE, &check, NOW).is_err());
        let mut other = check.clone();
        other["challenge"] = json!("a".repeat(64));
        assert!(service.api(&key, DEVICE, &other, NOW).is_err());
        assert_eq!(
            service.api(&key, DEVICE, &check, NOW + 1).unwrap(),
            json!({"v":1,"challenge":start["challenge"],"confirmed":true,"expiresAt":NOW+115})
        );
        assert!(service.api(&key, DEVICE, &check, NOW + 1).is_err());
    }

    #[test]
    fn confirmation_dies_on_restart_replacement_timeout_or_removal() {
        let (service, owner, key, id) = fixture();
        let mut start = json!({"pairing":id,"challenge":"short","action":"start"});
        assert!(service.api(&key, DEVICE, &start, NOW).is_err());
        start["challenge"] = json!("b".repeat(64));
        let code = |t| json!({"code":service.api(&key,DEVICE,&start,t).unwrap()["code"]});
        let first = code(NOW);
        assert!(fixture().0.api(&owner, OWNER, &first, NOW).is_err());
        let second = code(NOW + 1);
        assert!(service.api(&owner, OWNER, &first, NOW + 2).is_err());
        assert!(service.api(&owner, OWNER, &second, NOW + 116).is_err());
        let third = code(NOW + 122);
        service
            .api(
                &key,
                "/v1/pairings/remove-self",
                &json!({"id":id}),
                NOW + 123,
            )
            .unwrap();
        assert!(service.api(&owner, OWNER, &third, NOW + 124).is_err());
    }

    #[test]
    fn approved_checks_expire_and_stay_bound_to_the_pairing() {
        let (service, owner, key, id) = fixture();
        let mut body = json!({"pairing":id,"challenge":"b".repeat(64),"action":"start"});
        let request = service.api(&key, DEVICE, &body, NOW).unwrap();
        service
            .api(&owner, OWNER, &json!({"code":request["code"]}), NOW + 1)
            .unwrap();
        body["action"] = json!("check");
        let other_key = Identity::from_secret(&[6; 32]).unwrap().public_key();
        assert!(service.api(&other_key, DEVICE, &body, NOW + 2).is_err());
        assert!(service.api(&key, DEVICE, &body, NOW + 115).is_err());
    }

    #[test]
    fn refuse_managed_profiles_and_pairings_with_owner_keys() {
        let (service, _, key, id) = fixture();
        let body = json!({"pairing":id,"challenge":"b".repeat(64),"action":"start"});
        service.lock().unwrap().config.owners.insert(key.clone());
        assert!(service.api(&key, DEVICE, &body, NOW).is_err());
        service.lock().unwrap().config.owners.remove(&key);
        let managed = ServiceState::node(service.authority.into_inner().unwrap(), id);
        assert!(managed.api(&key, DEVICE, &body, NOW).is_err());
    }
}
