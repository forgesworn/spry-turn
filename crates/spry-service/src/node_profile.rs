//! Live access for keeper-controlled and supervised nodes. Only the issued
//! username crosses into the packet relay. Room and device state stays here.
use crate::node::ServiceState;
use serde_json::{Value, json};
use spry_access::{Authority, Refused, Result};
use spry_turn::turn::{CredentialAuthorizer, Server, WakeHandle};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const MAX_ISSUED: usize = 16_384;
pub(crate) const LEASE_SECONDS: u64 = 15;
struct Issued {
    scope: (String, String),
    expires: u64,
}
#[derive(Default)]
struct View {
    lease: Option<Instant>,
    prune_at: u64,
    users: HashMap<String, Issued>,
    limits: HashMap<(String, String), u64>,
}

struct MetricsSnapshot {
    epoch: String,
    elapsed_millis: u64,
    observed: Instant,
    value: spry_turn::turn::RelayMetrics,
}

pub(crate) struct Policy {
    // Only the keeper profile requires a signed desk lease and deadlines.
    pairing: Option<String>,
    view: Arc<RwLock<View>>,
    changed: Arc<AtomicBool>,
    waker: Mutex<Option<WakeHandle>>,
    pub allocations: AtomicU64,
    pub forwarded_bytes: AtomicU64,
    metrics: Mutex<Option<MetricsSnapshot>>,
}

impl Policy {
    pub fn keeper(&self) -> bool {
        self.pairing.is_some()
    }

    pub fn deadline(&self, key: &str, body: &Value, now: u64) -> Result<u64> {
        if !self.keeper() {
            // No extra desk deadline. Live issuance still uses a fresh login
            // so re-registering a device cannot revive its previous logins.
            return Ok(u64::MAX);
        }
        let token = body["grant"]
            .as_str()
            .ok_or(Refused(403, "Call access has expired."))?;
        self.view
            .read()
            .map_err(|_| Refused(503, "Unavailable."))?
            .limits
            .get(&(token.into(), key.into()))
            .copied()
            .filter(|end| *end > now)
            .ok_or(Refused(403, "Call access has expired."))
    }
    pub fn new(pairing: Option<String>) -> Self {
        Self {
            pairing,
            view: Arc::new(RwLock::new(View::default())),
            changed: Arc::new(AtomicBool::new(false)),
            waker: Mutex::new(None),
            allocations: AtomicU64::new(0),
            forwarded_bytes: AtomicU64::new(0),
            metrics: Mutex::new(None),
        }
    }
    fn live(&self) -> bool {
        self.view
            .read()
            .is_ok_and(|view| view.lease.is_some_and(|until| until > Instant::now()))
    }
    pub fn status(&self, ready: bool) -> Value {
        json!({"v":1,"ready":ready,"leaseActive":self.live(),
            "allocations":self.allocations.load(Ordering::Relaxed),
            "forwardedBytes":self.forwarded_bytes.load(Ordering::Relaxed)})
    }
    fn private_status(&self, ready: bool, extended: bool) -> Result<Value> {
        let metrics = self
            .metrics
            .lock()
            .map_err(|_| Refused(503, "Unavailable."))?;
        let mut answer = self.status(ready);
        answer["metrics"] = metrics.as_ref().map_or(Value::Null, |snapshot| {
            let value = snapshot.value;
            let mut sample = json!({"v":1,"epoch":snapshot.epoch,"elapsedMillis":snapshot.elapsed_millis,
                "ageMillis":snapshot.observed.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                "udpAllocations":value.udp_allocations,"streamAllocations":value.stream_allocations,
                "streamConnections":value.stream_connections,
                "udpForwardedBytes":value.udp_forwarded_bytes,"streamForwardedBytes":value.stream_forwarded_bytes,
                "forwardedPackets":value.forwarded_packets,"droppedPackets":value.dropped_packets,
                "streamErrors":value.stream_errors,"refusedStreams":value.refused_streams,
                "allocationQuotaRefusals":value.allocation_quota_refusals,
                "userQuotaRefusals":value.user_quota_refusals,"relayBindFailures":value.relay_bind_failures});
            if extended {
                sample["v"] = json!(2);
                sample["verifiedRequestRefusals"] = json!(value.verified_request_refusals);
                sample["unverifiedRequestRefusals"] = json!(value.unverified_request_refusals);
            }
            sample
        });
        Ok(answer)
    }
    pub fn authorizer(&self) -> CredentialAuthorizer {
        let view = self.view.clone();
        let keeper = self.keeper();
        Arc::new(move |username| {
            view.read().is_ok_and(|view| {
                (!keeper || view.lease.is_some_and(|until| until > Instant::now()))
                    && view
                        .users
                        .get(username)
                        .is_some_and(|entry| entry.expires > crate::now())
            })
        })
    }

    fn notify_change(&self) {
        self.changed.store(true, Ordering::Release);
        if let Ok(slot) = self.waker.lock() {
            if let Some(waker) = slot.as_ref() {
                let _ = waker.wake();
            }
        }
    }

    pub fn bind(&self, mut config: spry_turn::turn::Config) -> std::io::Result<Server> {
        config.credential_authorizer = Some(self.authorizer());
        let mut server = Server::bind(config)?;
        if self.keeper() {
            server.disable_standalone_binding();
        }
        server.watch_policy_changes(self.changed.clone());
        if let Ok(mut slot) = self.waker.lock() {
            *slot = Some(server.waker());
        }
        Ok(server)
    }

    pub fn before(
        &self,
        authority: &Authority,
        key: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<Option<Value>> {
        let Some(pairing) = &self.pairing else {
            // The supervised handler has its own sealed-grant allowlist.
            return Ok(None);
        };
        match path {
            "/v1/credentials" => {
                if !self.live() {
                    return Err(Refused(503, "The room's node is reconnecting."));
                }
                Ok(None)
            }
            "/v1/grants" | "/v1/grants/devices" | "/v1/grants/remove" | "/v1/node/lease"
            | "/v1/node/status" => {
                if !authority.pairing_authorises(pairing, key)
                    || body.get("pairing").and_then(Value::as_str) != Some(pairing.as_str())
                {
                    return Err(Refused(403, "Approval required."));
                }
                if path == "/v1/grants/devices" {
                    let adds = body["add"].as_array().is_some_and(|keys| !keys.is_empty());
                    if (adds || body.get("expiration").is_some())
                        && body["expiration"]
                            .as_u64()
                            .is_none_or(|end| end <= now || end > now.saturating_add(90 * 86400))
                    {
                        return Err(Refused(
                            400,
                            "A node registration needs its signed grant expiration.",
                        ));
                    }
                }
                if path == "/v1/node/lease" || path == "/v1/node/status" {
                    let extended = path == "/v1/node/status"
                        && body.get("metricsVersion").and_then(Value::as_u64) == Some(2);
                    if body
                        .as_object()
                        .is_none_or(|body| body.len() != 2 + usize::from(extended))
                        || body.get("v") != Some(&json!(1))
                    {
                        return Err(Refused(400, "Invalid request."));
                    }
                    if path == "/v1/node/lease" {
                        let mut view = self
                            .view
                            .write()
                            .map_err(|_| Refused(503, "Unavailable."))?;
                        // A restarted desk must reconcile before its first lease.
                        // An old elapsed lease never brings old usernames back.
                        if view.lease.is_none_or(|until| until <= Instant::now()) {
                            view.users.clear();
                            self.notify_change();
                        }
                        view.lease = Some(Instant::now() + Duration::from_secs(LEASE_SECONDS));
                        return Ok(Some(json!({"v":1,"leaseSeconds":LEASE_SECONDS})));
                    }
                    return Ok(Some(self.private_status(authority.config.ready, extended)?));
                }
                Ok(None)
            }
            _ => Err(Refused(403, "This node is controlled by its keeper.")),
        }
    }
    pub fn synchronise(
        &self,
        authority: &Authority,
        key: &str,
        path: &str,
        body: &Value,
        answer: &Value,
        now: u64,
    ) -> Result<()> {
        if !matches!(
            path,
            "/v1/credentials" | "/v1/grants/remove" | "/v1/grants/devices"
        ) {
            return Ok(());
        }
        let token = body["grant"]
            .as_str()
            .ok_or(Refused(400, "Invalid request."))?;
        let mut view = self
            .view
            .write()
            .map_err(|_| Refused(503, "Unavailable."))?;
        if path == "/v1/credentials" {
            let username = answer["username"]
                .as_str()
                .ok_or(Refused(503, "Unavailable."))?;
            let expires = answer["expiresAt"]
                .as_u64()
                .ok_or(Refused(503, "Unavailable."))?;
            // Check expiry on every use. Reclaim dead entries periodically
            // and at capacity without rebuilding the whole map on each mint.
            if now >= view.prune_at || view.users.len() >= MAX_ISSUED {
                view.users.retain(|_, entry| entry.expires > now);
                view.prune_at = now.saturating_add(60);
                if view.users.len() >= MAX_ISSUED {
                    return Err(Refused(429, "Too many active logins."));
                }
            }
            view.users.insert(
                username.into(),
                Issued {
                    scope: (token.into(), key.into()),
                    expires,
                },
            );
            return Ok(());
        }
        if path == "/v1/grants/remove" {
            // The authority already accepted the removal. Invalidate every
            // login in that room, including repeated mints for the same key.
            view.limits.retain(|(grant, _), _| grant != token);
            view.users
                .retain(|_, entry| entry.scope.0 != token && entry.expires > now);
            self.notify_change();
            return Ok(());
        }
        if !self.keeper() {
            // Supervised grants are always sealed. Registration cannot evict
            // a device with a live login, and expiry was capped at issuance.
            // Use the authority's accepted removal list. A mapping change
            // can temporarily pause issuance without withdrawing other keys.
            if let Some(removed) = body["remove"].as_array().filter(|keys| !keys.is_empty()) {
                view.users.retain(|_, entry| {
                    entry.expires > now
                        && (entry.scope.0 != token
                            || !removed
                                .iter()
                                .any(|key| key.as_str() == Some(&entry.scope.1)))
                });
                self.notify_change();
            }
            return Ok(());
        }
        if let Some(keys) = body["add"].as_array().filter(|keys| !keys.is_empty()) {
            let end = body["expiration"]
                .as_u64()
                .ok_or(Refused(400, "Invalid request."))?;
            for device in keys {
                let device = device.as_str().ok_or(Refused(400, "Invalid request."))?;
                view.limits.insert((token.into(), device.into()), end);
            }
        }
        view.limits.retain(|(grant, device), end| {
            *end > now && authority.credential_access(grant, device, now)
        });
        let View { users, limits, .. } = &mut *view;
        users.retain(|_, entry| {
            let Some(end) = limits.get(&entry.scope) else {
                return false;
            };
            entry.expires = entry.expires.min(*end);
            entry.expires > now
        });
        self.notify_change();
        Ok(())
    }
}

pub(crate) struct Relay {
    running: Arc<AtomicBool>,
    waker: WakeHandle,
    thread: Option<thread::JoinHandle<()>>,
}
impl Relay {
    pub fn start(
        mut config: spry_turn::turn::Config,
        state: Arc<ServiceState>,
        policy: Arc<Policy>,
    ) -> std::io::Result<Self> {
        // Browsers refresh this lease independently of their five-minute
        // login. A vanished NAT path must not hold a bounded relay port for
        // the remainder of that login while its replacement needs a port.
        config.max_allocation_lifetime = 30;
        let mut server = policy.bind(config)?;
        let waker = server.waker();
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|_| std::io::Error::other("OS randomness unavailable"))?;
        let epoch = spry_access::hash(random);
        let started = Instant::now();
        state
            .lock()
            .map_err(|_| std::io::Error::other("Authority unavailable"))?
            .config
            .ready = true;
        let failed = state.clone();
        let running = Arc::new(AtomicBool::new(true));
        let active = running.clone();
        let thread = thread::Builder::new()
            .name("spry-node-turn".into())
            .spawn(move || {
                let publish_metrics = |server: &Server, now: Instant| -> bool {
                    let Ok(mut snapshot) = policy.metrics.lock() else {
                        return false;
                    };
                    let elapsed = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                    if let Some(snapshot) = snapshot.as_mut() {
                        snapshot.elapsed_millis = elapsed;
                        snapshot.observed = now;
                        snapshot.value = server.relay_metrics();
                    } else {
                        *snapshot = Some(MetricsSnapshot {
                            epoch: epoch.clone(),
                            elapsed_millis: elapsed,
                            observed: now,
                            value: server.relay_metrics(),
                        });
                    }
                    true
                };
                if !publish_metrics(&server, Instant::now()) {
                    return;
                }
                let mut last_metrics = Instant::now();
                let mut last_allocations = 0usize;
                while active.load(Ordering::Acquire) {
                    if server.poll_once(Duration::from_secs(5)).is_err() {
                        break;
                    }
                    let count = server.allocation_count();
                    policy.allocations.store(count as u64, Ordering::Relaxed);
                    policy
                        .forwarded_bytes
                        .store(server.stats().forwarded_bytes, Ordering::Relaxed);
                    let now = Instant::now();
                    if count != last_allocations
                        || now.saturating_duration_since(last_metrics) >= Duration::from_millis(50)
                    {
                        if !publish_metrics(&server, now) {
                            break;
                        }
                        last_metrics = now;
                        last_allocations = count;
                    }
                }
                if let Ok(mut authority) = state.lock() {
                    authority.config.ready = false;
                }
            })
            .inspect_err(|_| {
                if let Ok(mut authority) = failed.lock() {
                    authority.config.ready = false;
                }
            })?;
        Ok(Self {
            running,
            waker,
            thread: Some(thread),
        })
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        let _ = self.waker.wake();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spry_access::{Config, Seal};
    use spry_link::identity::Identity;

    fn key(seed: u8) -> String {
        Identity::derive(&[seed; 32]).unwrap().public_key()
    }
    fn fixture() -> (ServiceState, String, String) {
        let keeper = key(1);
        let mut config = Config::new(
            "https://relay.example",
            "https://calls.example/j/",
            &keeper,
            b"synthetic-test-secret-not-for-deployment",
            None,
        )
        .unwrap();
        config.ready = true;
        config.seal = Seal::Required;
        let mut authority = Authority::new(config);
        authority.set_vouching(false);
        let pairing = authority.trust_pairing(&keeper, crate::now()).unwrap();
        (
            ServiceState::node(authority, pairing.clone()),
            pairing,
            keeper,
        )
    }
    fn grant(state: &ServiceState, pairing: &str, keeper: &str, scope: u8, device: &str) -> String {
        let offer = state
            .api(
                keeper,
                "/v1/grants",
                &json!({"pairing":pairing,"scope":format!("{scope:02x}").repeat(32)}),
                crate::now(),
            )
            .unwrap();
        let token = offer["token"].as_str().unwrap().to_owned();
        state.api(keeper, "/v1/grants/devices", &json!({"v":1,"pairing":pairing,"grant":token,"revision":1,"add":[device],"remove":[],"seal":true,"expiration":crate::now()+3600}), crate::now()).unwrap();
        token
    }
    fn lease(state: &ServiceState, pairing: &str, keeper: &str) {
        state
            .api(
                keeper,
                "/v1/node/lease",
                &json!({"v":1,"pairing":pairing}),
                crate::now(),
            )
            .unwrap();
    }

    #[test]
    fn private_relay_advertises_short_refreshable_leases_without_shortening_the_login() {
        use spry_turn::{auth, wire::*};
        let (state, pairing, keeper) = fixture();
        let device = key(2);
        let token = grant(&state, &pairing, &keeper, 1, &device);
        lease(&state, &pairing, &keeper);
        let login = state
            .api(
                &device,
                "/v1/credentials",
                &json!({"grant":token}),
                crate::now(),
            )
            .unwrap();
        assert!((290..=300).contains(&(login["expiresAt"].as_u64().unwrap() - crate::now())));
        let state = Arc::new(state);
        let mut config =
            spry_turn::turn::Config::local(b"synthetic-test-secret-not-for-deployment".to_vec());
        let mut bound = None;
        for attempt in 0..8 {
            // Windows offers ports in sequence and reserves blocks of them per
            // protocol, so take the offer from each protocol in turn.
            config.listen = if attempt % 2 == 0 {
                std::net::UdpSocket::bind("127.0.0.1:0")
                    .and_then(|socket| socket.local_addr())
                    .unwrap()
            } else {
                std::net::TcpListener::bind("127.0.0.1:0")
                    .and_then(|socket| socket.local_addr())
                    .unwrap()
            };
            match Relay::start(
                config.clone(),
                state.clone(),
                state.node_policy.as_ref().unwrap().clone(),
            ) {
                Ok(relay) => {
                    bound = Some(relay);
                    break;
                }
                // Windows reports an excluded TCP port as a permission error.
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    continue;
                }
                Err(error) => panic!("private relay: {error}"),
            }
        }
        let _relay = bound.expect("private relay listeners");
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let exchange = |request: &[u8]| {
            client.send_to(request, config.listen).unwrap();
            let mut bytes = vec![0; 2048];
            let len = client.recv(&mut bytes).unwrap();
            bytes.truncate(len);
            bytes
        };
        let mut challenge = Builder::new(ALLOCATE, 0, [1; 12]);
        challenge.attr(TRANSPORT, &[17, 0, 0, 0]);
        let bytes = exchange(&challenge.finish(None));
        let challenge = Message::parse(&bytes).unwrap();
        assert_eq!(challenge.class, 3);
        let nonce = challenge.attr(NONCE).unwrap();
        let realm = challenge.attr(REALM).unwrap();
        let username = login["username"].as_str().unwrap();
        let key = auth::key(
            username,
            std::str::from_utf8(realm).unwrap(),
            login["credential"].as_str().unwrap(),
        );
        for (method, lifetime) in [(ALLOCATE, 600), (REFRESH, 600), (REFRESH, 0)] {
            let mut request = Builder::new(method, 0, [2; 12]);
            request.attr(USERNAME, username.as_bytes());
            request.attr(REALM, realm);
            request.attr(NONCE, nonce);
            request.attr(TRANSPORT, &[17, 0, 0, 0]);
            request.number(LIFETIME, lifetime);
            let bytes = exchange(&request.finish(Some(&key)));
            let answer = Message::parse(&bytes).unwrap();
            assert_eq!((answer.method, answer.class), (method, 2));
            assert!(answer.verify(&key));
            assert_eq!(
                answer.number(LIFETIME),
                Some(if lifetime == 0 { 0 } else { 30 })
            );
        }
    }

    #[test]
    fn supervised_device_removal_invalidates_all_logins_even_after_immediate_readmission() {
        let (mut state, pairing, keeper) = fixture();
        let policy = Arc::new(Policy::new(None));
        state.node_policy = Some(policy.clone());
        state.lock().unwrap().set_vouching(true);
        let now = crate::now();
        let device = key(2);
        let guest = key(3);
        let grant = state
            .api(
                &keeper,
                "/v1/grants",
                &json!({"pairing":pairing,"scope":"02".repeat(32)}),
                now,
            )
            .unwrap();
        let token = &grant["token"];
        let edit = |signer: &str, revision: u64, add: &[&str], remove: &[&str]| {
            state.api(signer, "/v1/grants/devices",
                &json!({"v":1,"pairing":pairing,"grant":token,"revision":revision,"add":add,"remove":remove}), now)
        };
        let other = key(4);
        edit(&keeper, 1, &[&device, &other], &[]).unwrap();
        let mint = |key: &str, t| {
            state
                .api(key, "/v1/credentials", &json!({"grant":token}), t)
                .unwrap()
        };
        let allow = policy.authorizer();
        let first = mint(&device, now);
        let second = mint(&device, now);
        let survivor = mint(&other, now);
        let first = first["username"].as_str().unwrap();
        let second = second["username"].as_str().unwrap();
        assert_ne!(first, second);
        assert_eq!(edit(&guest, 2, &[], &[&device]).unwrap_err().0, 403);
        assert!(allow(first) && allow(second));
        state.lock().unwrap().config.ready = false;
        edit(&keeper, 2, &[], &[&device]).unwrap();
        state.lock().unwrap().config.ready = true;
        assert!(!allow(first) && !allow(second));
        assert!(allow(survivor["username"].as_str().unwrap()));
        edit(&keeper, 3, &[&device], &[]).unwrap();
        let new = mint(&device, now);
        assert!(allow(new["username"].as_str().unwrap()));
        assert!(!allow(first) && !allow(second));

        state
            .api(
                &device,
                "/v1/grants/vouch",
                &json!({"v":1,"grant":token,"add":[guest]}),
                now,
            )
            .unwrap();
        let end = now + spry_access::VOUCH_TTL;
        let last = mint(&guest, end - 1);
        assert_eq!(last["expiresAt"], end);
        assert_eq!(last["accessExpiresAt"], end);
        assert_eq!(
            state
                .api(&guest, "/v1/credentials", &json!({"grant":token}), end)
                .unwrap_err()
                .0,
            403
        );
    }

    #[test]
    fn full_live_table_reclaims_only_expired_entries() {
        let (mut state, pairing, keeper) = fixture();
        let device = key(2);
        let token = grant(&state, &pairing, &keeper, 1, &device);
        let policy = Arc::new(Policy::new(None));
        state.node_policy = Some(policy.clone());
        let now = crate::now();
        {
            let mut view = policy.view.write().unwrap();
            view.prune_at = now + 60;
            for i in 0..MAX_ISSUED {
                view.users.insert(
                    i.to_string(),
                    Issued {
                        scope: (token.clone(), device.clone()),
                        expires: if i == 0 { now + 1 } else { now + 300 },
                    },
                );
            }
        }
        let mint = |at| state.api(&device, "/v1/credentials", &json!({"grant":token}), at);
        assert_eq!(mint(now).unwrap_err().0, 429);
        let next = mint(now + 1).unwrap();
        let view = policy.view.read().unwrap();
        assert_eq!(view.users.len(), MAX_ISSUED);
        assert!(!view.users.contains_key("0"));
        assert!(view.users.contains_key("1"));
        assert!(view.users.contains_key(next["username"].as_str().unwrap()));
    }

    #[test]
    fn cached_credentials_are_revoked_per_room_and_unlisted_devices_stay_out() {
        let (state, pairing, keeper) = fixture();
        let device = key(2);
        let first = grant(&state, &pairing, &keeper, 1, &device);
        let second = grant(&state, &pairing, &keeper, 2, &device);
        assert_eq!(
            state
                .api(
                    &device,
                    "/v1/credentials",
                    &json!({"grant":first}),
                    crate::now()
                )
                .unwrap_err()
                .0,
            503
        );
        lease(&state, &pairing, &keeper);
        assert_eq!(
            state
                .api(
                    &key(3),
                    "/v1/credentials",
                    &json!({"grant":first}),
                    crate::now()
                )
                .unwrap_err()
                .0,
            403
        );
        let a = state
            .api(
                &device,
                "/v1/credentials",
                &json!({"grant":first}),
                crate::now(),
            )
            .unwrap();
        let b = state
            .api(
                &device,
                "/v1/credentials",
                &json!({"grant":second}),
                crate::now(),
            )
            .unwrap();
        let allow = state.node_policy.as_ref().unwrap().authorizer();
        assert!(allow(a["username"].as_str().unwrap()));
        assert!(allow(b["username"].as_str().unwrap()));
        state.api(&keeper, "/v1/grants/devices", &json!({"v":1,"pairing":pairing,"grant":first,"revision":2,"add":[],"remove":[device],"seal":true}), crate::now()).unwrap();
        assert!(!allow(a["username"].as_str().unwrap()));
        assert!(allow(b["username"].as_str().unwrap()));
        assert_eq!(
            state
                .api(
                    &device,
                    "/v1/credentials",
                    &json!({"grant":first}),
                    crate::now()
                )
                .unwrap_err()
                .0,
            403
        );
        state
            .api(
                &keeper,
                "/v1/grants/remove",
                &json!({"pairing":pairing,"grant":second}),
                crate::now(),
            )
            .unwrap();
        assert!(!allow(b["username"].as_str().unwrap()));
    }

    #[test]
    fn private_metrics_require_the_pairing_authority_and_do_not_expand_public_status() {
        let (state, pairing, keeper) = fixture();
        let policy = state.node_policy.as_ref().unwrap();
        *policy.metrics.lock().unwrap() = Some(MetricsSnapshot {
            epoch: "fixture-epoch".into(),
            elapsed_millis: 1234,
            observed: Instant::now(),
            value: spry_turn::turn::RelayMetrics {
                udp_allocations: 2,
                stream_allocations: 1,
                stream_connections: 3,
                udp_forwarded_bytes: 120,
                stream_forwarded_bytes: 80,
                forwarded_packets: 4,
                dropped_packets: 5,
                stream_errors: 6,
                refused_streams: 7,
                allocation_quota_refusals: 8,
                user_quota_refusals: 9,
                relay_bind_failures: 10,
                verified_request_refusals: 11,
                unverified_request_refusals: 12,
            },
        });
        let body = json!({"v":1,"pairing":pairing});
        assert_eq!(
            state
                .api(&key(3), "/v1/node/status", &body, crate::now())
                .unwrap_err()
                .0,
            403
        );
        let private = state
            .api(&keeper, "/v1/node/status", &body, crate::now())
            .unwrap();
        assert_eq!(private["metrics"]["udpForwardedBytes"], 120);
        assert_eq!(private["metrics"]["streamAllocations"], 1);
        assert_eq!(private["metrics"]["streamErrors"], 6);
        assert_eq!(private["metrics"]["refusedStreams"], 7);
        assert_eq!(private["metrics"]["allocationQuotaRefusals"], 8);
        assert_eq!(private["metrics"]["userQuotaRefusals"], 9);
        assert_eq!(private["metrics"]["relayBindFailures"], 10);
        assert!(private["metrics"].get("ageMillis").unwrap().is_u64());
        assert!(policy.status(true).get("metrics").is_none());
        assert_eq!(private["metrics"].as_object().unwrap().len(), 16);
        let extended = json!({"v":1,"pairing":pairing,"metricsVersion":2});
        let v2 = state
            .api(&keeper, "/v1/node/status", &extended, crate::now())
            .unwrap();
        assert_eq!(v2["metrics"]["v"], 2);
        assert_eq!(v2["metrics"]["verifiedRequestRefusals"], 11);
        assert_eq!(v2["metrics"]["unverifiedRequestRefusals"], 12);
        assert_eq!(v2["metrics"].as_object().unwrap().len(), 18);
        assert_eq!(
            state
                .api(&key(3), "/v1/node/status", &extended, crate::now())
                .unwrap_err()
                .0,
            403
        );
        assert_eq!(
            state
                .api(&keeper, "/v1/node/lease", &extended, crate::now())
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(
            state
                .api(
                    &keeper,
                    "/v1/node/status",
                    &json!({"v":1,"pairing":pairing,"metricsVersion":3}),
                    crate::now()
                )
                .unwrap_err()
                .0,
            400
        );
        assert!(!private.to_string().contains(&keeper));
        assert!(!private.to_string().contains(&pairing));
    }

    #[test]
    fn node_refuses_vouching_and_new_pairings_and_status_has_only_counts() {
        let (state, pairing, keeper) = fixture();
        for path in [
            "/v1/grants/vouch",
            "/v1/pairings",
            "/v1/pairings/claim",
            "/v1/pairings/remove",
        ] {
            assert_eq!(
                state
                    .api(&keeper, path, &json!({}), crate::now())
                    .unwrap_err()
                    .0,
                403
            );
        }
        for path in ["/v1/node/lease", "/v1/node/status"] {
            assert_eq!(
                state
                    .api(
                        &key(3),
                        path,
                        &json!({"v":1,"pairing":pairing}),
                        crate::now()
                    )
                    .unwrap_err()
                    .0,
                403
            );
        }
        let status = state
            .api(
                &keeper,
                "/v1/node/status",
                &json!({"v":1,"pairing":pairing}),
                crate::now(),
            )
            .unwrap();
        assert_eq!(
            status,
            json!({"v":1,"ready":true,"leaseActive":false,"allocations":0,"forwardedBytes":0,"metrics":null})
        );
    }

    #[test]
    fn a_lapsed_desk_lease_cannot_resurrect_cached_credentials() {
        let (state, pairing, keeper) = fixture();
        let device = key(2);
        let token = grant(&state, &pairing, &keeper, 1, &device);
        lease(&state, &pairing, &keeper);
        let answer = state
            .api(
                &device,
                "/v1/credentials",
                &json!({"grant":token}),
                crate::now(),
            )
            .unwrap();
        let policy = state.node_policy.as_ref().unwrap();
        let allow = policy.authorizer();
        let username = answer["username"].as_str().unwrap();
        assert!(allow(username));
        policy.view.write().unwrap().lease = Some(Instant::now() - Duration::from_secs(1));
        assert!(!allow(username));
        lease(&state, &pairing, &keeper);
        assert!(!allow(username));
        // A reconciliation request must not repopulate the old issuance map.
        state
            .api(
                &keeper,
                "/v1/grants",
                &json!({"pairing":pairing,"scope":"01".repeat(32)}),
                crate::now(),
            )
            .unwrap();
        assert!(!allow(username));
        let fresh = state
            .api(
                &device,
                "/v1/credentials",
                &json!({"grant":token}),
                crate::now(),
            )
            .unwrap();
        assert_ne!(fresh["username"], answer["username"]);
        assert!(!allow(username));
        assert!(allow(fresh["username"].as_str().unwrap()));
    }

    #[test]
    fn credential_lifetime_never_outlives_the_signed_device_grant() {
        let (state, pairing, keeper) = fixture();
        let device = key(2);
        let token = grant(&state, &pairing, &keeper, 1, &device);
        let at = crate::now();
        let expiration = at + 30;
        state.api(&keeper,"/v1/grants/devices",&json!({"v":1,"pairing":pairing,"grant":token,"revision":2,"add":[device],"remove":[],"seal":true,"expiration":expiration}),at).unwrap();
        lease(&state, &pairing, &keeper);
        let answer = state
            .api(&device, "/v1/credentials", &json!({"grant":token}), at)
            .unwrap();
        assert_eq!(answer["expiresAt"], expiration);
        assert_eq!(answer["accessExpiresAt"], expiration);
        assert_eq!(answer["issuedAt"], at);
        assert!(answer["expiresAt"].as_u64().unwrap() - at <= 300);
        assert!(
            answer["username"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{expiration}:"))
        );
        assert_eq!(
            state
                .api(
                    &device,
                    "/v1/credentials",
                    &json!({"grant":token}),
                    expiration
                )
                .unwrap_err()
                .0,
            403
        );
    }
}
