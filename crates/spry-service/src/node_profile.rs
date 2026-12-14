//! Live access for keeper-controlled and standalone nodes. The HTTP authority
//! and packet loop share a live username allowlist; no polling file or room
//! key crosses into the packet relay.
use crate::node::ServiceState;
use serde_json::{Value, json};
use spry_access::{Authority, Refused, Result};
use spry_turn::turn::{CredentialAuthorizer, Server};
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
    token: String,
    device: String,
    expires: u64,
}
#[derive(Default)]
struct View {
    lease: Option<Instant>,
    users: HashMap<String, u64>,
    limits: HashMap<(String, String), u64>,
}

struct MetricsSnapshot {
    epoch: String,
    elapsed_millis: u64,
    observed: Instant,
    value: spry_turn::turn::RelayMetrics,
}

pub(crate) struct Policy {
    // Only an external grant desk supplies a pairing and requires a lease.
    desk: Option<String>,
    view: Arc<RwLock<View>>,
    issued: Mutex<HashMap<String, Issued>>,
    healthy: Arc<AtomicBool>,
    pub allocations: AtomicU64,
    pub forwarded_bytes: AtomicU64,
    metrics: Mutex<Option<MetricsSnapshot>>,
}

impl Policy {
    pub fn is_desk(&self) -> bool {
        self.desk.is_some()
    }
    pub fn deadline(
        &self,
        authority: &Authority,
        key: &str,
        body: &Value,
        now: u64,
    ) -> Result<u64> {
        let token = body["grant"]
            .as_str()
            .ok_or(Refused(403, "Call access has expired."))?;
        if !self.is_desk() {
            // A limited mint gives every login a fresh random username.
            return authority
                .credential_deadline(token, key, now)
                .ok_or(Refused(403, "Call access has expired."));
        }
        self.view
            .read()
            .map_err(|_| Refused(503, "Unavailable."))?
            .limits
            .get(&(token.into(), key.into()))
            .copied()
            .filter(|end| *end > now)
            .ok_or(Refused(403, "Call access has expired."))
    }
    pub fn new(desk: Option<String>) -> Self {
        Self {
            desk,
            view: Arc::new(RwLock::new(View::default())),
            issued: Mutex::new(HashMap::new()),
            healthy: Arc::new(AtomicBool::new(true)),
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
    fn private_status(&self, ready: bool) -> Result<Value> {
        let metrics = self
            .metrics
            .lock()
            .map_err(|_| Refused(503, "Unavailable."))?;
        let mut answer = self.status(ready);
        answer["metrics"] = metrics.as_ref().map_or(Value::Null, |snapshot| {
            let value = snapshot.value;
            json!({"v":1,"epoch":snapshot.epoch,"elapsedMillis":snapshot.elapsed_millis,
                "ageMillis":snapshot.observed.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                "udpAllocations":value.udp_allocations,"streamAllocations":value.stream_allocations,
                "streamConnections":value.stream_connections,
                "udpForwardedBytes":value.udp_forwarded_bytes,"streamForwardedBytes":value.stream_forwarded_bytes,
                "forwardedPackets":value.forwarded_packets,"droppedPackets":value.dropped_packets,
                "streamErrors":value.stream_errors,"refusedStreams":value.refused_streams,
                "allocationQuotaRefusals":value.allocation_quota_refusals,
                "userQuotaRefusals":value.user_quota_refusals,"relayBindFailures":value.relay_bind_failures})
        });
        Ok(answer)
    }
    pub fn authorizer(&self) -> CredentialAuthorizer {
        let view = self.view.clone();
        let healthy = self.healthy.clone();
        let needs_lease = self.is_desk();
        Arc::new(move |username| {
            healthy.load(Ordering::Acquire)
                && view.read().is_ok_and(|view| {
                    (!needs_lease || view.lease.is_some_and(|until| until > Instant::now()))
                        && view
                            .users
                            .get(username)
                            .is_some_and(|expires| *expires > crate::now())
                })
        })
    }
    pub fn before(
        &self,
        authority: &Authority,
        key: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<Option<Value>> {
        let Some(pairing) = &self.desk else {
            // The ordinary signed owner and pairing API still authorises
            // each operation. No external desk, lease or metrics endpoints.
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
                    if body.as_object().is_none_or(|body| body.len() != 2)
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
                            self.issued
                                .lock()
                                .map_err(|_| Refused(503, "Unavailable."))?
                                .clear();
                        }
                        view.lease = Some(Instant::now() + Duration::from_secs(LEASE_SECONDS));
                        return Ok(Some(json!({"v":1,"leaseSeconds":LEASE_SECONDS})));
                    }
                    return Ok(Some(self.private_status(authority.config.ready)?));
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
        let mut issued = self.issued.lock().map_err(|_| {
            self.healthy.store(false, Ordering::Release);
            Refused(503, "Unavailable.")
        })?;
        let mut view = self
            .view
            .write()
            .map_err(|_| Refused(503, "Unavailable."))?;
        if self.is_desk() && path == "/v1/grants/devices" {
            let token = body["grant"]
                .as_str()
                .ok_or(Refused(400, "Invalid request."))?;
            if let Some(keys) = body["add"].as_array() {
                for key in keys {
                    let device = key.as_str().ok_or(Refused(400, "Invalid request."))?;
                    let expiration = body["expiration"]
                        .as_u64()
                        .ok_or(Refused(400, "Invalid request."))?;
                    view.limits
                        .insert((token.into(), device.into()), expiration);
                }
            }
        }
        view.limits.retain(|(token, device), end| {
            *end > now && authority.credential_access(token, device, now)
        });
        // A standalone login was capped at its membership deadline at
        // issue. Recheck existing permissions on changes to membership,
        // pairings and grants, never extending the original login.
        let changed = matches!(
            path,
            "/v1/grants/devices"
                | "/v1/grants/remove"
                | "/v1/owner/grants/remove"
                | "/v1/owner/confirm"
                | "/v1/pairings/check-owner"
                | "/v1/pairings/remove"
                | "/v1/pairings/remove-self"
        );
        issued.retain(|_, entry| {
            if entry.expires <= now {
                return false;
            }
            if !self.is_desk() {
                return !changed || authority.credential_access(&entry.token, &entry.device, now);
            }
            let Some(end) = view
                .limits
                .get(&(entry.token.clone(), entry.device.clone()))
            else {
                return false;
            };
            entry.expires = entry.expires.min(*end);
            true
        });
        if path == "/v1/credentials" {
            let username = answer["username"]
                .as_str()
                .ok_or(Refused(503, "Unavailable."))?;
            if issued.len() >= MAX_ISSUED && !issued.contains_key(username) {
                return Err(Refused(429, "Too many active logins."));
            }
            issued.insert(
                username.into(),
                Issued {
                    token: body["grant"]
                        .as_str()
                        .ok_or(Refused(400, "Invalid request."))?
                        .into(),
                    device: key.into(),
                    expires: answer["expiresAt"]
                        .as_u64()
                        .ok_or(Refused(503, "Unavailable."))?,
                },
            );
        }
        view.users = issued
            .iter()
            .map(|(username, entry)| (username.clone(), entry.expires))
            .collect();
        self.healthy.store(true, Ordering::Release);
        Ok(())
    }
}

pub(crate) struct Relay {
    running: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Relay {
    pub fn start(
        mut config: spry_turn::turn::Config,
        state: Arc<ServiceState>,
        policy: Arc<Policy>,
    ) -> std::io::Result<Self> {
        config.credential_authorizer = Some(policy.authorizer());
        // Browsers refresh this lease independently of their five-minute
        // login. A vanished NAT path must not hold a bounded relay port for
        // the remainder of that login while its replacement needs a port.
        if policy.is_desk() {
            config.max_allocation_lifetime = 30;
        }
        // Explicit disposable fixtures only. No public status or per-user
        // metrics. The test parent owns stdout and observes cumulative counts.
        #[cfg(feature = "fixture-counts")]
        let count_requests = !policy.is_desk()
            && std::env::var("SPRY_FIXTURE_COUNTS").as_deref() == Ok("1")
            && std::env::var("SPRY_LOCAL_TEST").as_deref() == Ok("true")
            && matches!(config.listen.ip(), std::net::IpAddr::V4(ip) if crate::fixture_address(ip, true));
        let mut server = Server::bind(config)?;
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
                #[cfg(feature = "fixture-counts")]
                let mut previous = None;
                while active.load(Ordering::Acquire) {
                    #[cfg(feature = "fixture-counts")]
                    if count_requests && previous != Some(server.fixture_counts()) {
                        use std::io::Write;
                        let counts = server.fixture_counts();
                        if writeln!(std::io::stdout().lock(), "spry-fixture-counts {counts:?}")
                            .is_err()
                        {
                            break;
                        }
                        previous = Some(counts);
                    }
                    if server.poll_once(Duration::from_millis(50)).is_err() {
                        break;
                    }
                    policy
                        .allocations
                        .store(server.allocation_count() as u64, Ordering::Relaxed);
                    policy
                        .forwarded_bytes
                        .store(server.stats().forwarded_bytes, Ordering::Relaxed);
                    let Ok(mut snapshot) = policy.metrics.lock() else {
                        break;
                    };
                    if let Some(snapshot) = snapshot.as_mut() {
                        snapshot.elapsed_millis =
                            started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        snapshot.observed = Instant::now();
                        snapshot.value = server.relay_metrics();
                    } else {
                        *snapshot = Some(MetricsSnapshot {
                            epoch: epoch.clone(),
                            elapsed_millis: started.elapsed().as_millis().min(u128::from(u64::MAX))
                                as u64,
                            observed: Instant::now(),
                            value: server.relay_metrics(),
                        });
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
            thread: Some(thread),
        })
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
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
    fn standalone() -> (ServiceState, String, String) {
        let mut config = Config::new(
            "https://relay.example",
            "https://calls.example/j/",
            &key(1),
            b"synthetic-test-secret-not-for-deployment",
            None,
        )
        .unwrap();
        config.ready = true;
        let state = ServiceState::with_live_access(Authority::new(config), None);
        let app = key(2);
        let id = pair(&state, &app);
        (state, id, app)
    }

    fn pair(state: &ServiceState, app: &str) -> String {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let invite = state
            .api(&key(1), "/v1/pairings", &json!({}), crate::now())
            .unwrap();
        let link = invite["url"]
            .as_str()
            .unwrap()
            .split_once("#spry=")
            .unwrap()
            .1;
        let code: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(link).unwrap()).unwrap();
        state
            .api(
                app,
                "/v1/pairings/claim",
                &json!({"code":code["code"]}),
                crate::now(),
            )
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn offer(state: &ServiceState, id: &str, app: &str, n: u8) -> String {
        state
            .api(
                app,
                "/v1/grants",
                &json!({"pairing":id,"scope":format!("{n:02x}").repeat(32)}),
                crate::now(),
            )
            .unwrap()["token"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn login(state: &ServiceState, token: &str, device: &str) -> String {
        state
            .api(
                device,
                "/v1/credentials",
                &json!({"grant":token}),
                crate::now(),
            )
            .unwrap()["username"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn standalone_keeps_pairing_and_owner_checks_without_a_desk_or_public_metrics() {
        let (state, id, app) = standalone();
        assert!(state.supports_owner_check(&state.lock().unwrap()).unwrap());
        assert!(!state.desk_controlled());
        for path in ["/v1/node/lease", "/v1/node/status"] {
            assert!(
                state
                    .api(&app, path, &json!({"v":1,"pairing":id}), crate::now())
                    .is_err()
            );
        }
        let challenge = "ad".repeat(32);
        let answer = state
            .api(
                &app,
                "/v1/pairings/check-owner",
                &json!({"pairing":id, "action":"start","challenge":challenge}),
                crate::now(),
            )
            .unwrap();
        state
            .api(
                &key(1),
                "/v1/owner/confirm",
                &json!({"code":answer["code"]}),
                crate::now(),
            )
            .unwrap();
        let answer = state
            .api(
                &app,
                "/v1/pairings/check-owner",
                &json!({"pairing":id, "action":"check","challenge":challenge}),
                crate::now(),
            )
            .unwrap();
        assert_eq!(answer["confirmed"], true);
    }

    #[test]
    fn owner_confirmation_stops_only_the_disposable_login() {
        let (state, id, app) = standalone();
        let now = crate::now();
        let allow = state.node_policy.as_ref().unwrap().authorizer();
        let device = key(3);
        let regular = login(&state, &offer(&state, &id, &app, 1), &device);
        let path = "/v1/pairings/check-owner";
        let owner = "/v1/owner/confirm";
        let begin = |n: u8| {
            state.api(&app, path,
            &json!({"pairing":id, "action":"start-probe","challenge":format!("{n:02x}").repeat(32)}), now).unwrap()
        };
        let original = begin(1);
        let first = login(&state, original["grant"].as_str().unwrap(), &device);
        assert!(allow(&first));
        let test = begin(2);
        assert!(!allow(&first));
        assert!(
            state
                .api(&key(1), owner, &json!({"code":original["code"]}), now)
                .is_err()
        );
        let grant = json!({"grant":test["grant"]});
        let get = |k: &str, t| state.api(k, "/v1/credentials", &grant, t);
        let initial = get(&device, now).unwrap();
        let issued = initial["username"].as_str().unwrap();
        assert_eq!(initial["expiresAt"], now + 115);
        assert_eq!(initial["expiresAt"], test["expiresAt"]);
        assert_eq!(initial["accessExpiresAt"], test["expiresAt"]);
        assert_eq!(get(&key(5), now).unwrap_err().0, 403);
        let repeated = get(&device, now + 1).unwrap();
        assert_eq!(repeated["expiresAt"], initial["expiresAt"]);
        let confirm = json!({"code":test["code"]});
        assert_eq!(
            state.api(&app, owner, &confirm, now + 2).unwrap_err().0,
            403
        );
        assert!(allow(issued) && allow(&regular));
        state.api(&key(1), owner, &confirm, now + 2).unwrap();
        assert!(!allow(issued) && !allow(repeated["username"].as_str().unwrap()));
        assert!(allow(&regular));
        assert_eq!(get(&device, now + 3).unwrap_err().0, 403);
        assert!(state.api(&key(1), owner, &confirm, now + 3).is_err());
        let check = json!({"pairing":id, "action":"check","challenge":test["challenge"]});
        let status = state.api(&app, path, &check, now + 3).unwrap();
        assert_eq!(status["confirmed"], true);
        assert_eq!(status.as_object().unwrap().len(), 4);
        assert!(state.api(&app, path, &check, now + 3).is_err());
    }

    #[test]
    fn owner_test_is_memory_only_and_requires_live_access() {
        let (mut state, id, app) = standalone();
        let now = crate::now();
        let path = "/v1/pairings/check-owner";
        let start = json!({"pairing":id, "action":"start-probe","challenge":"ca".repeat(32)});
        let test = state.api(&app, path, &start, now).unwrap();
        let temp =
            std::env::temp_dir().join(format!("spry-owner-{}-{}.json", std::process::id(), now));
        state.lock().unwrap().config.state_file = Some(temp.clone());
        let regular = offer(&state, &id, &app, 2);
        let saved = std::fs::read_to_string(&temp).unwrap();
        let restored = state.lock().unwrap().restore();
        std::fs::remove_file(temp).unwrap();
        restored.unwrap();
        let snapshot: Value = serde_json::from_str(&saved).unwrap();
        assert_eq!(snapshot["grants"].as_array().unwrap().len(), 1);
        assert_eq!(snapshot["grants"][0]["scope"], "02".repeat(32));
        assert!(!saved.contains(&regular));
        assert!(!saved.contains(test["grant"].as_str().unwrap()));
        let grant = json!({"grant":test["grant"]});
        assert!(
            state
                .api(&key(3), "/v1/credentials", &grant, now + 115)
                .is_err()
        );
        state.node_policy = None;
        assert_eq!(state.api(&app, path, &start, now + 121).unwrap_err().0, 409);
    }

    #[test]
    fn standalone_owner_and_app_can_revoke_only_the_selected_grant_or_pairing() {
        for owner in [false, true] {
            let (state, id, app) = standalone();
            let other = key(4);
            let second_id = pair(&state, &other);
            let a = offer(&state, &id, &app, 1);
            let b = offer(&state, &id, &app, 2);
            let c = offer(&state, &second_id, &other, 1);
            let device = key(3);
            let first = login(&state, &a, &device);
            let repeated = login(&state, &a, &device);
            assert_ne!(first, repeated);
            let same_pair = login(&state, &b, &device);
            let separate = login(&state, &c, &device);
            let allow = state.node_policy.as_ref().unwrap().authorizer();
            assert!(allow(&first) && allow(&repeated) && allow(&same_pair) && allow(&separate));
            assert!(!allow("unissued"));
            assert_eq!(
                state
                    .api(
                        &other,
                        "/v1/grants/remove",
                        &json!({"pairing":second_id,"grant":a}),
                        crate::now()
                    )
                    .unwrap_err()
                    .0,
                403
            );
            assert!(allow(&first));
            if owner {
                state
                    .api(
                        &key(1),
                        "/v1/owner/grants/remove",
                        &json!({"id":spry_access::hash(&a)}),
                        crate::now(),
                    )
                    .unwrap();
            } else {
                state
                    .api(
                        &app,
                        "/v1/grants/remove",
                        &json!({"pairing":id,"grant":a}),
                        crate::now(),
                    )
                    .unwrap();
            }
            assert!(!allow(&first) && !allow(&repeated));
            assert!(allow(&same_pair) && allow(&separate));
            assert_eq!(
                state
                    .api(
                        &device,
                        "/v1/credentials",
                        &json!({"grant":a}),
                        crate::now()
                    )
                    .unwrap_err()
                    .0,
                403
            );
            let replaced = offer(&state, &id, &app, 1);
            assert_ne!(replaced, a);
            assert!(allow(&login(&state, &replaced, &device)));
            assert!(!allow(&first));
            if owner {
                state
                    .api(
                        &key(1),
                        "/v1/pairings/remove",
                        &json!({"id":id}),
                        crate::now(),
                    )
                    .unwrap();
            } else {
                state
                    .api(
                        &app,
                        "/v1/pairings/remove-self",
                        &json!({"id":id}),
                        crate::now(),
                    )
                    .unwrap();
            }
            assert!(!allow(&same_pair) && allow(&separate));
            assert!(!standalone().0.node_policy.as_ref().unwrap().authorizer()(
                &separate
            ));
        }
    }

    #[test]
    fn standalone_cuts_off_removed_devices_and_caps_a_vouched_login() {
        let (state, id, app) = standalone();
        let a = offer(&state, &id, &app, 1);
        let device = key(3);
        let guest = key(4);
        let allow = state.node_policy.as_ref().unwrap().authorizer();
        let cached = login(&state, &a, &guest);
        let now = crate::now();
        state.api(&app,"/v1/grants/devices",&json!({"v":1,"pairing":id,"grant":a,"revision":1,"add":[device],"remove":[],"seal":true}),now).unwrap();
        assert!(!allow(&cached));
        let original = login(&state, &a, &device);
        state
            .api(
                &device,
                "/v1/grants/vouch",
                &json!({"v":1,"grant":a,"add":[guest]}),
                now,
            )
            .unwrap();
        let temporary = login(&state, &a, &guest);
        assert!(allow(&temporary) && !allow(&cached));
        state.api(&app,"/v1/grants/devices",&json!({"v":1,"pairing":id,"grant":a,"revision":2,"add":[],"remove":[device],"seal":true}),now).unwrap();
        assert!(!allow(&original) && allow(&temporary));
        let end = now + 86400;
        let result = state
            .api(&guest, "/v1/credentials", &json!({"grant":a}), end - 5)
            .unwrap();
        assert_eq!(result["expiresAt"], end);
        assert!(!allow(&temporary));
        assert_eq!(
            state
                .api(&guest, "/v1/credentials", &json!({"grant":a}), end)
                .unwrap_err()
                .0,
            403
        );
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
                ..Default::default()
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
