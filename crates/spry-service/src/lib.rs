#![forbid(unsafe_code)]
pub mod mesh;
mod node;
mod node_profile;
mod owner_check;
pub mod portmap;
mod proxy;
pub mod public;
pub mod resolver;
pub mod signalling;
mod standard;
mod supervised;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use node::{PrivateSettings, ServiceState, refusal_body};
use serde_json::{Value, json};
use spry_access::{Authority, Config, MAX_BODY, PUBLIC_PATH, Refusal, Refused, Seal};
use std::{
    convert::Infallible,
    env,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    process::Stdio,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
/// Supervised standard mode inside a host's own process; see `docs/embedding.md`.
pub use supervised::embedded;
use tokio::{
    net::{TcpListener, UdpSocket},
    process::{Child, Command},
    sync::Semaphore,
    time::timeout,
};

/// Assets supplied by a host adapter. The standalone service has its own UI.
#[derive(Clone, Copy)]
pub struct UiAssets {
    pub index: &'static str,
    pub script: &'static str,
    pub style: &'static str,
    pub signer_provider: Option<&'static str>,
}
impl UiAssets {
    pub const STANDALONE: Self = Self {
        index: include_str!("../public/index.html"),
        script: include_str!("../public/app.mjs"),
        style: include_str!("../public/style.css"),
        signer_provider: None,
    };
}
type State = Arc<ServiceState>;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
fn response(status: u16, kind: &str, bytes: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(bytes.into()));
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    for (name, value) in [
        ("content-type", kind),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-src https:; frame-ancestors https:; base-uri 'none'; form-action 'none'",
        ),
    ] {
        if let Ok(value) = value.parse() {
            response.headers_mut().insert(name, value);
        }
    }
    response
}
fn json_response(status: u16, value: Value) -> Response<Full<Bytes>> {
    response(status, "application/json", value.to_string())
}
/// A public request body is `{"v":1}`; anything near this size is refused.
const PUBLIC_MAX_BODY: usize = 256;
fn json_headers(headers: &hyper::HeaderMap, limit: usize) -> spry_access::Result<()> {
    if headers.get("content-type").and_then(|h| h.to_str().ok()) != Some("application/json")
        || headers.contains_key("content-encoding")
    {
        return Err(Refused(415, "Invalid request."));
    }
    if headers
        .get("content-length")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|n| n > limit as u64)
    {
        return Err(Refused(413, "Request too large."));
    }
    Ok(())
}
async fn read_body(body: Incoming, limit: usize) -> spry_access::Result<Bytes> {
    Ok(
        timeout(Duration::from_secs(5), Limited::new(body, limit).collect())
            .await
            .map_err(|_| Refused(408, "Request timed out."))?
            .map_err(|_| Refused(413, "Request too large."))?
            .to_bytes(),
    )
}
/// The caller as the operator's reverse proxy saw it. By default the service
/// listens only on loopback behind that proxy; with a non-loopback bind the
/// proxies are those named in `SPRY_HTTP_TRUSTED_PROXIES`. The proxy appends
/// the address it saw to `X-Forwarded-For`, so the right-most entry is the
/// proxy's own and earlier, caller-supplied entries are ignored. IPv6
/// callers are grouped by /64, the usual smallest customer allocation.
/// Used only as a hashed, in-memory rate key, by the public limiter and by
/// the limiter every other API request meets before authentication.
fn public_source(headers: &hyper::HeaderMap, peer: IpAddr) -> IpAddr {
    source_key(headers, peer, peer.is_loopback())
}
/// `public_source`, with the decision whether `peer` is a trusted proxy
/// made by the caller. Without trust the header is never read.
fn source_key(headers: &hyper::HeaderMap, peer: IpAddr, trusted: bool) -> IpAddr {
    let forwarded = trusted
        .then(|| headers.get_all("x-forwarded-for").iter().next_back())
        .flatten()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .map(str::trim)
        .and_then(|entry| {
            entry
                .parse::<IpAddr>()
                .ok()
                .or_else(|| entry.parse::<SocketAddr>().ok().map(|address| address.ip()))
        });
    match forwarded.unwrap_or(peer) {
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => IpAddr::V4(ip),
            None => {
                let [a, b, c, d, ..] = ip.segments();
                IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
            }
        },
        ip => ip,
    }
}
/// The rate key for a request, under the service's proxy policy.
fn client_source(state: &State, headers: &hyper::HeaderMap, peer: IpAddr) -> IpAddr {
    match &state.proxies {
        proxy::ProxyPolicy::Loopback => public_source(headers, peer),
        policy => source_key(headers, peer, policy.trusts(peer)),
    }
}
fn public_enabled(state: &State) -> spry_access::Result<bool> {
    Ok(state
        .lock()
        .map_err(|_| Refused(503, "Spry is temporarily unavailable."))?
        .config
        .public)
}
/// Anonymous relay credentials. Reachable only in public mode; accepts any
/// origin, needs no Authorization and keeps the body, type and time limits.
async fn public_dispatch(
    request: Request<Incoming>,
    state: State,
    peer: IpAddr,
) -> spry_access::Result<Response<Full<Bytes>>> {
    if !public_enabled(&state)? {
        return Err(Refused(404, "Not found."));
    }
    if request.method() == "OPTIONS" {
        let mut response = response(204, "text/plain", "");
        for (name, value) in [
            ("access-control-allow-methods", "POST"),
            ("access-control-allow-headers", "Content-Type"),
        ] {
            response.headers_mut().insert(
                name,
                value.parse().map_err(|_| Refused(503, "Unavailable."))?,
            );
        }
        return Ok(response);
    }
    if request.method() != "POST" {
        return Err(Refused(404, "Not found."));
    }
    let source = client_source(&state, request.headers(), peer).to_string();
    state
        .lock()
        .map_err(|_| Refused(503, "Unavailable."))?
        .public_rate(&source, now())?;
    json_headers(request.headers(), PUBLIC_MAX_BODY)?;
    let body = read_body(request.into_body(), PUBLIC_MAX_BODY).await?;
    let body: Value =
        serde_json::from_slice(&body).map_err(|_| Refused(400, "Invalid request."))?;
    let issued = state
        .lock()
        .map_err(|_| Refused(503, "Unavailable."))?
        .public_credentials(&body, now())?;
    Ok(json_response(200, issued))
}
async fn dispatch(
    request: Request<Incoming>,
    state: State,
    peer: IpAddr,
    assets: UiAssets,
) -> std::result::Result<Response<Full<Bytes>>, Refusal> {
    let path = request.uri().path();
    if request.uri().query().is_some() || path.len() > 128 {
        return Err(Refused(404, "Not found.").into());
    }
    if path == PUBLIC_PATH {
        return public_dispatch(request, state, peer)
            .await
            .map_err(Into::into);
    }
    let origin = request
        .headers()
        .get("origin")
        .map(|h| h.to_str().unwrap_or("invalid"));
    if let Some(origin) = origin {
        if !state
            .lock()
            .map_err(|_| Refused(503, "Spry is temporarily unavailable."))?
            .config
            .origins
            .contains(origin)
        {
            return Err(Refused(403, "Request refused.").into());
        }
    }
    if request.method() == "OPTIONS" {
        let mut response = response(204, "text/plain", "");
        response.headers_mut().insert(
            "access-control-allow-methods",
            "POST".parse().map_err(|_| Refused(503, "Unavailable."))?,
        );
        response.headers_mut().insert(
            "access-control-allow-headers",
            "Authorization, Content-Type"
                .parse()
                .map_err(|_| Refused(503, "Unavailable."))?,
        );
        return Ok(response);
    }
    if request.method() == "GET" {
        return Ok(match path {
            "/" => response(200, "text/html; charset=utf-8", assets.index),
            "/app.mjs" => response(200, "text/javascript", assets.script),
            "/style.css" => response(200, "text/css", assets.style),
            "/nostr-provider.js" => response(
                200,
                "text/javascript",
                assets.signer_provider.ok_or(Refused(404, "Not found."))?,
            ),
            "/v1/status" => {
                let authority = state.lock().map_err(|_| Refused(503, "Unavailable."))?;
                if let Some(policy) = state.node_policy.as_ref().filter(|policy| policy.keeper()) {
                    json_response(200, policy.status(authority.config.ready))
                } else {
                    json_response(
                        200,
                        json!({"ready":authority.config.ready,"endpoint":authority.config.endpoint,"audience":authority.config.audience,"paired":authority.has_pairings(),"ownerCheck":state.supports_owner_check(&authority)?,"liveRevocation":state.live_revocation(),"privateRelay":authority.config.audience.is_some(),"controlReady":state.private()?.is_some_and(|private|private.control_ready()),"message":if authority.config.ready { "Ready to pair with KithMoot." } else { authority.config.readiness }}),
                    )
                }
            }
            _ => return Err(Refused(404, "Not found.").into()),
        });
    }
    if request.method() != "POST" || !path.starts_with("/v1/") {
        return Err(Refused(404, "Not found.").into());
    }
    // Keyed by the caller the proxy saw, not the proxy itself, so one
    // caller's flood cannot spend the allowance of owners and paired apps.
    let source = client_source(&state, request.headers(), peer).to_string();
    let refused = state
        .lock()
        .map_err(|_| Refused(503, "Unavailable."))?
        .rate(&source, now())
        .err();
    if let Some(refusal) = refused {
        // An owner or paired app is not kept out by other sources filling
        // the table: a request claiming such a key goes on to be verified.
        let admitted = match request
            .headers()
            .get("authorization")
            .and_then(|h| h.to_str().ok())
        {
            Some(claim) => state
                .lock()
                .map_err(|_| Refused(503, "Unavailable."))?
                .admit_known_key_claim(claim, now())
                .is_ok(),
            None => false,
        };
        if !admitted {
            return Err(refusal.into());
        }
    }
    json_headers(request.headers(), MAX_BODY)?;
    let header = request
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .ok_or(Refused(401, "Approval required."))?
        .to_owned();
    if header.len() > 4096 {
        return Err(Refused(401, "Approval required.").into());
    }
    let path = path.to_owned();
    let body = read_body(request.into_body(), MAX_BODY).await?;
    let key = state
        .lock()
        .map_err(|_| Refused(503, "Unavailable."))?
        .authenticate(&header, &path, &body, now())?;
    let body = serde_json::from_slice(&body).map_err(|_| Refused(400, "Invalid request."))?;
    if path == "/v1/pairings" {
        if let Some(private) = state.private()? {
            private.prepare_pairing(&state, &key, &body).await?;
        }
    }
    Ok(json_response(200, state.api(&key, &path, &body, now())?))
}
/// The HTTP listener's address and proxy policy from `SPRY_HTTP_BIND`,
/// `SPRY_HTTP_PORT` and `SPRY_HTTP_TRUSTED_PROXIES`. Unset, it is loopback
/// port 3744 behind a proxy on the same host.
fn http_settings(
    bind: Option<&str>,
    port: Option<&str>,
    trusted: Option<&str>,
) -> std::result::Result<(SocketAddr, proxy::ProxyPolicy), Box<dyn std::error::Error>> {
    let bind: SocketAddr =
        format!("{}:{}", bind.unwrap_or("127.0.0.1"), port.unwrap_or("3744")).parse()?;
    let policy = proxy::ProxyPolicy::configure(bind.ip(), trusted)?;
    Ok((bind, policy))
}
async fn serve(
    request: Request<Incoming>,
    state: State,
    peer: IpAddr,
    assets: UiAssets,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    // Only the public credential path, and only in public mode, is open to
    // every origin. It carries no credentials mode.
    let public = request.uri().path() == PUBLIC_PATH
        && request.uri().query().is_none()
        && public_enabled(&state).unwrap_or(false);
    let origin = request.headers().get("origin").cloned().filter(|origin| {
        state.lock().ok().is_some_and(|a| {
            origin
                .to_str()
                .ok()
                .is_some_and(|s| a.config.origins.contains(s))
        })
    });
    let mut response = match dispatch(request, state, peer, assets).await {
        Ok(response) => response,
        Err(refusal) => {
            let (status, body) = refusal_body(refusal);
            json_response(status, body)
        }
    };
    if public {
        response.headers_mut().insert(
            "access-control-allow-origin",
            hyper::header::HeaderValue::from_static("*"),
        );
    } else if let Some(origin) = origin {
        response
            .headers_mut()
            .insert("access-control-allow-origin", origin);
        response
            .headers_mut()
            .insert("vary", hyper::header::HeaderValue::from_static("Origin"));
    }
    Ok(response)
}
fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 0 && c == 0))
}
// Explicit fixtures may bind a host-only/LAN interface for emulator media.
// Normal installs retain the public-address requirement.
fn fixture_address(address: Ipv4Addr, enabled: bool) -> bool {
    enabled && (address.is_loopback() || address.is_private())
}
fn node_address() -> Option<Ipv4Addr> {
    if let Ok(explicit) = env::var("SPRY_RELAY_IP") {
        return explicit.parse().ok();
    }
    let output = std::process::Command::new("ip")
        .args(["-j", "-4", "address", "show", "scope", "global"])
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > 65_536 {
        return None;
    }
    let interfaces: Value = serde_json::from_slice(&output.stdout).ok()?;
    for interface in interfaces.as_array()? {
        for info in interface.get("addr_info")?.as_array()? {
            if let Some(ip) = info
                .get("local")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
            {
                if public_v4(ip)
                    || env::var("SPRY_PUBLIC_IP")
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .is_some_and(public_v4)
                {
                    return Some(ip);
                }
            }
        }
    }
    None
}
async fn start_relay(state: &State, settings: &standard::Settings) -> Option<Child> {
    let address = node_address()?;
    let local_test = fixture_address(
        address,
        env::var("SPRY_LOCAL_TEST").as_deref() == Ok("true"),
    );
    let public = env::var("SPRY_PUBLIC_IP").ok();
    if !local_test
        && !public_v4(address)
        && !public
            .as_ref()
            .and_then(|s| s.parse().ok())
            .is_some_and(public_v4)
    {
        return None;
    }
    let binary = env::var("SPRY_RELAY_BINARY").unwrap_or_else(|_| {
        env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(|directory| directory.join("spry-turn")))
            .unwrap_or_else(|| PathBuf::from("spry-turn"))
            .to_string_lossy()
            .into_owned()
    });
    let mut command = relay_command(binary, settings, address, local_test, public.as_deref())?;
    // The relay writes only its ready line or a fatal error to stderr.
    let mut child = match command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            eprintln!("Spry could not start its TURN relay: {error}.");
            return None;
        }
    };
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Some(status) = child.try_wait().ok().flatten() {
            eprintln!("Spry's TURN relay stopped during startup ({status}).");
            return None;
        }
        if binding(address, settings.turn_port).await {
            if let Ok(mut authority) = state.lock() {
                authority.config.ready = true;
            }
            return Some(child);
        }
    }
    eprintln!(
        "Spry's TURN relay did not answer on {address}:{} during startup. Stopping it.",
        settings.turn_port
    );
    let _ = child.kill().await;
    None
}
fn relay_command(
    binary: String,
    settings: &standard::Settings,
    address: Ipv4Addr,
    local_test: bool,
    public: Option<&str>,
) -> Option<Command> {
    let mut command = Command::new(binary);
    settings.configure_command(&mut command, address);
    if let Some(public) = public {
        if !public.parse().ok().is_some_and(public_v4) {
            return None;
        }
        command.args(["--public-ip", public]);
    }
    // The relay refuses loopback peers on any other listener. A fixture on a
    // private interface relays between its own allocations without them.
    if local_test && address.is_loopback() {
        command.arg("--allow-loopback-peers");
    }
    Some(command)
}
/// The in-process relay of a paired node.
fn node_relay_config(
    settings: &standard::Settings,
    address: Ipv4Addr,
    secret: Vec<u8>,
    local_test: bool,
    public: Option<Ipv4Addr>,
) -> std::result::Result<spry_turn::turn::Config, Box<dyn std::error::Error>> {
    let mut config = settings.relay_config(address, secret)?;
    if !local_test && !public_v4(address) && !public.is_some_and(public_v4) {
        return Err(
            public::SetupError("SPRY_RELAY_IP needs a public address or SPRY_PUBLIC_IP").into(),
        );
    }
    if public.is_some_and(|address| !public_v4(address)) {
        return Err(public::SetupError("SPRY_PUBLIC_IP must be a public IPv4 address").into());
    }
    config.advertised_ip = public.map(IpAddr::V4);
    // As in relay_command: a relay on any other interface would let a client
    // reach this host's loopback services through it.
    config.allow_loopback_peers = local_test && address.is_loopback();
    Ok(config)
}
async fn binding(address: Ipv4Addr, port: u16) -> bool {
    let Ok(socket) = UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    // On a public bind, the kernel must select that interface as the local source.
    let socket = if address.is_loopback() {
        socket
    } else {
        let Ok(socket) = UdpSocket::bind((address, 0)).await else {
            return false;
        };
        socket
    };
    if socket.connect((address, port)).await.is_err() {
        return false;
    }
    let mut request = [0_u8; 20];
    request[1] = 1;
    request[4..8].copy_from_slice(&0x2112_a442_u32.to_be_bytes());
    if getrandom::fill(&mut request[8..]).is_err() || socket.send(&request).await.is_err() {
        return false;
    }
    let mut response = [0_u8; 1024];
    matches!(timeout(Duration::from_millis(700), socket.recv(&mut response)).await, Ok(Ok(n)) if n >= 20 && response[..2] == [1,1] && response[8..20] == request[8..])
}
const ROOM_SEAL: public::SetupError =
    public::SetupError("SPRY_ROOM_SEAL must be auto, required or off");
/// `SPRY_ROOM_SEAL`, read once at startup. Unset is `auto`; any other value,
/// empty included, refuses to start.
fn room_seal(value: Option<&str>) -> std::result::Result<Seal, public::SetupError> {
    value.map_or(Ok(Seal::Auto), |value| Seal::parse(value).ok_or(ROOM_SEAL))
}
fn live_revocation(
    value: Option<&str>,
    standalone: bool,
) -> std::result::Result<bool, public::SetupError> {
    match value {
        None | Some("false") => Ok(false),
        Some("true") if standalone => Ok(true),
        Some("true") => Err(public::SetupError(
            "SPRY_LIVE_REVOCATION needs a standalone standard relay with public mode off",
        )),
        _ => Err(public::SetupError(
            "SPRY_LIVE_REVOCATION must be true or false",
        )),
    }
}
/// Serve until a shutdown signal, using the host's runtime and environment.
pub async fn run_with_assets(
    assets: UiAssets,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let secret = env::var("SPRY_TURN_SECRET")?;
    let seal = match env::var("SPRY_ROOM_SEAL") {
        Ok(value) => room_seal(Some(&value))?,
        Err(env::VarError::NotPresent) => room_seal(None)?,
        Err(env::VarError::NotUnicode(_)) => return Err(ROOM_SEAL.into()),
    };
    let private_settings = PrivateSettings::from_environment(secret.as_bytes())?;
    let pairing_key = match env::var("SPRY_PAIRING_KEY") {
        Ok(key) => Some(key),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(public::SetupError("SPRY_PAIRING_KEY must be a valid signing key").into());
        }
    };
    if pairing_key.is_some()
        && (private_settings.is_some()
            || env::var("SPRY_PUBLIC").as_deref() == Ok("true")
            || seal != Seal::Required)
    {
        return Err(public::SetupError("SPRY_PAIRING_KEY needs the standard profile, public mode off and SPRY_ROOM_SEAL=required").into());
    }
    if private_settings.is_some() && env::var("SPRY_PUBLIC").as_deref() == Ok("true") {
        return Err(public::PRIVATE_PROFILE.into());
    }
    let endpoint = if private_settings.is_some() {
        env::var("SPRY_OWNER_URL").or_else(|_| env::var("SPRY_PUBLIC_URL"))?
    } else {
        env::var("SPRY_PUBLIC_URL")?
    };
    let mut config = Config::new(
        &endpoint,
        &env::var("SPRY_KITHMOOT_URL").unwrap_or_else(|_| "https://kithmoot.app/j/".into()),
        &env::var("SPRY_OWNER_KEYS")?,
        secret.as_bytes(),
        Some(
            env::var("SPRY_STATE_FILE")
                .map_or_else(|_| PathBuf::from("/data/pairings.json"), PathBuf::from),
        ),
    )
    .map_err(|_| "Invalid Spry configuration")?;
    config.seal = seal;
    // Client-specific origins are an explicit host choice, never library defaults.
    for origins in ["SPRY_ALLOWED_ORIGINS", "SPRY_DASHBOARD_ORIGINS"]
        .into_iter()
        .filter_map(|name| env::var(name).ok())
    {
        for origin in origins.split(',').filter(|s| !s.is_empty()) {
            let url = url::Url::parse(origin)?;
            if url.scheme() != "https"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.path() != "/"
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err("Invalid allowed origin".into());
            }
            config.origins.insert(url.origin().ascii_serialization());
        }
    }
    if let Some(settings) = &private_settings {
        config.audience = Some(settings.audience().map_err(|_| "Invalid node identity")?);
        config.readiness = "Waiting for your node’s network.";
    }
    let standard_settings = private_settings
        .is_none()
        .then(standard::Settings::from_environment)
        .transpose()?;
    if let Some(settings) = &standard_settings {
        let endpoint = url::Url::parse(&config.endpoint)?;
        let host = endpoint.host_str().ok_or("Invalid Spry configuration")?;
        config.urls = settings.urls(host);
    }
    // Public mode belongs to the standard profile, whose relay allocates
    // ordinary addresses. Its adverts are signed by the node transport
    // identity, never the owner's key.
    let public_setup = if private_settings.is_none() {
        let identity = Arc::new(
            spry_link::identity::Identity::derive(secret.as_bytes())
                .map_err(|_| "Invalid node identity")?,
        );
        let policy = if env::var("SPRY_LOCAL_TEST").as_deref() == Ok("true") {
            spry_link::control::RelayPolicy::LocalFixture
        } else {
            spry_link::control::RelayPolicy::Public
        };
        let settings = public::PublicSettings::from_environment(&identity.public_key(), policy)?;
        // Outbound relay settings matter only when there is a relay to reach.
        let options = if settings.relays.is_empty() {
            signalling::RelayOptions::default()
        } else {
            node::relay_options_from_environment()?
        };
        if settings.enabled && !settings.relays.is_empty() {
            spry_link::advert::Offer {
                credentials: format!("{}{PUBLIC_PATH}", config.endpoint),
                urls: config.urls.clone(),
                note: settings.note.clone(),
            }
            .validate()
            .map_err(|_| public::ADVERT_ENDPOINT)?;
        }
        config.public = settings.enabled;
        Some((identity, options, settings))
    } else {
        None
    };
    let live_value = env::var_os("SPRY_LIVE_REVOCATION");
    let live = live_revocation(
        live_value
            .as_deref()
            .map(|value| value.to_str().unwrap_or("")),
        pairing_key.is_none() && private_settings.is_none() && !config.public,
    )?;
    let mut authority = Authority::new(config);
    authority.restore().map_err(|_| "Pairings unavailable")?;
    if private_settings.is_none() && authority.config.transport_endpoint.is_some() {
        return Err("Private relay settings require a peer network".into());
    }
    let (bind, proxies) = http_settings(
        env::var("SPRY_HTTP_BIND").ok().as_deref(),
        env::var("SPRY_HTTP_PORT").ok().as_deref(),
        env::var("SPRY_HTTP_TRUSTED_PROXIES").ok().as_deref(),
    )?;
    let state = Arc::new(
        if let Some(key) = pairing_key {
            let pairing = authority
                .trust_pairing(&key, now())
                .map_err(|_| public::SetupError("SPRY_PAIRING_KEY must be a valid signing key"))?;
            authority.set_vouching(false);
            ServiceState::node(authority, pairing)
        } else if live {
            ServiceState::standalone(authority)
        } else {
            ServiceState::new(authority)
        }
        .behind(proxies),
    );
    let listener = TcpListener::bind(bind).await?;
    let _node_relay =
        if let (Some(settings), Some(policy)) = (&standard_settings, &state.node_policy) {
            let address = node_address().ok_or(public::SetupError(
                "SPRY_RELAY_IP must name a reachable interface",
            ))?;
            let local_test = fixture_address(
                address,
                env::var("SPRY_LOCAL_TEST").as_deref() == Ok("true"),
            );
            let public = env::var("SPRY_PUBLIC_IP")
                .ok()
                .map(|value| value.parse::<Ipv4Addr>())
                .transpose()?;
            let config = node_relay_config(
                settings,
                address,
                secret.as_bytes().to_vec(),
                local_test,
                public,
            )?;
            let relay = node_profile::Relay::start(config, state.clone(), policy.clone())
                .inspect_err(|error| {
                    eprintln!("Spry could not start its TURN relay: {error}.");
                })?;
            Some(relay)
        } else {
            None
        };
    let mut relay = if state.node_policy.is_none() {
        if let Some(settings) = &standard_settings {
            start_relay(&state, settings).await
        } else {
            None
        }
    } else {
        None
    };
    let mut publisher = None;
    let mut _withdrawal = None;
    if let Some((identity, options, settings)) = public_setup {
        if settings.enabled && !settings.relays.is_empty() {
            let state = state.clone();
            let note = settings.note.clone();
            let source = move || {
                let authority = state.lock().ok()?;
                authority.config.ready.then(|| spry_link::advert::Offer {
                    credentials: format!("{}{PUBLIC_PATH}", authority.config.endpoint),
                    urls: authority.config.urls.clone(),
                    note: note.clone(),
                })
            };
            publisher = Some(public::Publisher::start(
                identity,
                settings.relays,
                settings.region,
                settings.privacy,
                options,
                Arc::new(source),
            ));
        } else if !settings.enabled && !settings.relays.is_empty() {
            // Public mode was turned off but its relays are still named:
            // replace any advert a previous run left there. The pause keeps
            // this newer than an advert published in the same second.
            _withdrawal = Some(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                public::withdraw(
                    identity,
                    &settings.relays,
                    &options,
                    now(),
                    public::WITHDRAW_WAIT,
                )
                .await;
            }));
        }
    }
    let mut signalling = None;
    if let Some(settings) = &private_settings {
        // Keep owner status available while the optional network is starting.
        if let Ok(started) = settings.start(state.clone()).await {
            signalling = started;
        }
    }
    let permits = Arc::new(Semaphore::new(64));
    let mut monitor = tokio::time::interval(Duration::from_secs(5));
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = async { #[cfg(unix)] { terminate.recv().await; } #[cfg(not(unix))] { std::future::pending::<()>().await; } } => break,
            _ = monitor.tick() => {
                if let Some(settings)=&private_settings {
                    if state.private().ok().flatten().is_some_and(|private|!private.mesh.healthy()){state.clear_private();signalling=None;}
                    if state.private().ok().flatten().is_none(){if let Ok(started)=settings.start(state.clone()).await{signalling=started;}}
                } else if relay.as_mut().is_some_and(|child| child.try_wait().ok().flatten().is_some()) {relay=None;if let Ok(mut authority)=state.lock(){authority.config.ready=false;authority.config.readiness="Spry stopped. Restart the service.";}}
            },
            accepted = listener.accept() => {
                // A failed accept, such as when descriptors run out, must not
                // end the service and any relay it holds. Pause, then retry.
                let Ok((stream, address)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue
                };
                // Beyond loopback, only the named proxies are served.
                if !state.proxies.admits(address.ip()) { drop(stream); continue }
                let Ok(permit) = permits.clone().try_acquire_owned() else { drop(stream); continue };
                let state = state.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = hyper::server::conn::http1::Builder::new().keep_alive(false).max_headers(32).max_buf_size(16_384)
                        .timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(5))
                        .serve_connection(TokioIo::new(stream), service_fn(move |request| serve(request, state.clone(), address.ip(), assets))).await;
                });
            }
        }
    }
    if let Some(publisher) = publisher {
        // Withdraw before the relay stops; bounded so shutdown cannot hang.
        publisher.shutdown(public::WITHDRAW_WAIT).await;
    }
    drop(signalling);
    state.clear_private();
    if let Some(mut relay) = relay {
        let _ = relay.kill().await;
    }
    Ok(())
}
/// Run the standalone service with host-selected assets and environment configuration.
///
/// `spry-node supervised ...` runs the supervised standard mode instead; see
/// `docs/supervised-mode.md`. Without that first argument, arguments are
/// ignored as before.
pub fn main_with_assets(assets: UiAssets) {
    let mut args = env::args_os().skip(1);
    if args.next().is_some_and(|first| first == "supervised") {
        supervised::main(args.collect());
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .enable_all()
        .build();
    let Ok(runtime) = runtime else {
        eprintln!("Spry could not start.");
        std::process::exit(1);
    };
    if let Err(error) = runtime.block_on(run_with_assets(assets)) {
        // Only setup refusals that name a setting are printed; other errors
        // may carry configuration values.
        match error.downcast_ref::<public::SetupError>() {
            Some(refusal) => eprintln!("Spry setup is not ready: {refusal}."),
            None => eprintln!("Spry setup is not ready. Check the service configuration."),
        }
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn live_access_requires_an_explicit_standalone_profile() {
        for standalone in [false, true] {
            for value in [None, Some("false")] {
                assert!(!super::live_revocation(value, standalone).unwrap());
            }
            for value in ["", "TRUE", "0", "1", "true "] {
                assert!(super::live_revocation(Some(value), standalone).is_err());
            }
        }
        assert!(super::live_revocation(Some("true"), true).unwrap());
        assert!(super::live_revocation(Some("true"), false).is_err());
    }
    #[test]
    fn private_relay_interfaces_require_explicit_fixture_mode() {
        for ip in ["127.0.0.1", "10.0.2.2", "172.16.0.1", "192.168.64.1"] {
            let ip = ip.parse().unwrap();
            assert!(super::fixture_address(ip, true));
            assert!(!super::fixture_address(ip, false));
            assert!(!super::public_v4(ip));
        }
        for ip in [
            "0.0.0.0",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.2.1",
            "224.0.0.1",
            "255.255.255.255",
            "8.8.8.8",
        ] {
            assert!(!super::fixture_address(ip.parse().unwrap(), true));
        }
    }

    #[test]
    fn only_a_loopback_fixture_relay_is_given_loopback_peers() {
        let settings = standard::Settings::parse(None, None, None, None).unwrap();
        let arguments = |address: &str, local_test: bool| {
            let address: Ipv4Addr = address.parse().unwrap();
            let command = relay_command(
                "synthetic-relay".into(),
                &settings,
                address,
                fixture_address(address, local_test),
                None,
            )
            .unwrap();
            command
                .as_std()
                .get_args()
                .map(|argument| argument.to_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let loopback_peers = |arguments: Vec<String>| {
            arguments
                .iter()
                .any(|argument| argument == "--allow-loopback-peers")
        };
        assert!(loopback_peers(arguments("127.0.0.1", true)));
        for address in ["10.0.2.2", "172.17.0.4", "192.168.64.1"] {
            let private = arguments(address, true);
            assert!(
                private
                    .windows(2)
                    .any(|pair| pair == ["--listen", &format!("{address}:3478")])
            );
            assert!(!loopback_peers(private), "{address}");
        }
        assert!(!loopback_peers(arguments("127.0.0.1", false)));
        assert!(!loopback_peers(arguments("8.8.8.8", true)));
    }

    #[test]
    fn only_a_loopback_fixture_node_relay_reaches_loopback_peers() {
        let settings = standard::Settings::parse(None, None, None, None).unwrap();
        let config = |address: &str, local_test: bool| {
            let address: Ipv4Addr = address.parse().unwrap();
            node_relay_config(
                &settings,
                address,
                vec![7; 32],
                fixture_address(address, local_test),
                None,
            )
            .unwrap()
        };
        assert!(config("127.0.0.1", true).allow_loopback_peers);
        for address in ["10.0.2.2", "172.17.0.4", "192.168.64.1"] {
            let private = config(address, true);
            assert_eq!(private.listen, format!("{address}:3478").parse().unwrap());
            assert!(!private.allow_loopback_peers, "{address}");
        }
        assert!(!config("8.8.8.8", true).allow_loopback_peers);
        assert!(!config("8.8.8.8", false).allow_loopback_peers);
        let loopback = Ipv4Addr::LOCALHOST;
        assert!(node_relay_config(&settings, loopback, vec![7; 32], false, None).is_err());
    }

    use super::*;
    use signalling::ControlHandler;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const OWNER: &str = "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f";

    async fn host(public: bool, ready: bool) -> SocketAddr {
        host_seen_from(public, ready, None).await
    }
    /// `peer` stands in for the connecting address, as if the service were
    /// reached directly rather than through the loopback proxy.
    async fn host_seen_from(public: bool, ready: bool, peer: Option<IpAddr>) -> SocketAddr {
        let mut config = Config::new(
            "https://relay.example",
            "https://calls.example/j/",
            OWNER,
            b"synthetic-test-secret-not-for-deployment",
            None,
        )
        .unwrap();
        config.public = public;
        config.ready = ready;
        let state = Arc::new(ServiceState::new(Authority::new(config)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, address) = listener.accept().await.unwrap();
                let peer = peer.unwrap_or(address.ip());
                let state = state.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |request| {
                                serve(request, state.clone(), peer, UiAssets::STANDALONE)
                            }),
                        )
                        .await;
                });
            }
        });
        address
    }
    async fn send(
        address: SocketAddr,
        method: &str,
        path: &str,
        headers: &str,
        body: &str,
    ) -> String {
        let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut bytes = Vec::new();
        timeout(Duration::from_secs(5), socket.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        // Header names and status text in lower case; the body untouched.
        let text = String::from_utf8(bytes).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        format!("{}\r\n\r\n{body}", head.to_ascii_lowercase())
    }
    fn json(headers: &str) -> String {
        format!("Content-Type: application/json\r\n{headers}")
    }
    async fn issue(address: SocketAddr, headers: &str) -> String {
        send(address, "POST", PUBLIC_PATH, &json(headers), r#"{"v":1}"#).await
    }
    fn body(response: &str) -> Value {
        serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn the_public_path_does_not_exist_unless_public_mode_is_on() {
        let address = host(false, true).await;
        assert!(issue(address, "").await.starts_with("http/1.1 404"));
        let preflight = send(
            address,
            "OPTIONS",
            PUBLIC_PATH,
            "Origin: https://elsewhere.example\r\n",
            "",
        )
        .await;
        assert!(preflight.starts_with("http/1.1 404"), "{preflight}");
        assert!(!preflight.contains("access-control-allow-origin"));
    }

    #[tokio::test]
    async fn public_credentials_need_no_authorisation_and_accept_any_origin_on_that_path_only() {
        let address = host(true, true).await;
        let issued = issue(address, "Origin: https://elsewhere.example\r\n").await;
        assert!(issued.starts_with("http/1.1 200"), "{issued}");
        assert!(issued.contains("access-control-allow-origin: *\r\n"));
        assert!(issued.contains("cache-control: no-store"));
        assert!(!issued.contains("access-control-allow-credentials"));
        let value = body(&issued);
        assert_eq!(
            value["urls"],
            json!([
                "turn:relay.example:3478?transport=udp",
                "turn:relay.example:3478?transport=tcp"
            ])
        );
        let username = value["username"].as_str().unwrap();
        let (expires, label) = username.split_once(':').unwrap();
        assert_eq!(
            expires.parse::<u64>().unwrap(),
            value["expiresAt"].as_u64().unwrap()
        );
        assert!(label.starts_with("pub-") && label.len() == 28);
        let again = body(&issue(address, "").await);
        assert_ne!(again["username"], value["username"]);
        assert_ne!(again["credential"], value["credential"]);

        let preflight = send(
            address,
            "OPTIONS",
            PUBLIC_PATH,
            "Origin: https://elsewhere.example\r\n",
            "",
        )
        .await;
        assert!(preflight.starts_with("http/1.1 204"), "{preflight}");
        assert!(preflight.contains("access-control-allow-origin: *\r\n"));
        assert!(preflight.contains("access-control-allow-headers: content-type\r\n"));
        // Every other path keeps its origin allowlist and Authorization rule.
        let other = send(
            address,
            "POST",
            "/v1/pairings/list",
            &json("Origin: https://elsewhere.example\r\n"),
            "{}",
        )
        .await;
        assert!(other.starts_with("http/1.1 403"), "{other}");
        assert!(!other.contains("access-control-allow-origin"));
        let other = send(
            address,
            "OPTIONS",
            "/v1/credentials",
            "Origin: https://elsewhere.example\r\n",
            "",
        )
        .await;
        assert!(other.starts_with("http/1.1 403"), "{other}");
        assert!(
            send(address, "POST", "/v1/credentials", &json(""), "{}")
                .await
                .starts_with("http/1.1 401")
        );
        let allowed = send(
            address,
            "POST",
            "/v1/pairings/list",
            &json("Origin: https://calls.example\r\n"),
            "{}",
        )
        .await;
        assert!(allowed.contains("access-control-allow-origin: https://calls.example\r\n"));
    }

    #[tokio::test]
    async fn public_requests_keep_the_type_size_and_body_checks() {
        let address = host(true, true).await;
        let source = |n: u8| format!("X-Forwarded-For: 192.0.2.{n}\r\n");
        assert!(
            send(address, "POST", PUBLIC_PATH, &source(1), r#"{"v":1}"#)
                .await
                .starts_with("http/1.1 415")
        );
        assert!(
            send(
                address,
                "POST",
                PUBLIC_PATH,
                &json(&format!("{}Content-Encoding: gzip\r\n", source(2))),
                r#"{"v":1}"#
            )
            .await
            .starts_with("http/1.1 415")
        );
        let large = format!(r#"{{"v":1,"x":"{}"}}"#, "x".repeat(300));
        assert!(
            send(address, "POST", PUBLIC_PATH, &json(&source(3)), &large)
                .await
                .starts_with("http/1.1 413")
        );
        for wrong in ["{}", r#"{"v":2}"#, "not json", r#"{"v":1,"grant":"x"}"#] {
            assert!(
                send(address, "POST", PUBLIC_PATH, &json(&source(4)), wrong)
                    .await
                    .starts_with("http/1.1 400"),
                "{wrong}"
            );
        }
        assert!(
            send(address, "GET", PUBLIC_PATH, "", "")
                .await
                .starts_with("http/1.1 404")
        );
        assert!(
            send(
                address,
                "POST",
                &format!("{PUBLIC_PATH}?x=1"),
                &json(""),
                r#"{"v":1}"#
            )
            .await
            .starts_with("http/1.1 404")
        );
    }

    #[tokio::test]
    async fn public_limits_apply_per_source_and_in_total() {
        let address = host(true, true).await;
        let from = |source: &str| format!("X-Forwarded-For: 203.0.113.250, {source}\r\n");
        for _ in 0..6 {
            assert!(
                issue(address, &from("192.0.2.1"))
                    .await
                    .starts_with("http/1.1 200")
            );
        }
        let limited = issue(address, &from("192.0.2.1")).await;
        assert!(limited.starts_with("http/1.1 429"), "{limited}");
        assert!(limited.contains("access-control-allow-origin: *\r\n"));
        // One IPv6 /64 is one source.
        for n in 1..=6 {
            assert!(
                issue(address, &from(&format!("2001:db8:1:2::{n}")))
                    .await
                    .starts_with("http/1.1 200")
            );
        }
        assert!(
            issue(address, &from("2001:db8:1:2:ffff::1"))
                .await
                .starts_with("http/1.1 429")
        );
        for n in 0..20 {
            assert!(
                issue(address, &from(&format!("198.51.100.{n}")))
                    .await
                    .starts_with("http/1.1 200")
            );
        }
        assert!(
            issue(address, &from("198.51.100.200"))
                .await
                .starts_with("http/1.1 429")
        );
    }

    /// Other sources filling the pre-authentication table do not keep an
    /// owner out, and a false claim to the owner's key gains nothing.
    #[tokio::test]
    async fn a_full_source_table_still_admits_a_signed_owner() {
        let address = host(false, true).await;
        for n in 0..256 {
            let refused = unsigned(address, &format!("2001:db8:0:{n:x}::1")).await;
            assert!(refused.starts_with("http/1.1 401"), "{refused}");
        }
        // `proof` returns the whole Authorization header line.
        let from = |source: &str, authorization: &str| {
            json(&format!("X-Forwarded-For: {source}\r\n{authorization}"))
        };
        // A new source with no proof, or with a stranger's valid proof, is
        // refused as before.
        let stranger = unsigned(address, "198.51.100.9").await;
        assert!(stranger.starts_with("http/1.1 429"), "{stranger}");
        let other = send(
            address,
            "POST",
            "/v1/pairings/list",
            &from("198.51.100.9", &proof(9, "/v1/pairings/list", "{}")),
            "{}",
        )
        .await;
        assert!(other.starts_with("http/1.1 429"), "{other}");
        // The owner's signed request is served from a source not in the table.
        let owner = send(
            address,
            "POST",
            "/v1/pairings/list",
            &from("198.51.100.77", &proof(1, "/v1/pairings/list", "{}")),
            "{}",
        )
        .await;
        assert!(owner.starts_with("http/1.1 200"), "{owner}");
        // Claiming the owner's key without the owner's signature reaches
        // authentication and fails there.
        use base64::Engine;
        let stranger_proof = proof(9, "/v1/pairings/list", "{}");
        let mut forged: Value = serde_json::from_slice(
            &base64::engine::general_purpose::STANDARD
                .decode(
                    stranger_proof
                        .trim_start_matches("Authorization: Nostr ")
                        .trim_end(),
                )
                .unwrap(),
        )
        .unwrap();
        forged["pubkey"] = json!(OWNER);
        let forged = format!(
            "Authorization: Nostr {}\r\n",
            base64::engine::general_purpose::STANDARD.encode(forged.to_string())
        );
        let refused = send(
            address,
            "POST",
            "/v1/pairings/list",
            &from("198.51.100.78", &forged),
            "{}",
        )
        .await;
        assert!(refused.starts_with("http/1.1 401"), "{refused}");
    }

    async fn unsigned(address: SocketAddr, forwarded: &str) -> String {
        let headers = json(&format!("X-Forwarded-For: {forwarded}\r\n"));
        send(address, "POST", "/v1/credentials", &headers, "{}").await
    }

    #[tokio::test]
    async fn the_api_limiter_keys_on_the_forwarded_source_not_the_proxy() {
        let address = host(false, true).await;
        // Each source has its own allowance before authentication.
        for _ in 0..120 {
            let refused = unsigned(address, "198.51.100.1").await;
            assert!(refused.starts_with("http/1.1 401"), "{refused}");
        }
        let flooded = unsigned(address, "198.51.100.1").await;
        assert!(flooded.starts_with("http/1.1 429"), "{flooded}");
        assert!(flooded.contains("Too many requests. Try again shortly."));
        // A flood from one source leaves another, such as an owner, alone.
        let other = unsigned(address, "198.51.100.2").await;
        assert!(other.starts_with("http/1.1 401"), "{other}");
        // One IPv6 /64 is one source here too.
        for n in 0..120 {
            assert!(
                unsigned(address, &format!("2001:db8:5:6::{n:x}"))
                    .await
                    .starts_with("http/1.1 401")
            );
        }
        assert!(
            unsigned(address, "2001:db8:5:6:ffff::1")
                .await
                .starts_with("http/1.1 429")
        );
    }

    #[tokio::test]
    async fn a_direct_callers_forwarded_header_is_ignored() {
        let remote: IpAddr = "203.0.113.5".parse().unwrap();
        let address = host_seen_from(false, true, Some(remote)).await;
        // Varying the header does not buy a non-loopback caller new buckets.
        for n in 0..120 {
            let refused = unsigned(address, &format!("192.0.2.{n}")).await;
            assert!(refused.starts_with("http/1.1 401"), "{refused}");
        }
        assert!(
            unsigned(address, "192.0.2.200")
                .await
                .starts_with("http/1.1 429")
        );
    }

    #[tokio::test]
    async fn public_credentials_wait_for_the_relay() {
        let address = host(true, false).await;
        let refused = issue(address, "").await;
        assert!(refused.starts_with("http/1.1 503"), "{refused}");
        assert!(refused.contains("needs public access before Spry can connect calls"));
    }

    #[test]
    fn the_room_seal_setting_takes_exactly_three_values() {
        assert_eq!(room_seal(None), Ok(Seal::Auto));
        assert_eq!(room_seal(Some("auto")), Ok(Seal::Auto));
        assert_eq!(room_seal(Some("required")), Ok(Seal::Required));
        assert_eq!(room_seal(Some("off")), Ok(Seal::Off));
        for value in ["", "yes", "AUTO", " auto", "auto ", "true", "0"] {
            let refused = room_seal(Some(value)).unwrap_err();
            assert_eq!(refused, ROOM_SEAL);
            assert!(refused.to_string().starts_with("SPRY_ROOM_SEAL "));
        }
    }

    fn behind(list: &str) -> proxy::ProxyPolicy {
        proxy::ProxyPolicy::configure("192.0.2.10".parse().unwrap(), Some(list)).unwrap()
    }
    /// A listener that applies the proxy policy as the service does, with
    /// `peer` standing in for the connecting address.
    async fn host_behind(policy: proxy::ProxyPolicy, peer: IpAddr) -> SocketAddr {
        let mut config = Config::new(
            "https://relay.example",
            "https://calls.example/j/",
            OWNER,
            b"synthetic-test-secret-not-for-deployment",
            None,
        )
        .unwrap();
        config.ready = true;
        let state = Arc::new(ServiceState::new(Authority::new(config)).behind(policy));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                if !state.proxies.admits(peer) {
                    drop(stream);
                    continue;
                }
                let state = state.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |request| {
                                serve(request, state.clone(), peer, UiAssets::STANDALONE)
                            }),
                        )
                        .await;
                });
            }
        });
        address
    }
    /// The status line, or nothing if the connection was closed unanswered.
    async fn first_line(address: SocketAddr, headers: &str) -> String {
        let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!(
            "POST /v1/credentials HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\n{headers}Content-Length: 2\r\n\r\n{{}}"
        );
        let _ = socket.write_all(request.as_bytes()).await;
        let mut bytes = Vec::new();
        let _ = timeout(Duration::from_secs(5), socket.read_to_end(&mut bytes)).await;
        String::from_utf8_lossy(&bytes)
            .lines()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
    }

    #[test]
    fn the_http_listener_defaults_to_loopback_with_no_proxy_list() {
        let (bind, policy) = http_settings(None, None, None).unwrap();
        assert_eq!(bind, "127.0.0.1:3744".parse::<SocketAddr>().unwrap());
        assert_eq!(policy, proxy::ProxyPolicy::Loopback);
    }

    #[test]
    fn a_non_loopback_bind_is_refused_without_a_trusted_list() {
        let refused = http_settings(Some("192.0.2.10"), None, None).unwrap_err();
        assert!(refused.to_string().contains("SPRY_HTTP_TRUSTED_PROXIES"));
        let (bind, policy) =
            http_settings(Some("192.0.2.10"), Some("3745"), Some("192.0.2.7/32")).unwrap();
        assert_eq!(bind, "192.0.2.10:3745".parse::<SocketAddr>().unwrap());
        assert!(policy.trusts("192.0.2.7".parse().unwrap()));
    }

    #[test]
    fn wildcard_trust_is_refused_at_startup() {
        for wildcard in ["0.0.0.0/0", "::/0"] {
            assert!(http_settings(Some("192.0.2.10"), None, Some(wildcard)).is_err());
        }
    }

    #[tokio::test]
    async fn an_untrusted_peer_is_refused_when_bound_beyond_loopback() {
        let policy = behind("192.0.2.7");
        let stranger = host_behind(policy.clone(), "203.0.113.5".parse().unwrap()).await;
        assert_eq!(first_line(stranger, "").await, "");
        let proxy = host_behind(policy, "192.0.2.7".parse().unwrap()).await;
        assert!(first_line(proxy, "").await.starts_with("http/1.1 401"));
    }

    #[tokio::test]
    async fn a_forwarded_header_from_an_untrusted_peer_is_not_read() {
        let state = ServiceState::new(Authority::new(
            Config::new(
                "https://relay.example",
                "https://calls.example/j/",
                OWNER,
                b"synthetic-test-secret-not-for-deployment",
                None,
            )
            .unwrap(),
        ))
        .behind(behind("192.0.2.7"));
        let state = Arc::new(state);
        let mut headers = hyper::HeaderMap::new();
        headers.insert("x-forwarded-for", "198.51.100.9".parse().unwrap());
        for peer in ["203.0.113.5", "127.0.0.1"] {
            let peer: IpAddr = peer.parse().unwrap();
            assert_eq!(client_source(&state, &headers, peer), peer, "{peer}");
        }
        let proxy: IpAddr = "192.0.2.7".parse().unwrap();
        assert_eq!(
            client_source(&state, &headers, proxy).to_string(),
            "198.51.100.9"
        );
    }

    #[tokio::test]
    async fn a_trusted_proxys_forwarded_address_keys_the_limiter() {
        let address = host_behind(behind("192.0.2.0/24"), "192.0.2.7".parse().unwrap()).await;
        let from = |source: &str| format!("X-Forwarded-For: {source}\r\n");
        for _ in 0..120 {
            let line = first_line(address, &from("198.51.100.1")).await;
            assert!(line.starts_with("http/1.1 401"), "{line}");
        }
        let flooded = first_line(address, &from("198.51.100.1")).await;
        assert!(flooded.starts_with("http/1.1 429"), "{flooded}");
        // Another caller behind the same proxy keeps its own allowance.
        let other = first_line(address, &from("198.51.100.2")).await;
        assert!(other.starts_with("http/1.1 401"), "{other}");
    }

    #[tokio::test]
    async fn a_spoofed_left_most_entry_does_not_change_the_key() {
        let address = host_behind(behind("192.0.2.7"), "192.0.2.7".parse().unwrap()).await;
        for n in 0..120 {
            let line = first_line(
                address,
                &format!("X-Forwarded-For: 192.0.2.{n}, 198.51.100.1\r\n"),
            )
            .await;
            assert!(line.starts_with("http/1.1 401"), "{line}");
        }
        let flooded = first_line(address, "X-Forwarded-For: 192.0.2.250, 198.51.100.1\r\n").await;
        assert!(flooded.starts_with("http/1.1 429"), "{flooded}");
    }

    fn signing(seed: u8) -> secp256k1::Keypair {
        secp256k1::Keypair::from_secret_key(
            &secp256k1::SecretKey::from_secret_bytes([seed; 32]).unwrap(),
        )
    }
    fn signer(seed: u8) -> String {
        spry_access::hex(&signing(seed).x_only_public_key().0.to_byte_array())
    }
    /// A request proof as a client builds it, for `https://relay.example`.
    fn proof(seed: u8, path: &str, body: &str) -> String {
        use base64::Engine;
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce).unwrap();
        let now = now();
        let tags = json!([
            ["u", format!("https://relay.example{path}")],
            ["method", "POST"],
            ["payload", spry_access::hash(body)],
            [
                "nonce",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce)
            ]
        ]);
        let id = spry_access::hash(
            serde_json::to_vec(&json!([0, signer(seed), now, 27235, tags, ""])).unwrap(),
        );
        let digest: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&id[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let sig = spry_access::hex(
            &secp256k1::schnorr::sign_with_aux_rand(&digest, &signing(seed), &[0; 32])
                .to_byte_array(),
        );
        let event = json!({"kind":27235,"created_at":now,"tags":tags,"content":"","pubkey":signer(seed),"id":id,"sig":sig});
        format!(
            "Authorization: Nostr {}\r\n",
            base64::engine::general_purpose::STANDARD.encode(event.to_string())
        )
    }

    #[tokio::test]
    async fn grant_registration_paths_are_routed_and_keep_the_origin_rules() {
        let address = host(false, true).await;
        let token = "A".repeat(43);
        let devices =
            json!({"v":1,"pairing":token,"grant":token,"add":[signer(3)],"revision":1}).to_string();
        let vouch = json!({"v":1,"grant":token,"add":[signer(3)]}).to_string();
        // A signed stranger reaches the authority, which refuses it, rather
        // than meeting a missing route.
        let refused = send(
            address,
            "POST",
            "/v1/grants/devices",
            &json(&proof(9, "/v1/grants/devices", &devices)),
            &devices,
        )
        .await;
        assert!(refused.starts_with("http/1.1 403"), "{refused}");
        assert_eq!(body(&refused), json!({"error":"Approval required."}));
        let refused = send(
            address,
            "POST",
            "/v1/grants/vouch",
            &json(&proof(9, "/v1/grants/vouch", &vouch)),
            &vouch,
        )
        .await;
        assert!(refused.starts_with("http/1.1 403"), "{refused}");
        assert_eq!(body(&refused), json!({"error":"Call access has expired."}));
        let missing = send(
            address,
            "POST",
            "/v1/grants/other",
            &json(&proof(9, "/v1/grants/other", "{}")),
            "{}",
        )
        .await;
        assert!(missing.starts_with("http/1.1 404"), "{missing}");
        // Unsigned, foreign-origin and wrong-type requests are refused as on
        // every other authenticated path.
        for path in ["/v1/grants/devices", "/v1/grants/vouch"] {
            assert!(
                send(address, "POST", path, &json(""), &vouch)
                    .await
                    .starts_with("http/1.1 401")
            );
            let foreign = send(
                address,
                "POST",
                path,
                &json(&format!(
                    "Origin: https://elsewhere.example\r\n{}",
                    proof(9, path, &vouch)
                )),
                &vouch,
            )
            .await;
            assert!(foreign.starts_with("http/1.1 403"), "{foreign}");
            assert!(foreign.contains("Request refused."));
            assert!(!foreign.contains("access-control-allow-origin"));
            let untyped = send(address, "POST", path, &proof(9, path, &vouch), &vouch).await;
            assert!(untyped.starts_with("http/1.1 415"), "{untyped}");
            let preflight = send(
                address,
                "OPTIONS",
                path,
                "Origin: https://calls.example\r\n",
                "",
            )
            .await;
            assert!(preflight.starts_with("http/1.1 204"), "{preflight}");
            assert!(preflight.contains("access-control-allow-origin: https://calls.example\r\n"));
        }
    }

    #[tokio::test]
    async fn a_json_refusal_carries_its_code_and_an_origin_refusal_has_none() {
        let address = host(false, true).await;
        let token = "A".repeat(43);
        let removal = json!({"pairing":token,"grant":token}).to_string();
        let path = "/v1/grants/remove";
        let refused = send(
            address,
            "POST",
            path,
            &json(&proof(9, path, &removal)),
            &removal,
        )
        .await;
        assert!(refused.starts_with("http/1.1 403"), "{refused}");
        assert_eq!(
            body(&refused),
            json!({"error":"Approval required.","code":"pairing-unknown"})
        );
        let foreign = send(
            address,
            "POST",
            path,
            &json(&format!(
                "Origin: https://elsewhere.example\r\n{}",
                proof(9, path, &removal)
            )),
            &removal,
        )
        .await;
        assert!(foreign.starts_with("http/1.1 403"), "{foreign}");
        assert_eq!(body(&foreign), json!({"error":"Request refused."}));
    }

    #[test]
    fn sealing_applies_alike_to_http_and_control_requests() {
        use spry_link::control::AcceptedRequest;
        let mut config = Config::new(
            "https://relay.example",
            "https://calls.example/j/",
            OWNER,
            b"synthetic-test-secret-not-for-deployment",
            None,
        )
        .unwrap();
        config.ready = true;
        let state = ServiceState::new(Authority::new(config));
        let at = 1_800_000_000;
        let link = state.api(OWNER, "/v1/pairings", &json!({}), at).unwrap();
        let payload: Value = {
            use base64::Engine;
            let fragment = link["url"]
                .as_str()
                .unwrap()
                .split("#spry=")
                .nth(1)
                .unwrap();
            serde_json::from_slice(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(fragment)
                    .unwrap(),
            )
            .unwrap()
        };
        let app = signer(2);
        let pairing = state
            .api(
                &app,
                "/v1/pairings/claim",
                &json!({"code":payload["code"]}),
                at,
            )
            .unwrap()["id"]
            .clone();
        let grant = state
            .api(
                &app,
                "/v1/grants",
                &json!({"pairing":pairing,"scope":spry_access::hash("synthetic-scope")}),
                at,
            )
            .unwrap()["token"]
            .clone();
        assert!(
            state
                .api(&signer(5), "/v1/credentials", &json!({"grant":grant}), at)
                .is_ok()
        );
        let registered = state
            .api(
                &app,
                "/v1/grants/devices",
                &json!({"v":1,"pairing":pairing,"grant":grant,"add":[app, signer(3)],"seal":true,"revision":1}),
                at,
            )
            .unwrap();
        assert_eq!(
            registered,
            json!({"v":1,"sealed":true,"enforced":true,"devices":2})
        );
        // No node card rides on these responses: there is no private bridge,
        // and the new paths never carry one.
        assert!(registered.get("node").is_none());
        let request = |key: String, path: &str, body: Value| AcceptedRequest {
            id: "0".repeat(64),
            key,
            path: path.into(),
            body,
            expires_at: at + 30,
        };
        let (status, refused) = ControlHandler::handle(
            &state,
            &request(signer(5), "/v1/credentials", json!({"grant":grant})),
            at,
        );
        assert_eq!(
            (status, refused),
            (403, json!({"error":"Call access has expired."}))
        );
        let (status, vouched) = ControlHandler::handle(
            &state,
            &request(
                signer(3),
                "/v1/grants/vouch",
                json!({"v":1,"grant":grant,"add":[signer(5)]}),
            ),
            at,
        );
        assert_eq!((status, vouched), (200, json!({"v":1,"added":1})));
        let (status, issued) = ControlHandler::handle(
            &state,
            &request(signer(5), "/v1/credentials", json!({"grant":grant})),
            at,
        );
        assert_eq!(status, 200, "{issued}");
        assert!(issued["username"].is_string());
    }

    #[test]
    fn public_source_trusts_only_the_proxy_appended_entry() {
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let mut headers = hyper::HeaderMap::new();
        assert_eq!(public_source(&headers, loopback), loopback);
        headers.insert(
            "x-forwarded-for",
            "192.0.2.9, 198.51.100.7".parse().unwrap(),
        );
        assert_eq!(
            public_source(&headers, loopback).to_string(),
            "198.51.100.7"
        );
        let remote: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(public_source(&headers, remote), remote);
        headers.insert(
            "x-forwarded-for",
            "[2001:db8:a:b:c:d:e:f]:443".parse().unwrap(),
        );
        assert_eq!(
            public_source(&headers, loopback).to_string(),
            "2001:db8:a:b::"
        );
        headers.insert("x-forwarded-for", "::ffff:192.0.2.1".parse().unwrap());
        assert_eq!(public_source(&headers, loopback).to_string(), "192.0.2.1");
        headers.insert("x-forwarded-for", "not an address".parse().unwrap());
        assert_eq!(public_source(&headers, loopback), loopback);
    }
}
