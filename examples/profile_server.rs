//! Finite embedding host for PGO training; not the standalone service.
//! Normal exit writes LLVM profiles, unlike terminating a foreground daemon.

#[cfg(all(feature = "runtime", feature = "turn", feature = "tls"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use spry_turn::turn::{Config, Server};
    use std::{
        env,
        sync::Arc,
        time::{Duration, Instant},
    };

    let mut config = Config::local(env::var("SPRY_TURN_SECRET")?.into_bytes());
    let mut args = env::args().skip(1);
    let mut tls_address = None;
    let mut certificate = None;
    let mut private_key = None;
    while let Some(option) = args.next() {
        if option == "serve" {
            continue;
        }
        if option == "--allow-loopback-peers" {
            config.allow_loopback_peers = true;
            continue;
        }
        let value = args.next().ok_or("option requires a value")?;
        match option.as_str() {
            "--listen" => config.listen = value.parse()?,
            "--bytes-per-second" => config.bytes_per_second = value.parse()?,
            "--max-connections" => config.max_connections = value.parse()?,
            "--relay-ports" => {
                let (first, last) = value.split_once(':').ok_or("relay range")?;
                config.relay_port_range = Some((first.parse()?, last.parse()?));
            }
            "--tls-listen" => tls_address = Some(value.parse()?),
            "--tls-cert" => certificate = Some(value),
            "--tls-key" => private_key = Some(value),
            _ => return Err("unknown training-host option".into()),
        }
    }
    if !config.listen.ip().is_loopback() {
        return Err("profile training is restricted to loopback".into());
    }
    config.relay_ip = config.listen.ip();
    if let Some(address) = tls_address {
        let address: std::net::SocketAddr = address;
        if !address.ip().is_loopback() {
            return Err("profile training TLS is restricted to loopback".into());
        }
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let certificates =
            CertificateDer::pem_file_iter(certificate.ok_or("TLS certificate required")?)?
                .collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(private_key.ok_or("TLS private key required")?)?;
        let tls = rustls::ServerConfig::builder_with_provider(spry_turn::tls::provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certificates, key)?;
        config.tls = Some((address, Arc::new(tls)));
    }
    let seconds: u64 = env::var("SPRY_PROFILE_SECONDS")
        .unwrap_or_else(|_| "5".into())
        .parse()?;
    if !(1..=60).contains(&seconds) {
        return Err("SPRY_PROFILE_SECONDS must be in 1..60".into());
    }
    // Optional, static approximation of the keeper's read-side work. Only
    // the generated loopback loader's time-prefixed names can be admitted.
    let policy = env::var("SPRY_PROFILE_USERS").ok();
    if let Some(users) = &policy {
        use std::{collections::HashMap, sync::RwLock};
        let count: usize = users.parse()?;
        if !(1..=512).contains(&count) {
            return Err("SPRY_PROFILE_USERS must be in 1..512".into());
        }
        let start = spry_turn::turn::unix_time();
        let mut issued = HashMap::new();
        for expires in start + 3600..=start + 3610 {
            for i in 0..count {
                issued.insert(format!("{expires}:bench{i}"), expires);
            }
        }
        let view = RwLock::new(issued);
        config.credential_authorizer = Some(Arc::new(move |name| {
            view.read().is_ok_and(|users| {
                users
                    .get(name)
                    .is_some_and(|end| *end > spry_turn::turn::unix_time())
            })
        }));
    }
    let mut server = Server::bind(config)?;
    if policy.is_some() {
        server.watch_policy_changes(Arc::new(std::sync::atomic::AtomicBool::new(false)));
    }
    let stop = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < stop {
        server.poll_once(Duration::from_millis(20))?;
        if policy.is_some() {
            std::hint::black_box(server.relay_metrics());
        }
    }
    Ok(())
}

#[cfg(not(all(feature = "runtime", feature = "turn", feature = "tls")))]
fn main() {
    eprintln!("profile_server requires the runtime, turn and tls features");
    std::process::exit(1);
}
