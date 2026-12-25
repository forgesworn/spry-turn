//! TLS for the stream listener: one explicit crypto provider, and certificate
//! files that can be renewed while the relay runs.
use rustls::{
    crypto::CryptoProvider,
    pki_types::{
        CertificateDer, PrivateKeyDer,
        pem::{self, PemObject},
    },
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime},
};

/// The crypto provider every TLS configuration here is built with. Naming it
/// keeps the choice out of rustls' process-wide default, which an embedding
/// host may set differently or not at all.
///
/// rustls 0.23.48 and later mark the *ring* provider deprecated because it has
/// no post-quantum key exchange. It stays the provider here until the project
/// chooses another; this function is the one place that choice is made.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Debug)]
struct Current(RwLock<Arc<CertifiedKey>>);

impl ResolvesServerCert for Current {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.read().ok().map(|current| current.clone())
    }
}

/// Serves the current certificate after checking the files for renewal, at
/// most once every `every`, for a host that does not call `refresh` itself.
#[derive(Debug)]
struct OnHandshake {
    current: Arc<Current>,
    files: Mutex<(CertificateFiles, Instant)>,
    every: Duration,
}

impl ResolvesServerCert for OnHandshake {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Ok(mut guard) = self.files.lock() {
            let (files, checked) = &mut *guard;
            if checked.elapsed() >= self.every {
                *checked = Instant::now();
                // A refused pair leaves the previous certificate in service.
                let _ = files.refresh();
            }
        }
        self.current.resolve(hello)
    }
}

/// How often `load_renewing` looks at the files, and a sensible interval for
/// a host that calls `refresh` itself.
pub const RENEWAL_CHECK: Duration = Duration::from_secs(5);

/// Modification time and length of the certificate file, then the key file.
type Stamp = [(SystemTime, u64); 2];

/// A PEM certificate chain and private key on disk, served to new TLS
/// handshakes and read again when the files change.
///
/// Connections that are already open keep the session they negotiated, so a
/// renewal interrupts nothing. A changed pair that cannot be used (a key that
/// does not match its certificate, or a file caught half-written) is refused
/// and the previous certificate stays in service.
#[derive(Debug)]
pub struct CertificateFiles {
    certificate: PathBuf,
    key: PathBuf,
    current: Arc<Current>,
    /// The files as they were at the last attempt; `None` if unreadable.
    seen: Option<Stamp>,
}

impl CertificateFiles {
    fn open(certificate: PathBuf, key: PathBuf) -> io::Result<Self> {
        let seen = stamp(&certificate, &key);
        let current = Arc::new(Current(RwLock::new(Arc::new(read(&certificate, &key)?))));
        Ok(Self {
            certificate,
            key,
            current,
            seen,
        })
    }

    /// Reads both files and returns them with a server configuration that
    /// serves whichever certificate this value holds at each handshake. The
    /// host calls `refresh` from its own loop and can report the outcome.
    pub fn load(
        certificate: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> io::Result<(Self, Arc<rustls::ServerConfig>)> {
        let files = Self::open(certificate.into(), key.into())?;
        let config = server_config(files.current.clone())?;
        Ok((files, config))
    }

    /// Reads both files and returns a server configuration that looks for
    /// renewed files by itself: at a handshake, and no more often than
    /// `RENEWAL_CHECK`. Nothing runs between handshakes, and a refused pair
    /// is not reported. For a host with no loop of its own to call `refresh`.
    pub fn load_renewing(
        certificate: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> io::Result<Arc<rustls::ServerConfig>> {
        Self::load_renewing_every(certificate.into(), key.into(), RENEWAL_CHECK)
    }

    fn load_renewing_every(
        certificate: PathBuf,
        key: PathBuf,
        every: Duration,
    ) -> io::Result<Arc<rustls::ServerConfig>> {
        let files = Self::open(certificate, key)?;
        server_config(Arc::new(OnHandshake {
            current: files.current.clone(),
            files: Mutex::new((files, Instant::now())),
            every,
        }))
    }

    /// Reads the files again if either has changed since the last call.
    ///
    /// `Ok(true)` means new handshakes now get the renewed certificate and
    /// `Ok(false)` that nothing changed. An error means the changed files were
    /// refused and the previous certificate is still served. It is returned
    /// once: later calls return `Ok(false)` until the files change again.
    pub fn refresh(&mut self) -> io::Result<bool> {
        let stamp = stamp(&self.certificate, &self.key);
        if stamp == self.seen {
            return Ok(false);
        }
        self.seen = stamp;
        let renewed = Arc::new(read(&self.certificate, &self.key)?);
        *self
            .current
            .0
            .write()
            .map_err(|_| io::Error::other("TLS certificate state unavailable"))? = renewed;
        Ok(true)
    }
}

fn server_config(resolver: Arc<dyn ResolvesServerCert>) -> io::Result<Arc<rustls::ServerConfig>> {
    Ok(Arc::new(
        rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_cert_resolver(resolver),
    ))
}

fn stamp(certificate: &Path, key: &Path) -> Option<Stamp> {
    let of = |path: &Path| {
        let metadata = fs::metadata(path).ok()?;
        Some((metadata.modified().ok()?, metadata.len()))
    };
    Some([of(certificate)?, of(key)?])
}

fn read(certificate: &Path, key: &Path) -> io::Result<CertifiedKey> {
    // Keep the operating system's reason when a file cannot be read.
    let unreadable = |reason: &'static str| {
        move |error: pem::Error| match error {
            pem::Error::Io(error) => error,
            _ => io::Error::other(reason),
        }
    };
    let chain = CertificateDer::pem_file_iter(certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(unreadable("TLS certificate unavailable"))?;
    if chain.is_empty() {
        return Err(io::Error::other("TLS certificate unavailable"));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(unreadable("TLS key unavailable"))?;
    // This also checks that the key belongs to the first certificate.
    CertifiedKey::from_der(chain, key, &provider())
        .map_err(|_| io::Error::other("TLS certificate and key do not match or are unsupported"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::DirBuilderExt,
        process::{Command, Stdio},
    };

    /// A private scratch directory for generated key material.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let mut id = [0u8; 8];
            getrandom::fill(&mut id).unwrap();
            let name: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = std::env::temp_dir().join(format!("spry-tls-{name}"));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        /// Generates a self-signed localhost certificate and key named `name`.
        /// `common_name` differs between pairs so the files differ in length.
        fn generate(&self, name: &str, common_name: &str) -> (PathBuf, PathBuf) {
            let certificate = self.0.join(format!("{name}.pem"));
            let key = self.0.join(format!("{name}.key"));
            let config = self.0.join("openssl.cnf");
            fs::write(&config, "[req]\ndistinguished_name=dn\n[dn]\n").unwrap();
            let mut generating = Command::new("openssl");
            generating
                .args([
                    "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-config",
                ])
                .arg(&config)
                .arg("-subj")
                .arg(format!("/CN={common_name}"))
                .args([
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
                .arg(&key)
                .arg("-out")
                .arg(&certificate)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let starting = crate::STARTING_CHILD
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut child = generating.spawn().unwrap();
            drop(starting);
            let status = child.wait().unwrap();
            assert!(status.success(), "localhost certificate generation failed");
            (certificate, key)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn first_certificate(path: &Path) -> CertificateDer<'static> {
        CertificateDer::pem_file_iter(path)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
    }

    /// Completes a handshake in memory. A client that trusts only `trusted`
    /// succeeds exactly when the server presents that certificate.
    fn accepts(server: &Arc<rustls::ServerConfig>, trusted: &CertificateDer<'static>) -> bool {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(trusted.clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = rustls::ClientConnection::new(
            Arc::new(client),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(server.clone()).unwrap();
        for _ in 0..16 {
            let mut flight = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut flight).unwrap();
            }
            let mut unread = &flight[..];
            while !unread.is_empty() {
                server.read_tls(&mut unread).unwrap();
                if server.process_new_packets().is_err() {
                    return false;
                }
            }
            let mut flight = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut flight).unwrap();
            }
            let mut unread = &flight[..];
            while !unread.is_empty() {
                client.read_tls(&mut unread).unwrap();
                if client.process_new_packets().is_err() {
                    return false;
                }
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return true;
            }
        }
        false
    }

    #[test]
    fn renewed_files_are_served_and_unusable_ones_refused() {
        let scratch = Scratch::new();
        let (first_certificate_path, first_key) = scratch.generate("first", "localhost");
        let (second_certificate_path, second_key) = scratch.generate("second", "renewed.localhost");
        let first = first_certificate(&first_certificate_path);
        let second = first_certificate(&second_certificate_path);
        let certificate = scratch.0.join("live.pem");
        let key = scratch.0.join("live.key");
        fs::copy(&first_certificate_path, &certificate).unwrap();
        fs::copy(&first_key, &key).unwrap();

        let (mut files, config) = CertificateFiles::load(&certificate, &key).unwrap();
        assert!(accepts(&config, &first));
        assert!(!accepts(&config, &second));
        assert!(!files.refresh().unwrap(), "unchanged files are not re-read");

        // A renewal replaces the certificate first. The pair does not match
        // until the key follows, so the old certificate stays in service.
        fs::copy(&second_certificate_path, &certificate).unwrap();
        assert!(files.refresh().is_err());
        assert!(accepts(&config, &first));
        assert!(!files.refresh().unwrap(), "a refusal is reported once");

        fs::copy(&second_key, &key).unwrap();
        assert!(files.refresh().unwrap());
        assert!(accepts(&config, &second));
        assert!(!accepts(&config, &first));

        // Neither a truncated file nor a missing one displaces it.
        fs::write(&certificate, "-----BEGIN CERTIFICATE-----\n").unwrap();
        assert!(files.refresh().is_err());
        fs::remove_file(&key).unwrap();
        assert!(files.refresh().is_err());
        assert!(!files.refresh().unwrap());
        assert!(accepts(&config, &second));
    }

    #[test]
    fn a_host_without_a_loop_gets_renewals_at_a_handshake() {
        let scratch = Scratch::new();
        let (first_certificate_path, first_key) = scratch.generate("first", "localhost");
        let (second_certificate_path, second_key) = scratch.generate("second", "renewed.localhost");
        let first = first_certificate(&first_certificate_path);
        let second = first_certificate(&second_certificate_path);
        let certificate = scratch.0.join("live.pem");
        let key = scratch.0.join("live.key");
        fs::copy(&first_certificate_path, &certificate).unwrap();
        fs::copy(&first_key, &key).unwrap();

        // Checked at every handshake here, so the test needs no clock.
        let config =
            CertificateFiles::load_renewing_every(certificate.clone(), key.clone(), Duration::ZERO)
                .unwrap();
        assert!(accepts(&config, &first));
        fs::copy(&second_certificate_path, &certificate).unwrap();
        assert!(accepts(&config, &first), "a mismatched pair is not served");
        fs::copy(&second_key, &key).unwrap();
        assert!(accepts(&config, &second));
        assert!(!accepts(&config, &first));

        // With the default interval the files are not read at each handshake.
        let slow = CertificateFiles::load_renewing(&certificate, &key).unwrap();
        fs::copy(&first_certificate_path, &certificate).unwrap();
        fs::copy(&first_key, &key).unwrap();
        assert!(accepts(&slow, &second));
    }

    #[test]
    fn unusable_files_cannot_start_a_listener() {
        let scratch = Scratch::new();
        let (certificate, _) = scratch.generate("first", "localhost");
        let (_, other_key) = scratch.generate("second", "renewed.localhost");
        assert!(CertificateFiles::load(&certificate, &other_key).is_err());
        assert!(CertificateFiles::load(scratch.0.join("absent.pem"), &other_key).is_err());
    }
}
