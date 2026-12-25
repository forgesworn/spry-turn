//! Bounded, application-independent packet relaying.
#![forbid(unsafe_code)]

#[cfg(feature = "turn")]
pub mod auth;
pub mod limits;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(all(feature = "runtime", feature = "turn"))]
pub mod turn;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;
#[cfg(feature = "turn")]
pub mod wire;

/// Starting a child process copies every open socket into it until it has
/// loaded its own program, so a port a test has just closed is still in use
/// for that moment. Tests that start one hold this for writing while they do;
/// tests that bind a port again after closing it hold it for reading.
#[cfg(all(test, feature = "runtime", feature = "turn"))]
pub(crate) static STARTING_CHILD: std::sync::RwLock<()> = std::sync::RwLock::new(());
