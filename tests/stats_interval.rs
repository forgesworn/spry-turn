#![cfg(all(feature = "runtime", feature = "turn"))]
//! `--stats-interval` prints aggregate counters and nothing that could
//! identify a client.

use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// Children start with a cleared environment so nothing from the developer's
/// shell reaches them. Windows cannot initialise sockets or its random source
/// without `SystemRoot`, so that one variable is kept there.
fn command() -> Command {
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).unwrap();
    let secret: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut command = Command::new(env!("CARGO_BIN_EXE_spry-turn"));
    command
        .env_clear()
        .envs(std::env::vars_os().filter(|(name, _)| {
            cfg!(windows)
                && name
                    .to_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case("SystemRoot"))
        }))
        .env("SPRY_TURN_SECRET", secret)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

#[test]
fn the_interval_prints_counts_and_nothing_else() {
    let mut relay = command()
        .args(["serve", "--listen", "127.0.0.1:0", "--stats-interval", "1"])
        .spawn()
        .unwrap();
    let stderr = relay.stderr.take().unwrap();
    let (lines, received) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let stats = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match received.recv_timeout(remaining) {
            Ok(line) => {
                if let Some(stats) = line.strip_prefix("spry-turn stats ") {
                    break Some(stats.to_owned());
                }
            }
            Err(_) => break None,
        }
    };
    let _ = relay.kill();
    let _ = relay.wait();
    let stats = stats.expect("no stats line within the deadline");

    assert!(stats.starts_with('{') && stats.ends_with('}'), "{stats}");
    for counter in [
        "udp_allocations",
        "stream_allocations",
        "stream_connections",
        "udp_forwarded_bytes",
        "stream_forwarded_bytes",
        "forwarded_packets",
        "dropped_packets",
        "stream_errors",
        "refused_streams",
        "allocation_quota_refusals",
        "user_quota_refusals",
        "relay_bind_failures",
        "unverified_request_refusals",
        "verified_request_refusals",
    ] {
        assert!(
            stats.contains(&format!("\"{counter}\":0")),
            "{counter}: {stats}"
        );
    }
    // Names and whole numbers only: no address, username or other text.
    assert!(
        stats.bytes().all(|byte| byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || b"{}\":,_".contains(&byte)),
        "{stats}"
    );
}

#[test]
fn the_interval_is_bounded_and_belongs_to_serve() {
    for arguments in [
        &["serve", "--stats-interval", "0"][..],
        &["serve", "--stats-interval", "86401"],
        &["serve", "--stats-interval", "soon"],
        &["credential", "--stats-interval", "5"],
    ] {
        let output = command().args(arguments).output().unwrap();
        assert!(!output.status.success(), "{arguments:?}");
    }
}
