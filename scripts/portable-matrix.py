#!/usr/bin/env python3
"""Reproduce the portable relay comparison on macOS or Linux with local fixtures."""
import argparse
import filecmp
import hashlib
from itertools import chain
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

BASE = "836332bf714eb4a878fb89737cad0fb3943a50b0"
MEASURED = "d5d5985ed83b928827dc274b406833098e92d484"
ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target"
# Label, host, transport, allocations, payload bytes, window, round trips, rate.
UDP_PACED = ("udp-32-paced", "policy", "udp", 32, 160, 1, 8000, 2000)
TLS_LOADED = ("tls-16", "plain", "tls", 16, 160, 1, 50000, 0)
TLS_PACED = ("tls-plain-final", "plain", "tls", 2, 160, 1, 800, 100)
PROFILES = [
    ("udp-128-policy", "policy", "udp", 128, 160, 1, 50000, 0),
    UDP_PACED,
    ("tcp-128-policy", "policy", "tcp", 128, 1200, 8, 50000, 0),
    ("tcp-128", "plain", "tcp", 128, 160, 1, 50000, 0),
    ("udp-128", "plain", "udp", 128, 1200, 8, 50000, 0),
    TLS_LOADED,
    ("udp-512-policy", "policy", "udp", 512, 160, 1, 30000, 0),
    ("tcp-512-policy", "policy", "tcp", 512, 160, 1, 30000, 0),
    ("udp-8-paced", "policy", "udp", 8, 160, 1, 2400, 400),
    ("tcp-128-control", "policy", "tcp", 128, 1200, 8, 50000, 0),
    ("udp-128-control", "plain", "udp", 128, 1200, 8, 50000, 0),
]
SHORT_TLS = [
    ("tls-16-short-control", "plain", "tls", 16, 160, 1, 5000, 0),
    ("tls-16-short", "plain", "tls", 16, 160, 1, 5000, 0),
]
STREAMS = [
    ("tcp-512-policy", "policy", "tcp", 512, 160, 1, 30000, 0),
    ("udp-512-policy", "policy", "udp", 512, 160, 1, 30000, 0),
    ("tls-256", "plain", "tls", 256, 1200, 1, 30000, 0),
    ("tcp-512", "plain", "tcp", 512, 1200, 1, 50000, 0),
    ("tls-16-paced", "plain", "tls", 16, 160, 1, 2400, 400),
]
LOW_RATE = [
    ("udp-policy-final", "policy", "udp", 2, 160, 1, 800, 100),
    TLS_PACED,
    ("tls-plain-parent", *TLS_PACED[1:]),
]


def interleaved(label, profile, blocks, arm="candidate"):
    """Keep a same-build control beside each AB/BA block, alternating which runs first."""
    for block in range(1, blocks + 1):
        for other in ((arm, "parent") if block % 2 else ("parent", arm)):
            yield (f"{label}-{block}-{other}", *profile[1:])


def extract(root, revision):
    archive = subprocess.check_output(["git", "archive", revision, "Cargo.toml", "Cargo.lock",
                                       "src", "crates", "examples"], cwd=ROOT)
    # Cargo's shared target can treat older source files in another checkout
    # of the same package version as fresh. Give each temporary source its
    # actual extraction time, without touching the developer's checkout.
    subprocess.run(["tar", "-xmf", "-"], input=archive, cwd=root, check=True)


def prepare_parent(root):
    # Use the same loopback fixture, omitting only the API new to this revision.
    extract(root, BASE)
    host = (ROOT / "examples/profile_server.rs").read_text()
    start = host.index("    if policy.is_some() {\n        server.watch_policy_changes(")
    end = host.index("    }\n", start) + len("    }\n")
    (root / "examples/profile_server.rs").write_text(host[:start] + host[end:])


def source_id(root):
    digest = hashlib.sha256()
    sources = sorted(p for p in (root / "src").rglob("*.rs") if not p.name.endswith("tests.rs"))
    for path in (root / "Cargo.toml", root / "Cargo.lock", *sources,
                 root / "examples/profile_server.rs", ROOT / "examples/load.rs"):
        digest.update(path.read_bytes())
    return digest.hexdigest()


def prepare_candidate(root, initial=False, recorded=False):
    if initial or recorded:
        # The version bump changes Cargo.toml and Cargo.lock in the source ID.
        extract(root, MEASURED)
    else:
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / name, root / name)
        for name in ("crates", "src", "examples"):
            shutil.copytree(ROOT / name, root / name, copy_function=shutil.copyfile)
    if initial:
        # Only the temporary release build changes. Keep the checkout intact.
        patch = ROOT / "docs/evidence/portable-20261220/initial.patch"
        subprocess.run(["git", "apply", "--include=src/turn.rs", patch], cwd=root, check=True)
        if source_id(root) != "ace85d65b649dae54983623ccf25e94c6e5f80c39961c7d63734d41b3ba9ecc4":
            raise SystemExit("Initial candidate source mismatch. Use the recorded revision.")


def build(root, destination, loader=False):
    command = ["cargo", "build", "--locked", "--release", "--target-dir", str(TARGET),
               "--features", "tls", "--bin", "spry-turn", "--example", "profile_server"]
    if loader:
        command += ["--example", "load"]
    subprocess.run(command, cwd=root, check=True)
    destination.mkdir()
    for host, binary in (("plain", "spry-turn"), ("policy", "examples/profile_server")):
        shutil.copy2(TARGET / "release" / binary, destination / host)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="A new directory for raw receipts")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--short-tls", action="store_true",
                      help="Run only the eight-pair, one-second TLS control and comparison")
    mode.add_argument("--tls-check", action="store_true",
                      help="Interleave eight full-length TLS pairs with eight identical-build pairs")
    mode.add_argument("--stream-check", action="store_true",
                      help="Check larger TCP, TLS and UDP populations and paced TLS")
    mode.add_argument("--low-rate", action="store_true",
                      help="Pace two allocations at 50 round trips/s each, with a TLS control")
    mode.add_argument("--smaller", action="store_true",
                      help="Run the smaller UDP and TCP workloads from the original matrix")
    mode.add_argument("--paced-check", action="store_true",
                      help="Interleave controls with the 32-client UDP and two-client TLS schedules")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--recorded", action="store_true",
                        help="Use the measured revision before release versioning")
    source.add_argument("--initial", action="store_true",
                        help="Reconstruct the initial measurements before the stream changes")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    failed = []
    with tempfile.TemporaryDirectory(prefix="spry-matrix-") as temp:
        scratch = Path(temp)
        parent, candidate = scratch / "before", scratch / "after"
        parent.mkdir()
        prepare_parent(parent)
        build(parent, scratch / "parent")
        candidate.mkdir()
        prepare_candidate(candidate, args.initial, args.recorded)
        build(candidate, scratch / "candidate", loader=True)
        identities = {"parent": source_id(parent), "candidate": source_id(candidate)}
        for host in ("plain", "policy"):
            if filecmp.cmp(scratch / "parent" / host, scratch / "candidate" / host, shallow=False):
                raise SystemExit(f"Identical {host} binaries. Check the source and build cache.")
        profiles, pairs, seconds = PROFILES, 4, 3
        if args.short_tls:
            profiles, pairs, seconds = SHORT_TLS, 8, 1
        elif args.tls_check:
            profiles, pairs = interleaved("tls-16", TLS_LOADED, 4), 2
        elif args.stream_check:
            profiles = STREAMS
        elif args.low_rate:
            profiles = LOW_RATE
        elif args.smaller:
            profiles = [p for p in PROFILES if p[3] < 512 and p[2] != "tls"]
        elif args.paced_check:
            profiles = chain(interleaved("udp-32", UDP_PACED, 2, "final"),
                             interleaved("tls-2", TLS_PACED, 2, "final"))
            pairs = 2
        for label, host, transport, clients, size, window, packets, rate in profiles:
            other = "parent" if label.endswith(("-control", "-parent")) else "candidate"
            env = os.environ.copy()
            env.pop("SPRY_PROFILE_USERS", None)
            if host == "policy":
                env.update(SPRY_PROFILE_USERS=str(clients), SPRY_PROFILE_SECONDS="60")
            command = [sys.executable, "-B", ROOT / "scripts/compare-pair.py",
                       "--parent", scratch / "parent" / host, "--candidate", scratch / other / host,
                       "--parent-source", identities["parent"], "--candidate-source", identities[other],
                       "--loader", TARGET / "release/examples/load", "--transport", transport,
                       "--clients", str(clients), "--size", str(size), "--window", str(window),
                       "--pairs", str(pairs), "--packets", str(packets), "--output", output / f"{label}.json"]
            command += ["--rate", str(rate)] if rate else ["--seconds", str(seconds)]
            print(label, flush=True)
            if subprocess.run(command, env=env, cwd=ROOT).returncode:
                failed.append(label)
    if failed:
        raise SystemExit(f"Failed profiles retained in output: {', '.join(failed)}")


if __name__ == "__main__":
    main()
