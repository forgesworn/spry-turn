#!/usr/bin/env python3
"""Bounded AB/BA socket comparison of two Spry builds, without a coturn build."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import resource
import statistics
import sys
from types import SimpleNamespace

from compare import binary_identity, cpu_brand, run_one


def verified_forwards(row):
    # Both directions of timed work, 16 warm-ups per allocation and 2,000 probes.
    return 2 * (row["round_trips"] + row["clients"] * 16 + 2000)


def verify_work(row, args, first):
    """A different workload or TLS negotiation invalidates a paired comparison."""
    if (row["transport"], row["clients"], row["payload_bytes"], row["window"],
        row["offered_round_trips_per_second"]) != (
            args.transport, args.clients, args.size, args.window, args.rate):
        raise ValueError("loader workload mismatch")
    if (row["loss_or_corruption"] or row["round_trips"] < args.packets
            or row["delivered_forwarded_packets"] != 2 * row["round_trips"]
            or row["seconds"] < args.seconds):
        raise ValueError("incomplete or corrupt delivery")
    if args.rate and (row["round_trips"] != args.packets
                      or row["loaded_latency_observations"] != args.packets):
        raise ValueError("incomplete paced observations")
    if args.transport == "tls" and (not row["tls"] or row["tls"] != first["tls"]):
        raise ValueError("missing or inconsistent TLS negotiation")


def paired_ratios(receipts):
    """Pool matched pairs, never medians of medians or different workloads."""
    first = receipts[0]
    method = first["method"]
    args = SimpleNamespace(transport=method["transport"], clients=method["clients"],
                           size=method["payload_bytes"], window=method["window"],
                           rate=method["offered_round_trips_per_second"],
                           packets=method["round_trip_floor"], seconds=method["seconds_floor"])
    pairs = []
    for receipt in receipts:
        if ("failure" in receipt or len(receipt["runs"]) != method["pairs"] * 2
                or any(receipt[k] != first[k] for k in ("method", "binaries", "source"))
                or any(receipt["machine"][k] != first["machine"][k] for k in ("cpu", "system", "release"))):
            raise ValueError("incomplete or mismatched receipts")
        for i in range(method["pairs"]):
            rows = receipt["runs"][2 * i:2 * i + 2]
            if i % 2:
                rows.reverse()
            if ([r["server"] for r in rows] != ["parent", "candidate"]
                    or any(r["pair"] != i + 1 for r in rows)):
                raise ValueError("invalid pair order")
            for row in rows:
                verify_work(row, args, first["runs"][0])
                forwards = verified_forwards(row)
                if (row["all_verified_forwards"] != forwards
                        or row["cpu_seconds_per_verified_forward"] != row["server_cpu_seconds"] / forwards):
                    raise ValueError("inconsistent CPU normalisation")
            pairs.append(rows)
    metrics = ["packets_per_second", "loaded_rss_bytes", "peak_sampled_rss_bytes",
               "cpu_seconds_per_verified_forward", "loaded_round_trip_p50_us", "loaded_round_trip_p99_us"]
    if args.rate:
        metrics.extend(["scheduled_round_trip_p99_us", "same_allocation_rtt_change_p99_us"])
    # Zero timer readings and absent samples cannot support a percentage.
    # Keep all pairs in the raw data and leave the affected ratio undefined.
    result = {}
    for metric in metrics:
        if (any(a[metric] == 0 for a, b in pairs)
                or (metric.startswith("loaded_round_trip_") and
                    any(not r["loaded_latency_observations"] for pair in pairs for r in pair))):
            result[metric] = None
        else:
            result[metric] = statistics.median(b[metric] / a[metric] for a, b in pairs)
    return result


def summary(paths):
    if len(set(path.resolve() for path in paths)) != len(paths):
        raise ValueError("duplicate receipt")
    receipts = [json.loads(path.read_text()) for path in paths]
    ratios = paired_ratios(receipts)
    rows = [r for receipt in receipts for r in receipt["runs"]]
    print(f'{len(rows) // 2} pairs, {sum(r["all_verified_forwards"] for r in rows):,} verified forwards')
    for metric, ratio in ratios.items():
        change = "unavailable" if ratio is None else f"{ratio - 1:+.1%}"
        print(f"{metric} {change}")
    if rows[0]["offered_round_trips_per_second"]:
        for name in ("parent", "candidate"):
            arm = [r for r in rows if r["server"] == name]
            missed = sum(r["missed_dispatch_slots"] for r in arm)
            print(f'{name} missed {missed} of {sum(r["round_trips"] for r in arm)} slots')
        if any(r["missed_dispatch_slots"] * 100 > r["round_trips"] for r in rows):
            print("At least one run missed over 1% of slots. Treat paced timing as diagnostic only.")


def main():
    if sys.argv[1:2] == ["summary"]:
        parser = argparse.ArgumentParser(description="Summarise matched AB/BA receipts for one profile")
        parser.add_argument("receipts", nargs="+", type=Path)
        summary(parser.parse_args(sys.argv[2:]).receipts)
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--loader", type=Path, required=True)
    parser.add_argument("--parent-source", required=True)
    parser.add_argument("--candidate-source", required=True)
    parser.add_argument("--transport", choices=["udp", "tcp", "tls"], default="tcp")
    parser.add_argument("--clients", type=int, default=128)
    parser.add_argument("--size", type=int, default=1200)
    parser.add_argument("--window", type=int, default=8)
    parser.add_argument("--pairs", type=int, default=4)
    parser.add_argument("--seconds", type=float)
    parser.add_argument("--rate", type=int, default=0,
                        help="Paced round trips per second with one worker and window one")
    parser.add_argument("--packets", type=int, default=100000)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.seconds is None:
        args.seconds = 0 if args.rate else 5
    if args.rate:
        if not (1 <= args.rate <= 10000 and args.window == 1 and args.seconds == 0
                and 2 * args.clients <= args.packets <= 30 * args.rate):
            parser.error("paced runs require window one, no seconds floor, two rounds per client and at most 30s")
    elif not 1 <= args.seconds <= 30:
        parser.error("invalid duration")
    workers = 1 if args.rate else min(args.clients, 4)
    if not (1 <= args.clients <= 512 and 8 <= args.size <= 1400
            and 1 <= args.window <= 64 and 2 <= args.pairs <= 8
            and args.pairs % 2 == 0
            and args.clients <= args.packets <= 10000000):
        parser.error("invalid bounded workload or unbalanced pair count")
    for source in (args.parent_source, args.candidate_source):
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", source):
            parser.error("source identities must be commit or manifest SHA-256 hashes")
    if args.output.exists():
        parser.error("output already exists; preserve failed runs")
    paths = {name: getattr(args, name).resolve() for name in ("parent", "candidate", "loader")}
    identities = {name: binary_identity(path) for name, path in paths.items()}
    native = "arm64" if platform.machine() in ("arm64", "aarch64") else platform.machine()
    if any(identity["architectures"] != [native] for identity in identities.values()):
        parser.error("all three executables must match the native host architecture")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    desired = 4096 if hard == resource.RLIM_INFINITY else min(hard, 4096)
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, desired), hard))
    receipt = {
        "schema": 1,
        "source": {"parent": args.parent_source, "candidate": args.candidate_source},
        "binaries": identities,
        "machine": {"cpu": cpu_brand(), "system": platform.system(),
                    "release": platform.release(), "load_before": os.getloadavg()},
        "method": {"pairs": args.pairs, "order": "AB, BA, repeated",
                   "transport": args.transport, "clients": args.clients,
                   "payload_bytes": args.size, "window": args.window,
                   "seconds_floor": args.seconds, "round_trip_floor": args.packets,
                   "workers": workers, "offered_round_trips_per_second": args.rate,
                   "limits": ("Absolute paced schedule. Check dispatch misses and lateness. "
                              if args.rate else "Closed-loop saturation, not equal offered rate or capacity. ") +
                   "CPU includes setup, warm-up, latency and resource inspection; normalisation "
                   "includes every verified forward. RSS excludes kernel memory. "
                   "Existing host workloads remain. No failed run is replaced."},
        "runs": [],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    try:
        for pair in range(args.pairs):
            for name in (("parent", "candidate") if pair % 2 == 0 else ("candidate", "parent")):
                row = run_one(name, paths[name], paths["loader"], args.clients,
                              args.packets, args.size, args.window, args.transport,
                              args.seconds, workers, rate=args.rate)
                row["pair"] = pair + 1
                receipt["runs"].append(row)
                verify_work(row, args, receipt["runs"][0])
                row["all_verified_forwards"] = verified_forwards(row)
                row["cpu_seconds_per_verified_forward"] = row["server_cpu_seconds"] / row["all_verified_forwards"]
                args.output.write_text(json.dumps(receipt, indent=2) + "\n")
                print(f"pair {pair + 1} {name}: {row['packets_per_second']:.0f} packets/s", flush=True)
        receipt["paired_median_candidate_parent_ratios"] = paired_ratios([receipt])
        if args.rate:
            # Use the same one per cent bound as the sparse TCP qualification.
            # Keep late rows for diagnosis, without presenting them as on time.
            receipt["all_runs_within_one_percent_missed_slots"] = all(
                r["missed_dispatch_slots"] * 100 <= r["round_trips"] for r in receipt["runs"]
            )
    except BaseException as error:
        receipt["failure"] = {"exception_type": type(error).__name__, "completed_rows": len(receipt["runs"])}
        raise
    finally:
        receipt["machine"]["load_after"] = os.getloadavg()
        args.output.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
