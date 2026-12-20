"""Exercise the paired comparison protocol with synthetic timing samples."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

scripts = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(scripts))
spec = importlib.util.spec_from_file_location("paired", scripts / "compare-pair.py")
paired = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paired)


class PairedTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.output = Path(temp.name) / "comparison.json"
        self.args = ["compare-pair", "--parent", "baseline", "--candidate", "new", "--loader", "load",
                     "--parent-source", "a" * 40, "--candidate-source", "b" * 40,
                     "--clients", "2", "--pairs", "2", "--output", str(self.output),
                     "--rate", "40", "--packets", "80", "--window", "1"]

    def test_rejects_invalid_pacing_or_existing_receipt_before_starting_a_server(self):
        with contextlib.redirect_stderr(io.StringIO()), patch.object(paired, "binary_identity") as inspect:
            for extra in (["--seconds", "1"], ["--window", "8"], ["--packets", "3"],
                          ["--packets", "1201"], ["--rate", "-1"], ["--rate", "10001"]):
                with patch.object(sys, "argv", self.args + extra), self.assertRaises(SystemExit):
                    paired.main()
            self.output.write_text("prior result")
            with patch.object(sys, "argv", self.args), self.assertRaises(SystemExit):
                paired.main()
            self.assertEqual(self.output.read_text(), "prior result")
            inspect.assert_not_called()

    def test_paced_work_uses_one_worker_and_keeps_pairs_with_zero_variation(self):
        def result(server, *args, rate):
            self.assertEqual((args[-2], args[-1], rate), (0, 1, 40))
            return dict(server=server, transport="tcp", clients=2, payload_bytes=1200, window=1,
                        offered_round_trips_per_second=rate, delivered_forwarded_packets=160,
                        seconds=2, loaded_latency_observations=80, loss_or_corruption=0,
                        missed_dispatch_slots=int(server == "candidate"),
                        round_trips=80, packets_per_second=80, server_cpu_seconds=0.1,
                        loaded_rss_bytes=1000, peak_sampled_rss_bytes=1000, loaded_round_trip_p50_us=10,
                        loaded_round_trip_p99_us=15, scheduled_round_trip_p99_us=17,
                        same_allocation_rtt_change_p99_us=0 if server == "parent" else 1)

        with (patch.object(sys, "argv", self.args), patch.object(paired.platform, "machine", return_value="arm64"),
              patch.object(paired, "binary_identity", return_value={"architectures": ["arm64"]}),
              patch.object(paired, "cpu_brand", return_value="fixture"), patch.object(paired.resource, "setrlimit"),
              patch.object(paired, "run_one", side_effect=result), contextlib.redirect_stdout(io.StringIO())):
            paired.main()
        data = json.loads(self.output.read_text())
        self.assertEqual([r["server"] for r in data["runs"]], ["parent", "candidate", "candidate", "parent"])
        self.assertIsNone(data["paired_median_candidate_parent_ratios"]["same_allocation_rtt_change_p99_us"])
        self.assertEqual(data["paired_median_candidate_parent_ratios"]["scheduled_round_trip_p99_us"], 1)
        self.assertFalse(data["all_runs_within_one_percent_missed_slots"])
        repeat = copy.deepcopy(data)
        repeat["runs"][1]["packets_per_second"] = 120
        repeat["runs"][2]["packets_per_second"] = 400
        # The four ratios are 1, 1, 1.5 and 5. Pool the pairs before taking the median.
        self.assertEqual(paired.paired_ratios([data, repeat])["packets_per_second"], 1.25)
        for section, field, value in (("method", "window", 8), ("source", "candidate", "c" * 40),
                                      ("machine", "cpu", "other"), ("binaries", "loader", {})):
            other = copy.deepcopy(repeat)
            other[section][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                paired.paired_ratios([data, other])
        for field, value in (("server", "candidate"), ("pair", 2), ("all_verified_forwards", 1),
                             ("cpu_seconds_per_verified_forward", 1), ("loaded_latency_observations", 79)):
            other = copy.deepcopy(repeat)
            other["runs"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                paired.paired_ratios([data, other])
        with self.assertRaises(ValueError):
            paired.summary([self.output, self.output])

    def test_mismatched_delivery_or_tls_invalidates_the_comparison(self):
        args = SimpleNamespace(transport="tls", clients=16, size=160, window=1, rate=0,
                               packets=50000, seconds=3)
        row = dict(transport="tls", clients=16, payload_bytes=160, window=1,
                   offered_round_trips_per_second=0, round_trips=60000, seconds=3,
                   loss_or_corruption=0, delivered_forwarded_packets=120000,
                   tls={"protocol": "TLSv1_3", "cipher": "a"})
        paired.verify_work(row, args, row)
        for change in (dict(tls=None), dict(tls={"protocol": "TLSv1_3", "cipher": "b"}),
                       dict(seconds=2.9), dict(clients=8), dict(loss_or_corruption=1),
                       dict(delivered_forwarded_packets=100000), dict(offered_round_trips_per_second=1),
                       dict(round_trips=49000, delivered_forwarded_packets=98000)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                paired.verify_work({**row, **change}, args, row)
