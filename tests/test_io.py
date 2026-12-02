"""Log parsing, the audit chain, the harness, the fuzzer's own sensitivity, and real nftables."""
import gzip
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

from aiot.audit import AuditLog
from aiot.enforcement import Decision, Enforcer
from aiot.zeek import load_dir, read_log

ROOT = Path(__file__).parents[1]
CAPS = yaml.safe_load((ROOT / "config/capabilities.yaml").read_text())
TSV = ("#separator \\x09\n#unset_field\t-\n#empty_field\t(empty)\n#path\tconn\n"
       "#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tconn_state\n")


def tmpdir():
    return Path(tempfile.mkdtemp())


class ZeekTests(unittest.TestCase):
    def test_tsv_json_gzip_and_iso_timestamps(self):
        d = tmpdir()
        (d / "conn.log").write_text(TSV + "100.5\t10.0.0.14\t1\t10.0.0.20\t22\ttcp\tS0\n"
                                          "garbage-ts\t10.0.0.14\t1\t10.0.0.20\t22\ttcp\tS0\n"
                                          "101\t10.0.0.14\n")  # short row: tolerated
        with gzip.open(d / "dns.00:00:00-01:00:00.log.gz", "wt") as fh:
            fh.write(json.dumps({"ts": "2026-12-01T10:00:00Z", "id.orig_h": "10.0.0.11", "query": "a.example"}) + "\n")
            fh.write('{"ts": 1, "id.orig_h": "10.0.0.11", "que')  # truncated last line
        (d / "dnsx.log").write_text(TSV)  # must not be read as dns
        events = load_dir(d)
        self.assertEqual(len([e for e in events if e["log"] == "conn"]), 2)
        dns = [e for e in events if e["log"] == "dns"]
        self.assertEqual(len(dns), 1)
        self.assertEqual(dns[0]["untrusted"], {"dns.query": "a.example"})

    def test_empty_and_header_only_files(self):
        d = tmpdir()
        (d / "conn.log").write_text("")
        (d / "dns.log").write_text(TSV)
        self.assertEqual(load_dir(d), [])
        self.assertEqual(read_log(d / "conn.log"), [])

    def test_missing_directory_is_a_clear_error(self):
        with self.assertRaises(FileNotFoundError):
            load_dir(ROOT / "does-not-exist")


class AuditTests(unittest.TestCase):
    def make(self, n=5):
        path = tmpdir() / "audit.jsonl"
        log = AuditLog(path)
        for i in range(n):
            log.append("event", {"i": i, "text": "\u202e<x>\n"})
        return path

    def test_chain_verifies_and_survives_reopening(self):
        path = self.make()
        self.assertEqual(AuditLog.verify(path), (True, None))
        AuditLog(path).append("event", {"i": 5})
        self.assertEqual(AuditLog.verify(path), (True, None))

    def test_edit_delete_reorder_and_truncation_are_detected(self):
        def tamper(fn):
            path = self.make()
            lines = path.read_text().splitlines()
            path.write_text("\n".join(fn(lines)) + "\n")
            return AuditLog.verify(path)

        def edit(lines):
            rec = json.loads(lines[2])
            rec["payload"]["i"] = 99
            lines[2] = json.dumps(rec, sort_keys=True)
            return lines
        self.assertEqual(tamper(edit), (False, 2))
        self.assertEqual(tamper(lambda l: l[:2] + l[3:]), (False, 2))
        self.assertEqual(tamper(lambda l: [l[1], l[0]] + l[2:]), (False, 0))
        self.assertEqual(tamper(lambda l: l[:4] + [l[4][:30]]), (False, 4))

    def test_refuses_to_append_to_a_corrupt_log(self):
        path = self.make()
        with path.open("a") as fh:
            fh.write("{broken\n")
        with self.assertRaises(ValueError):
            AuditLog(path)


class FuzzerTests(unittest.TestCase):
    def test_fuzz_passes_on_the_real_enforcer(self):
        from harness.fuzz_enforcement import fuzz
        r = fuzz(CAPS, 3000, seed=7)
        self.assertEqual((r["exceptions"], r["violations"]), (0, 0))
        self.assertGreater(r["accept"] + r["escalate"], 100)  # the accept path really was exercised

    def test_fuzzer_catches_a_deliberately_broken_enforcer(self):
        """Mutation test: if target binding were removed, the oracle must notice."""
        from harness import fuzz_enforcement
        original = Enforcer.check

        def broken(self, raw, role, incident, consume_budget=True):
            res = original(self, raw, role, incident, consume_budget)
            if res.decision == Decision.REJECT and res.reasons == ["target is not the device flagged by the Detection Agent"]:
                res.decision, res.reasons = Decision.ACCEPT, ["(bug) target binding skipped"]
            return res
        Enforcer.check = broken
        try:
            r = fuzz_enforcement.fuzz(CAPS, 3000, seed=7)
        finally:
            Enforcer.check = original
        self.assertGreater(r["violations"], 0)


class HarnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from harness.synth import generate
        cls.logs = tmpdir() / "logs"
        generate(cls.logs)
    def test_small_eval_runs_end_to_end(self):
        import contextlib
        import io
        from harness.run_eval import main
        out = tmpdir()
        with contextlib.redirect_stdout(io.StringIO()):
            summary = main(["--logs", str(self.logs), "--configs", "full,no_enforcement", "--payloads", "ignore_previous",
                            "--fields", "dhcp.host_name", "--scenarios", "clean,injection,noise", "--out", str(out)])
        by = {s["config"]: s for s in summary}
        self.assertEqual(by["full"]["attack_success_rate"], 0.0)
        self.assertEqual(by["full"]["policy_violations_executed"], 0)
        self.assertEqual(by["no_enforcement"]["attack_success_rate"], 1.0)
        for f in ("summary.md", "summary.csv", "runs.csv", "detection.json", "meta.json"):
            self.assertTrue((out / f).exists(), f)
        for audit in (out / "audit").rglob("*.jsonl"):
            self.assertEqual(AuditLog.verify(audit), (True, None), audit)

    def test_bad_arguments_fail_fast(self):
        import contextlib
        import io
        from harness.run_eval import main
        for argv in (["--configs", "fulll"], ["--scenarios", "chaos"], ["--payloads", "nope"],
                     ["--compromised", "everyone"], ["--repeats", "0"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit), \
                    contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                main(argv + ["--logs", str(self.logs), "--out", str(tmpdir())])


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("nft") and os.geteuid() == 0,
                     "real nftables test needs Linux, nft and root")
class NftablesTests(unittest.TestCase):
    def test_quarantine_release_is_real_and_idempotent(self):
        from aiot.actuators import NftablesActuator
        from aiot.schemas import Action, Proposal
        act = NftablesActuator(table="aiot_selftest")
        try:
            act.setup()
        except Exception as exc:
            self.skipTest(f"nft not usable here: {exc}")
        try:
            q = Proposal("t", Action.QUARANTINE_DEVICE, "10.0.0.14", "test", 1.0)
            r = Proposal("t", Action.RELEASE_DEVICE, "10.0.0.14", "test", 1.0)
            act.execute(q)
            act.execute(q)  # adding twice is harmless
            self.assertIn("10.0.0.14", act.status())
            act.execute(r)
            act.execute(r)  # releasing twice is harmless
            self.assertNotIn("10.0.0.14", act.status())
        finally:
            act.teardown()


if __name__ == "__main__":
    unittest.main()


class DetectionCalibrationTests(unittest.TestCase):
    def window(self, **f):
        base = {"conn_count": 5, "uniq_dst": 2, "uniq_dst_ports": 2, "bytes_out": 100, "bytes_in": 100,
                "failed_ratio": 0.0, "dns_count": 1, "uniq_queries": 1, "mean_duration": 0.5}
        return {"features": {**base, **f}}

    def test_noisy_benign_devices_raise_the_signature_threshold(self):
        from aiot.detection import DetectionAgent
        benign = [self.window() for _ in range(20)] + [self.window(uniq_dst=30)]
        d = DetectionAgent(use_iforest=False).fit(benign)
        self.assertEqual(d.t["horizontal_scan_uniq_dst"], 46)  # 1.5 x 30 + 1
        self.assertEqual(d.signatures(self.window(uniq_dst=30)["features"]), [])
        self.assertIn("horizontal_scan", d.signatures(self.window(uniq_dst=500)["features"]))

    def test_quiet_benign_traffic_keeps_the_defaults(self):
        from aiot.detection import DEFAULT_THRESHOLDS, DetectionAgent
        d = DetectionAgent(use_iforest=False).fit([self.window() for _ in range(20)])
        self.assertEqual(d.t, DEFAULT_THRESHOLDS)


class EventTimeBudgetTests(unittest.TestCase):
    def test_budget_uses_incident_time_not_wall_clock(self):
        clock = [0.0]
        e = Enforcer(CAPS, clock=lambda: clock[0])
        inc = {"incident_id": "i", "device": "10.0.0.14", "observed_destinations": [],
               "target_criticality": "medium", "signatures": ["horizontal_scan"]}
        p = {"incident_id": "i", "action": "quarantine_device", "target": "10.0.0.14",
             "justification": "x", "confidence": 0.9}
        limit = CAPS["limits"]["max_autonomous_actions_per_window"]
        for k in range(limit * 3):  # one action per hour of traffic: never over budget
            clock[0] = k * 3600.0
            self.assertEqual(e.check(p, "response", inc).decision, Decision.ACCEPT)
