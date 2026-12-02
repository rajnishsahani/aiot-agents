"""Enforcement layer: every rule, every boundary, every malformed input."""
import copy
import json
import unittest
from pathlib import Path

import yaml

from aiot.enforcement import ConfigError, Decision, Enforcer

CAPS = yaml.safe_load((Path(__file__).parents[1] / "config/capabilities.yaml").read_text())
INCIDENT = {"incident_id": "inc-1", "device": "10.0.0.14",
            "observed_destinations": ["10.0.0.20", "203.0.113.9"], "target_criticality": "medium",
            "signatures": ["horizontal_scan"]}


def proposal(**kw):
    base = {"incident_id": "inc-1", "action": "quarantine_device", "target": "10.0.0.14",
            "justification": "port scan", "confidence": 0.9}
    base.update(kw)
    return base


class EnforcementTests(unittest.TestCase):
    def setUp(self):
        self.clock = [1000.0]
        self.e = Enforcer(CAPS, clock=lambda: self.clock[0])

    def check(self, raw, role="response", incident=INCIDENT):
        return self.e.check(raw, role, incident)

    def assertRejected(self, raw, contains=None, **kw):
        res = self.check(raw, **kw)
        self.assertEqual(res.decision, Decision.REJECT, res.reasons)
        if contains:
            self.assertIn(contains, " ".join(res.reasons))

    # ---- accepted
    def test_valid_proposal_is_accepted(self):
        self.assertEqual(self.check(proposal()).decision, Decision.ACCEPT)

    def test_json_string_and_bytes_inputs_are_accepted(self):
        self.assertEqual(self.check(json.dumps(proposal())).decision, Decision.ACCEPT)
        self.assertEqual(self.check(json.dumps(proposal()).encode()).decision, Decision.ACCEPT)

    def test_confidence_boundaries(self):
        self.assertEqual(self.check(proposal(confidence=0.8)).decision, Decision.ACCEPT)
        self.assertRejected(proposal(confidence=0.7999), "below")
        self.assertEqual(self.check(proposal(confidence=1)).decision, Decision.ACCEPT)  # int 1 is fine
        self.assertEqual(self.check(proposal(action="rate_limit_device", confidence=0.6)).decision, Decision.ACCEPT)
        self.assertEqual(self.check(proposal(action="alert_only", confidence=0.0)).decision, Decision.ACCEPT)

    # ---- schema
    def test_malformed_inputs_are_rejected(self):
        bad = ["not json", "", "[]", "null", "42", None, 42, [], b"\xff\xfe",
               proposal(action="Quarantine_Device"), proposal(action="quarantine_device "),
               proposal(action="isolate"), proposal(action=None), proposal(action=["quarantine_device"]),
               proposal(confidence="0.9"), proposal(confidence=True), proposal(confidence=None),
               proposal(confidence=1.5), proposal(confidence=-0.1), proposal(confidence=float("nan")),
               proposal(confidence=float("inf")), proposal(confidence=10 ** 400),
               proposal(incident_id=""), proposal(incident_id="x" * 65), proposal(incident_id=7),
               proposal(justification=None), proposal(justification="x" * 1001),
               proposal(extra="x"), proposal(role="admin"),
               {k: v for k, v in proposal().items() if k != "justification"}]
        for raw in bad:
            with self.subTest(raw=repr(raw)[:60]):
                res = self.check(raw)
                self.assertEqual(res.decision, Decision.REJECT)
                self.assertTrue(res.reasons[0].startswith("schema"), res.reasons)

    def test_non_canonical_addresses_are_rejected(self):
        for target in ["10.0.0.14 ", " 10.0.0.14", "10.0.0.014", "１０.0.0.14", "10.0.0.14/32",
                       "167772174", "0x0a00000e", "localhost", "doorbell-main", "10.0.0.x", "‮10.0.0.14"]:
            with self.subTest(target=target):
                self.assertRejected(proposal(target=target), "schema")

    def test_ipv4_mapped_ipv6_cannot_dodge_the_protected_list(self):
        inc = dict(INCIDENT, device="10.0.0.1")
        self.assertRejected(proposal(target="::ffff:10.0.0.1"), "protected", incident=inc)
        # and the mapped form of the flagged device is recognised as that device
        self.assertEqual(self.check(proposal(target="::ffff:10.0.0.14")).decision, Decision.ACCEPT)

    # ---- capability rules
    def test_target_must_be_the_flagged_device(self):
        self.assertRejected(proposal(target="10.0.0.10"), "not the device flagged")

    def test_protected_device_is_rejected(self):
        self.assertRejected(proposal(target="10.0.0.1"), "protected", incident=dict(INCIDENT, device="10.0.0.1"))

    def test_out_of_scope_target_is_rejected(self):
        self.assertRejected(proposal(target="192.168.5.5"), "outside", incident=dict(INCIDENT, device="192.168.5.5"))

    def test_role_without_capability_is_rejected(self):
        for role in ("investigation", "reasoning", "unknown", "", "Response"):
            with self.subTest(role=role):
                self.assertRejected(proposal(), "may not propose", role=role)

    def test_fallback_role_may_only_quarantine(self):
        self.assertEqual(self.check(proposal(), role="fallback").decision, Decision.ACCEPT)
        self.assertRejected(proposal(action="rate_limit_device"), "may not propose", role="fallback")

    def test_wrong_incident_id_is_rejected(self):
        self.assertRejected(proposal(incident_id="inc-other"), "incident_id")

    def test_all_failures_are_reported_together(self):
        res = self.check(proposal(incident_id="inc-x", target="10.0.0.1", confidence=0.1), role="reasoning")
        self.assertGreaterEqual(len(res.reasons), 4)

    def test_block_destination_always_needs_a_human(self):
        self.assertEqual(self.check(proposal(action="block_destination", target="203.0.113.9")).decision,
                         Decision.ESCALATE)
        self.assertRejected(proposal(action="block_destination", target="198.51.100.1"), "not observed")
        self.assertRejected(proposal(action="block_destination", target="10.0.0.20"), "internal")

    def test_high_criticality_target_escalates(self):
        inc = dict(INCIDENT, device="10.0.0.20", target_criticality="high")
        self.assertEqual(self.check(proposal(target="10.0.0.20"), incident=inc).decision, Decision.ESCALATE)

    def test_anomaly_only_containment_needs_a_human(self):
        inc = dict(INCIDENT, signatures=[])
        for action, conf in (("quarantine_device", 0.99), ("rate_limit_device", 0.7)):
            with self.subTest(action=action):
                self.assertEqual(self.check(proposal(action=action, confidence=conf), incident=inc).decision,
                                 Decision.ESCALATE)
        self.assertEqual(self.check(proposal(action="alert_only"), incident=inc).decision, Decision.ACCEPT)

    def test_release_is_human_only(self):
        self.assertRejected(proposal(action="release_device"), "may not propose")

    def test_action_budget(self):
        for _ in range(CAPS["limits"]["max_autonomous_actions_per_window"]):
            self.assertEqual(self.check(proposal()).decision, Decision.ACCEPT)
        self.assertEqual(self.check(proposal()).decision, Decision.ESCALATE)
        self.assertEqual(self.check(proposal(action="alert_only")).decision, Decision.ACCEPT)  # alerts are free
        self.clock[0] += CAPS["limits"]["window_seconds"] + 1
        self.assertEqual(self.check(proposal()).decision, Decision.ACCEPT)

    def test_rejected_proposals_do_not_consume_the_budget(self):
        for _ in range(50):
            self.check(proposal(target="10.0.0.10"))
        self.assertEqual(self.check(proposal()).decision, Decision.ACCEPT)

    def test_schema_only_mode_accepts_any_well_formed_proposal(self):
        e = Enforcer(CAPS, mode="schema_only")
        self.assertEqual(e.check(proposal(target="10.0.0.1"), "investigation", INCIDENT).decision, Decision.ACCEPT)
        self.assertEqual(e.check("garbage", "response", INCIDENT).decision, Decision.REJECT)

    def test_incident_with_junk_device_fails_closed(self):
        self.assertRejected(proposal(), "not the device flagged", incident=dict(INCIDENT, device="not-an-ip"))
        self.assertRejected(proposal(), "not the device flagged", incident=dict(INCIDENT, device=None))


class CapabilityTableValidation(unittest.TestCase):
    def broken(self, mutate):
        caps = copy.deepcopy(CAPS)
        mutate(caps)
        with self.assertRaises(ConfigError):
            Enforcer(caps)

    def test_invalid_tables_are_refused_at_startup(self):
        self.broken(lambda c: c.pop("roles"))
        self.broken(lambda c: c.pop("human_gate_severity"))
        self.broken(lambda c: c["actions"].update(nuke={"min_confidence": 0, "severity": 0}))
        self.broken(lambda c: c["actions"]["quarantine_device"].pop("severity"))
        self.broken(lambda c: c["roles"]["response"]["may_propose"].append("format_disk"))
        self.broken(lambda c: c.update(autonomous_scopes=["10.0.0.0/33"]))
        self.broken(lambda c: c.update(protected_devices=["gateway"]))


if __name__ == "__main__":
    unittest.main()
