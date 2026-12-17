"""Translator checks and opt-in real-engine controls; never fake a verifier PASS."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from Helpers.netplumber_snapshot import make_snapshot, compile_snapshot, classify
from Helpers.topology import NetworkConfiguration, host_mac_address


ROOT = Path(__file__).resolve().parent
FAVE = os.environ.get("NETPLUMBER_FAVE_ROOT")


def fixture(two_switches=False, blocked=False):
    data = {"name": "adapter_control", "host_count": 3}
    if two_switches:
        data.update(switches=["s1", "s2"], host_switches=["s1", "s2", "s1"],
                    host_ports=[1, 1, 2], switch_links=[["s1", 3, "s2", 2]])
    cfg = NetworkConfiguration(data)
    ports = {sw: set() for sw in cfg.switch_names}
    for sw, port in cfg.attachments.values():
        ports[sw].add(port)
    for a, pa, b, pb in cfg.links:
        ports[a].add(pa)
        ports[b].add(pb)
    flows, desc = {}, {}
    for sw in cfg.switch_names:
        rows = ["priority=0 actions=CONTROLLER:65535"]
        for ingress in sorted(ports[sw]):
            for host in cfg.host_names:
                egress = cfg.port_toward_host(sw, host)
                if egress is not None and egress != ingress:
                    rows.append("priority=100,in_port=%d,dl_dst=%s actions=output:%d" %
                                (ingress, host_mac_address(host), egress))
        if blocked:
            rows.append("priority=200,dl_dst=%s actions=drop" % host_mac_address("h2"))
        flows[sw] = "\n".join(rows)
        desc[sw] = "\n".join(" %d(%s-eth%d):\n config: 0\n state: 0" % (p, sw, p)
                               for p in sorted(ports[sw]))
    return cfg, make_snapshot(cfg, flows, desc, ["h2"] if blocked else [])


class TranslationChecks(unittest.TestCase):
    def test_exact_endpoint_headers_and_all_ordered_pairs(self):
        _, snapshot = fixture(blocked=True)
        plan = compile_snapshot(snapshot)
        self.assertEqual(plan["header_bytes"], 12)
        self.assertEqual(len(plan["queries"]), 6)
        self.assertTrue(all(len(q["header"]) == 96 for q in plan["queries"]))
        self.assertEqual(sum(not q["expected_delivery"] for q in plan["queries"]), 2)

    def test_drop_precedes_cached_forwarding(self):
        _, snapshot = fixture(blocked=True)
        plan = compile_snapshot(snapshot)
        for table in plan["tables"]:
            self.assertEqual(table["rules"][0][3], [])
        by_table = {}
        for rule in plan["rule_map"]:
            by_table.setdefault(rule["table"], []).append(rule["priority"])
        self.assertTrue(all(v == sorted(v, reverse=True) for v in by_table.values()))

    def test_movement_exports_live_attachments(self):
        cfg, old = fixture()
        cfg.attachments["h2"] = ("s1", 4)
        fresh = make_snapshot(cfg, old["flows"], old["ports"], [])
        self.assertEqual(fresh["configuration"]["host_ports"], [1, 4, 3])
        self.assertNotIn("host_ports", cfg.data)

    def test_unsupported_match_is_error_not_drop(self):
        _, snapshot = fixture()
        snapshot["flows"]["s1"] += "\npriority=500,tcp actions=drop"
        with self.assertRaisesRegex(ValueError, "Unsupported match"):
            compile_snapshot(snapshot)

    def test_missing_live_ports_is_error(self):
        _, snapshot = fixture()
        snapshot["ports"]["s1"] = ""
        with self.assertRaisesRegex(ValueError, "Missing live"):
            compile_snapshot(snapshot)

    def test_equal_priority_overlap_is_error(self):
        _, snapshot = fixture()
        snapshot["flows"]["s1"] += "\npriority=100 actions=drop"
        with self.assertRaisesRegex(ValueError, "equal-priority"):
            compile_snapshot(snapshot)

    def test_unknown_is_not_a_verified_block_and_leak_is_failure(self):
        blocked = {"destination": "h2", "expected_delivery": False}
        self.assertEqual(classify(blocked, [], True), "INCONCLUSIVE")
        self.assertEqual(classify(blocked, ["h2"], True), "FAIL")
        allowed = dict(blocked, expected_delivery=True)
        self.assertEqual(classify(allowed, ["h3"], False), "FAIL")

    def test_multiswitch_plan(self):
        _, snapshot = fixture(two_switches=True)
        plan = compile_snapshot(snapshot)
        self.assertEqual(len(plan["tables"]), 5)
        self.assertEqual(len(plan["queries"]), 6)


@unittest.skipUnless(FAVE, "Set NETPLUMBER_FAVE_ROOT to run actual engine controls")
class RealEngineControls(unittest.TestCase):
    def run_snapshot(self, snapshot, expected):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.netplumber.json"
            path.write_text(json.dumps(snapshot))
            output = Path(tmp) / "result"
            process = subprocess.run(
                [sys.executable, str(ROOT / "verify_netplumber.py"), "--snapshot", str(path),
                 "--fave-root", FAVE, "--output", str(output)],
                capture_output=True, text=True, timeout=45)
            self.assertTrue((output / "report.json").exists(), process.stdout + process.stderr)
            report = json.loads((output / "report.json").read_text())
            self.assertEqual(report["snapshots"][0]["status"], expected, report)
            self.assertEqual(process.returncode, {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[expected], report)
            return report

    def test_allowed_single_switch(self):
        self.run_snapshot(fixture()[1], "PASS")

    def test_blocking_overrides_cache(self):
        self.run_snapshot(fixture(blocked=True)[1], "PASS")

    def test_lower_priority_block_is_detected(self):
        _, snapshot = fixture(blocked=True)
        snapshot["flows"]["s1"] = snapshot["flows"]["s1"].replace("priority=200", "priority=50")
        self.run_snapshot(snapshot, "FAIL")

    def test_wrong_receiver_is_detected(self):
        _, snapshot = fixture()
        snapshot["flows"]["s1"] = snapshot["flows"]["s1"].replace(
            "in_port=1,dl_dst=00:00:00:00:00:02 actions=output:2",
            "in_port=1,dl_dst=00:00:00:00:00:02 actions=output:3")
        self.run_snapshot(snapshot, "FAIL")

    def test_stale_port_after_movement_is_detected(self):
        cfg, snapshot = fixture()
        cfg.attachments["h2"] = ("s1", 4)
        snapshot = make_snapshot(cfg, snapshot["flows"], snapshot["ports"], [])
        snapshot["ports"]["s1"] = "\n".join(
            " %d(s1-eth%d):\n config: 0\n state: 0" % (p, p) for p in (1, 3, 4))
        self.run_snapshot(snapshot, "FAIL")

    def test_controller_decisions_remain_unknown(self):
        _, snapshot = fixture()
        snapshot["flows"]["s1"] = "priority=0 actions=CONTROLLER:65535"
        report = self.run_snapshot(snapshot, "INCONCLUSIVE")
        queries = report["snapshots"][0]["queries"]
        self.assertTrue(all(q["unresolved_kinds"] == ["controller"] for q in queries))

    def test_allowed_across_two_switches(self):
        self.run_snapshot(fixture(two_switches=True)[1], "PASS")


if __name__ == "__main__":
    unittest.main()
