"""Exercise the actual scenario dispatcher and history files without Mininet."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from Helpers.environment import NetworkTestEnvironment
from Helpers.netplumber_environment import NetPlumberEnvironment, verify_case
from Helpers.topology import NetworkConfiguration, host_mac_address


ROOT = Path(__file__).resolve().parent


class ScenarioFlowChecks(unittest.TestCase):
    def exercise(self, case):
        cfg = NetworkConfiguration({"name": "flow_control", "host_count": 3})
        options = SimpleNamespace(network_configuration=cfg, stock_controller_mode=False,
                                  max_host_pairs=0, pair_seed=0)
        environment = NetPlumberEnvironment(options, case, Path("/unused-test-evidence"))
        environment.send_test_packets = Mock()
        environment.save_network_snapshot = Mock()
        captures = []
        environment.capture_verifier_state = lambda reason: captures.append(
            (reason, sorted(environment.expected_blocked_hosts), dict(cfg.attachments)))
        server = {"blocked": [host_mac_address(h) for h in environment.expected_blocked_hosts]}
        requests = []
        moved_port = [None]

        def request(self, method, api_endpoint, json_body=None, expected_http_status=200):
            requests.append((method, api_endpoint, json_body, expected_http_status))
            if method == "PUT" and api_endpoint == "policy" and expected_http_status == 200:
                server["blocked"] = list(json_body["blocked"])
            if api_endpoint == "status":
                return {"blocked": server["blocked"], "errors": [], "learned": {
                    "1": {host_mac_address(h): port for h, (_, port) in cfg.attachments.items()}}}
            return {"complete": True}

        def ovs(command, **kwargs):
            if command[:2] == ["ovs-vsctl", "set"]:
                moved_port[0] = int(command[-1].split("=")[1])
            return str(moved_port[0])

        with patch.object(NetworkTestEnvironment, "send_controller_request", request), \
             patch("Helpers.environment.run_command", side_effect=ovs), \
             patch.object(NetworkTestEnvironment, "assert_forwarding_table_behavior",
                          side_effect=AssertionError("Old table oracle must not run")), \
             patch("Helpers.packet_observer.PacketObserver.assert_packet_delivery",
                   side_effect=AssertionError("Packet oracle must not run")):
            environment.run_test_scenario()
        return environment, captures, requests

    def test_all_six_existing_histories_preserve_policy_actions(self):
        cases = json.loads((ROOT / "history_sequences/current_capabilities.json").read_text())
        for case in cases:
            with self.subTest(case=case["id"]):
                env, captures, requests = self.exercise(case)
                expected = [sorted(step["blocked"]) for step in env.test_case["steps"] if step["op"] == "policy"]
                observed = [hosts for reason, hosts, _ in captures if reason == "policy_replacement"]
                self.assertEqual(observed, expected)
                self.assertEqual(sum(reason == "host_moved" for reason, _, _ in captures),
                                 sum(step["op"] == "move" for step in env.test_case["steps"]))
                self.assertEqual(sum(reason == "invalid_policy_rejected" for reason, _, _ in captures),
                                 sum(step["op"] == "invalid_policy" for step in env.test_case["steps"]))
                self.assertEqual(captures[-1][0], "scenario_complete")

    def test_original_blocking_movement_runtime_and_invalid_cases_use_snapshot_oracle(self):
        cases = json.loads((ROOT / "development_cases.json").read_text())
        for case in cases:
            if case["scenario"] in {"static", "static_unknown", "move", "move_block", "runtime", "invalid"}:
                with self.subTest(case=case["id"]):
                    env, captures, _ = self.exercise(case)
                    self.assertTrue(captures)
                    self.assertFalse(env.unverified_properties)

    def test_known_and_ping_do_not_fabricate_counter_or_packet_verification(self):
        for scenario in ("known", "ping"):
            env, captures, _ = self.exercise({"id": scenario, "scenario": scenario})
            self.assertTrue(env.unverified_properties)
            self.assertTrue(captures)

    def test_cli_selects_fifteen_existing_cases(self):
        run = subprocess.run([sys.executable, str(ROOT / "run_network_tests.py"),
                              "--controller", "unused.py", "--oracle", "netplumber",
                              "--include-history-cases", "--configuration", "single_switch_3_hosts",
                              "--plan"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        plan = json.loads(run.stdout)
        self.assertEqual(len(plan["cases"]), 15)
        self.assertIn("history_policy_replacement", plan["cases"])

    def test_no_snapshot_is_an_error(self):
        env = SimpleNamespace(evidence_directory=Path("/unused"), unverified_properties=set(),
                              verifier_snapshots=[])
        result = {"status": "PASS"}
        verify_case(env, result)
        self.assertEqual(result["status"], "ERROR")

    def merge_report(self, entries, unverified=(), original_status="PASS"):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            output = directory / "netplumber-verification"
            output.mkdir()
            (output / "report.json").write_text(json.dumps({"snapshots": entries}))
            env = SimpleNamespace(evidence_directory=directory, unverified_properties=set(unverified),
                                  verifier_snapshots=[directory / "state.netplumber.json"],
                                  options=SimpleNamespace(fave_root="/not-executed"))
            process = Mock(returncode=0)
            process.communicate.return_value = ("fake subprocess transport; verdict supplied by fixture", None)
            result = {"status": original_status}
            with patch("Helpers.netplumber_environment.subprocess.Popen", return_value=process):
                verify_case(env, result)
            return result

    def test_partial_property_coverage_cannot_become_case_pass(self):
        result = self.merge_report([{"status": "PASS", "counts": {"PASS": 6}}],
                                   unverified=["Packet-Out flooding"])
        self.assertEqual(result["status"], "INCONCLUSIVE")
        self.assertEqual(result["netplumber_counts"]["PASS"], 6)

    def test_definite_verifier_failure_is_not_hidden_by_unknown_queries(self):
        result = self.merge_report([{"status": "FAIL", "counts": {"FAIL": 1, "INCONCLUSIVE": 5}}],
                                   unverified=["Packet-Out flooding"])
        self.assertEqual(result["status"], "FAIL")

    def test_incomplete_analysis_and_prior_api_failure_cannot_become_pass(self):
        self.assertEqual(self.merge_report([])["status"], "ERROR")
        result = self.merge_report([{"status": "PASS", "counts": {"PASS": 6}}], original_status="FAIL")
        self.assertEqual(result["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
