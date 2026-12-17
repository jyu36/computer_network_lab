"""Check combined evidence rules and prevent unknowns/errors from becoming proof."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

from Helpers.combined_environment import CombinedEnvironment, verify_combined_case
from Helpers.netplumber_snapshot import compile_snapshot
from Helpers.topology import NetworkConfiguration
from Helpers.results import BehaviorFailure
from run_combined_mutations import detects_intended_bug
from test_netplumber_adapter import fixture
from verify_netplumber import run_plan


class CombinedChecks(unittest.TestCase):
    def merged(self, snapshot_status="INCONCLUSIVE", kinds=("controller",), prior="PASS", complete=True):
        environment = SimpleNamespace(execution_complete=complete, execution_checks=6,
                                      unverified_properties=set())
        result = {"status": prior}
        def formal(env, row):
            row.update(snapshot_verification_status=snapshot_status, unresolved_kinds=list(kinds),
                       netplumber_counts={"PASS": 5, "FAIL": 0, "INCONCLUSIVE": 1})
            if row["status"] == "PASS":
                row["status"] = snapshot_status
        with patch("Helpers.combined_environment.verify_case", side_effect=formal):
            verify_combined_case(environment, result)
        return result

    def test_execution_pass_does_not_relabel_unknown_as_formal_pass(self):
        result = self.merged()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["execution_status"], "PASS")
        self.assertEqual(result["snapshot_verification_status"], "INCONCLUSIVE")
        self.assertEqual(result["netplumber_counts"]["INCONCLUSIVE"], 1)
        self.assertEqual(result["assurance"], "EXECUTION_PASS_WITH_PARTIAL_SNAPSHOT_PROOF")

    def test_unsupported_action_is_not_promoted(self):
        self.assertEqual(self.merged(kinds=["unsupported_action"])["status"], "INCONCLUSIVE")
        self.assertEqual(self.merged(kinds=[])["status"], "INCONCLUSIVE")

    def test_failures_errors_and_incomplete_execution_are_never_promoted(self):
        self.assertEqual(self.merged(prior="FAIL")["status"], "FAIL")
        self.assertEqual(self.merged(snapshot_status="FAIL")["status"], "FAIL")
        self.assertEqual(self.merged(snapshot_status="ERROR")["status"], "ERROR")
        self.assertEqual(self.merged(complete=False)["status"], "ERROR")

    def environment(self):
        cfg = NetworkConfiguration({"name": "combined_control", "host_count": 3})
        options = SimpleNamespace(network_configuration=cfg, stock_controller_mode=False)
        env = CombinedEnvironment(options, {"id": "control", "scenario": "runtime", "blocked": "h2"}, Path("/unused"))
        env.capture_verifier_state = Mock()
        return env

    def test_execution_checks_all_receivers_after_learning(self):
        env = self.environment()
        env.learning_scope_ready = True
        with patch("Helpers.combined_environment.NetworkTestEnvironment.assert_packet_delivery") as packets:
            env.assert_packet_delivery("h1", "h2", ["h2"], True, 3)
        self.assertEqual(packets.call_args.args[3], ["h2", "h3"])
        self.assertEqual(packets.call_args.args[4], {"h2": True, "h3": False})
        self.assertEqual(env.execution_checks, 1)

    def test_failed_packet_check_is_preserved_with_a_post_failure_snapshot(self):
        env = self.environment()
        with patch("Helpers.combined_environment.NetworkTestEnvironment.assert_packet_delivery",
                   side_effect=BehaviorFailure("packet_delivery", "wrong receiver")):
            with self.assertRaises(BehaviorFailure):
                env.assert_packet_delivery("h1", "h2", ["h2"], True)
        self.assertEqual(env.execution_checks, 0)
        env.capture_verifier_state.assert_any_call("after_failed_execution_probe")

    def test_controller_rule_counter_is_not_accepted_as_cached_forwarding(self):
        env = self.environment()
        dump = "cookie=0x0, n_packets=10, priority=0 actions=CONTROLLER:65535"
        with patch("Helpers.environment.run_command", return_value=dump):
            with self.assertRaises(BehaviorFailure) as caught:
                env.forwarding_packet_counts("h1", "h2")
        self.assertEqual(caught.exception.code, "cached_forwarding_missing")

    def test_unknown_destination_flooding_expectations_are_preserved(self):
        env = self.environment()
        with patch("Helpers.combined_environment.NetworkTestEnvironment.assert_packet_delivery") as packets:
            env.assert_packet_delivery("h1", "h2", ["h2", "h3"], {"h2": True, "h3": True}, 1)
        self.assertEqual(packets.call_args.args[4], {"h2": True, "h3": True})

    def test_immediate_policy_snapshot_precedes_checkpoint_probes(self):
        env = self.environment()
        order = []
        env.send_controller_request = Mock(return_value={"complete": True})
        env.capture_verifier_state = lambda reason: order.append((reason, sorted(env.expected_blocked_hosts)))
        env.assess_checkpoint = lambda reason: order.append(("execution", sorted(env.expected_blocked_hosts)))
        env.replace_destination_blocklist(["h2"])
        self.assertEqual(order, [("policy_replacement", ["h2"]), ("execution", ["h2"])])

    def test_checkpoint_exercises_all_pairs_and_preserves_a_settled_snapshot(self):
        env = self.environment()
        env.learning_scope_ready = True
        env.assert_expected_destination_delivery = Mock()
        env.assess_checkpoint("policy_replacement")
        self.assertEqual(env.assert_expected_destination_delivery.call_count, 6)
        env.capture_verifier_state.assert_called_once_with("settled_after_policy_replacement")


class AdapterCoverageChecks(unittest.TestCase):
    def test_explicit_switch_flood_and_in_port_can_be_represented(self):
        _, snapshot = fixture()
        for action in ("FLOOD", "ALL", "IN_PORT"):
            changed = copy.deepcopy(snapshot)
            changed["flows"]["s1"] = "priority=1 actions=" + action
            plan = compile_snapshot(changed)
            self.assertEqual(plan["unknown_actions"], [])
            self.assertTrue(all(not r["unknown_kinds"] for r in plan["rule_map"]))

    def test_unknown_cause_comes_from_the_actual_path(self):
        _, snapshot = fixture()
        plan = compile_snapshot(snapshot)
        plan["queries"] = plan["queries"][:1]
        unknown_rule = next(r for r in plan["rule_map"] if r["unknown_kinds"] == ["controller"])
        rule_id = (unknown_rule["table"] << 32) + unknown_rule["index"]
        np = Mock()
        np.add_source_probe.side_effect = [10, 11, 12, 99]
        np.add_source.return_value = 500
        def dump(socks, path):
            (Path(path) / "flows.json").write_text(json.dumps({"flows": [[500, rule_id, 99]]}))
        np.dump_flows.side_effect = dump
        with tempfile.TemporaryDirectory() as tmp:
            result = run_plan(plan, np, [], Path(tmp))
        self.assertEqual(result[0]["unresolved_kinds"], ["controller"])
        self.assertEqual(result[0]["status"], "INCONCLUSIVE")


class MutantAttributionChecks(unittest.TestCase):
    def test_only_the_intended_symptom_in_the_expected_case_counts(self):
        row = {"id": "runtime_block_and_unblock_cached_destination", "status": "FAIL",
               "failure_code": "packet_delivery", "details": {"expected": 0, "observed": 3}}
        self.assertTrue(detects_intended_bug("cached_policy_bypass", row))
        for change in ({"status": "ERROR"}, {"status": "INCONCLUSIVE"},
                       {"id": "other_case"}, {"failure_code": "assertion"}):
            self.assertFalse(detects_intended_bug("cached_policy_bypass", dict(row, **change)))

    def test_stale_location_requires_an_observed_old_port(self):
        row = {"id": "host_movement_after_cached_forwarding", "status": "FAIL",
               "failure_code": "host_location", "details": {"expected": 4, "observed": 2, "previous_port": 2}}
        self.assertTrue(detects_intended_bug("stale_host_location", row))
        row["details"]["observed"] = None
        self.assertFalse(detects_intended_bug("stale_host_location", row))


if __name__ == "__main__":
    unittest.main()
