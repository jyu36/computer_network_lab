"""Validate generated cases independently of controller execution and generator code."""
import copy
import itertools
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

from generate_coverage import (ACTIONS, ROOT, action_walk, audit_corpus, audit_history,
                               audit_topology, create_corpus, generate_histories,
                               generate_topologies, validate_saved)
from Helpers.environment import NetworkTestEnvironment, load_test_cases
from Helpers.topology import NetworkConfiguration
from cases.trace import test_action_trace as run_trace
from test_history_sequences import PolicyModel
from run_generated_coverage import prepare


class GeneratedCoverageTests(unittest.TestCase):
    def test_all_one_hundred_ordered_pairs_occur_inside_saved_histories(self):
        for seed in (0, 1, 17, 20261217, -9):
            histories = generate_histories(seed)
            actual = [pair for h in histories for pair in zip(
                h["generation"]["actions"], h["generation"]["actions"][1:])]
            self.assertEqual(len(actual), 100)
            self.assertEqual(set(actual), set(itertools.product(ACTIONS, repeat=2)))
            self.assertEqual(len(action_walk(seed)), 101)
            audit_corpus(histories, generate_topologies(seed))

    def test_outputs_are_reproducible_and_do_not_overwrite_a_frozen_corpus(self):
        with tempfile.TemporaryDirectory() as directory:
            first, second = [Path(directory) / name for name in ("first", "second")]
            create_corpus(first, 20261217)
            create_corpus(second, 20261217)
            self.assertEqual({p.name: p.read_bytes() for p in first.iterdir()},
                             {p.name: p.read_bytes() for p in second.iterdir()})
            validate_saved(first)
            with self.assertRaises(FileExistsError):
                create_corpus(first, 20261217)
            changed = json.loads((first / "histories.json").read_text())
            changed[0]["steps"][0]["op"] = "unsupported"
            (first / "histories.json").write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, "file changed"):
                validate_saved(first)

    def test_other_seed_changes_both_sequences_and_physical_ports(self):
        self.assertNotEqual(generate_histories(1), generate_histories(2))
        self.assertNotEqual(generate_topologies(1), generate_topologies(2))

    def test_independent_connectivity_matches_runtime_and_reaches_long_paths(self):
        existing = json.loads((ROOT / "network_configurations.json").read_text())
        for seed in range(30):
            for data in existing + generate_topologies(seed):
                metrics = audit_topology(data)
                config = NetworkConfiguration(data)
                # An adjacency-matrix closure cross-checks both BFS auditing and
                # the runtime topology implementation without reusing their paths.
                size = len(config.switch_names)
                matrix = [[a == b for b in range(size)] for a in range(size)]
                indexes = {s: i for i, s in enumerate(config.switch_names)}
                for a, _, b, _ in config.links:
                    matrix[indexes[a]][indexes[b]] = matrix[indexes[b]][indexes[a]] = True
                for middle in range(size):
                    for a in range(size):
                        for b in range(size):
                            matrix[a][b] |= matrix[a][middle] and matrix[middle][b]
                reachable = 0
                for a, b in itertools.permutations(config.host_names, 2):
                    expected = matrix[indexes[config.attachments[a][0]]][indexes[config.attachments[b][0]]]
                    self.assertEqual(config.hosts_connected(a, b), expected)
                    reachable += expected
                self.assertEqual(metrics["reachable_directed_host_pairs"], reachable)
        metrics = [audit_topology(c) for c in generate_topologies(20261217)]
        self.assertTrue(any(m["maximum_switch_hops"] >= 3 for m in metrics))
        self.assertTrue(any(m["disconnected_directed_host_pairs"] > 0 for m in metrics))

    def test_every_history_replays_on_all_twelve_topologies_in_independent_policy_model(self):
        configurations = json.loads((ROOT / "network_configurations.json").read_text())
        configurations += generate_topologies(20261217)
        for data in configurations:
            config = NetworkConfiguration(data)
            for case in generate_histories(20261217):
                resolved = NetworkTestEnvironment(
                    SimpleNamespace(network_configuration=config), case, Path("/unused")).test_case
                run_trace(PolicyModel(resolved))

    def test_generated_histories_reject_six_faulty_policy_models(self):
        faults = ("union_instead_of_replace", "movement_clears_policy",
                  "invalid_update_clears_policy", "block_source_too", "cached_bypass", "drop_everything")
        histories = generate_histories(20261217)
        for fault in faults:
            detected = []
            for case in histories:
                try:
                    run_trace(PolicyModel(case, fault))
                except AssertionError:
                    detected.append(case["id"])
            self.assertTrue(detected, "Generated suite missed model fault: " + fault)

    def test_repeated_moves_have_available_collision_free_ports_on_every_topology(self):
        configurations = json.loads((ROOT / "network_configurations.json").read_text())
        configurations += generate_topologies(20261217)
        for data in configurations:
            for case in generate_histories(20261217):
                config = NetworkConfiguration(data)
                for action in case["steps"]:
                    if action["op"] != "move":
                        continue
                    host = config.roles[action["host"][1:]]
                    switch, old_port = config.attachments[host]
                    used = {port for attached, port in config.attachments.values() if attached == switch}
                    for a, pa, b, pb in config.links:
                        if a == switch:
                            used.add(pa)
                        if b == switch:
                            used.add(pb)
                    candidates = set(range(1, 65280)) - used
                    new_port = config.unused_port(switch)
                    self.assertEqual(new_port, min(candidates))
                    self.assertNotEqual(new_port, old_port)
                    config.attachments[host] = (switch, new_port)

    def test_independent_history_audit_rejects_wrong_expectations_missing_checks_and_valid_requests(self):
        original = generate_histories(20261217)[0]
        changed = copy.deepcopy(original)
        probe = next(s for s in changed["steps"] if s["op"] == "observe")
        key = next(iter(probe["expect"]))
        probe["expect"][key] = not probe["expect"][key]
        with self.assertRaisesRegex(ValueError, "expectation"):
            audit_history(changed)
        changed = copy.deepcopy(original)
        changed["steps"].pop(next(i for i, s in enumerate(changed["steps"]) if s["op"] == "observe"))
        with self.assertRaisesRegex(ValueError, "Missing intermediate"):
            audit_history(changed)
        changed = copy.deepcopy(original)
        action = next(s for s in changed["steps"] if s["op"] == "policy")
        action.clear()
        action.update(op="invalid_policy", body={"blocked": []})
        with self.assertRaisesRegex(ValueError, "is valid"):
            audit_history(changed)

    def test_topology_audit_rejects_duplicate_ports_cycles_and_incomplete_attachments(self):
        original = generate_topologies(20261217)[0]
        changed = copy.deepcopy(original)
        changed["host_ports"][3] = changed["host_ports"][2]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            audit_topology(changed)
        changed = copy.deepcopy(original)
        changed["switch_links"].append(["s1", 100, "s3", 100])
        with self.assertRaisesRegex(ValueError, "cycle"):
            audit_topology(changed)
        changed = copy.deepcopy(original)
        changed["host_ports"].pop()
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            audit_topology(changed)

    def test_generated_categories_cannot_lie_about_actual_steps(self):
        histories = generate_histories(20261217)
        histories[0]["generation"]["actions"][0] = "bogus"
        with self.assertRaisesRegex(ValueError, "categories"):
            audit_corpus(histories, generate_topologies(20261217))

    def test_saved_cases_load_with_existing_harness_and_matrix_sizes_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "corpus"
            manifest = create_corpus(output, 20261217)
            self.assertEqual(len(load_test_cases(output / "histories.json", "runtime")), 20)
            self.assertEqual(len(load_test_cases(output / "baseline_cases.json", "runtime")), 15)
            self.assertEqual([p["case_executions_per_controller"] for p in manifest["phases"]], [105, 60, 75])
            self.assertEqual(manifest["audit"]["explicit_role_pair_observations_per_topology"], 960)
            self.assertEqual(manifest["audit"]["distinct_invalid_request_bodies"], 7)
            self.assertEqual(manifest["audit"]["policy_blocked_actor_counts"], [0, 1, 2, 3])
            self.assertEqual(set(manifest["audit"]["movement_contexts"]), {
                "move_" + role + "_" + state for role in "ABC" for state in ("blocked", "allowed")})

    def test_launcher_uses_saved_files_and_requires_explicit_valid_topology_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            corpus = Path(directory) / "corpus"
            create_corpus(corpus, 20261217)
            args = (ROOT / "controller_variants/reference_controller.py", Path("/unused/fave"),
                    "/unused/ryu-manager", None)
            plan = prepare(corpus, "generated_histories", ["two_switches_4_hosts"], False, *args)
            self.assertEqual(plan["case_executions"], 20)
            self.assertFalse(plan["generated_during_execution"])
            self.assertIn(str((corpus / "histories.json").resolve()), plan["command"])
            self.assertNotIn("--include-history-cases", plan["command"])
            plan = prepare(corpus, "existing_baseline", [], True, *args)
            self.assertEqual(plan["case_executions"], 105)
            for selection in ([], ["typo"], ["two_switches_4_hosts"] * 2):
                with self.assertRaises(ValueError):
                    prepare(corpus, "generated_histories", selection, False, *args)


if __name__ == "__main__":
    unittest.main()
