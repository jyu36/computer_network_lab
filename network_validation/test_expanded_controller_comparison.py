"""Check paired-source selection, matrix sizes and evidence-based completion."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
import sys
from types import SimpleNamespace
from unittest.mock import patch

from run_controller_comparison import REPO, ROOT, PHASES, build_plan, collect, save, run_job, write_status
from run_generated_coverage import experiment_home


class ControllerComparisonTests(unittest.TestCase):
    def test_sudo_uses_invoking_users_home_for_verifier_and_ryu(self):
        with patch("run_generated_coverage.os.geteuid", return_value=0), patch.dict(
                "os.environ", {"SUDO_USER": "student"}), patch("pwd.getpwnam",
                return_value=SimpleNamespace(pw_dir="/home/student")):
            self.assertEqual(experiment_home(), Path("/home/student"))
        with patch("run_generated_coverage.os.geteuid", return_value=1000), patch(
                "run_generated_coverage.Path.home", return_value=Path("/home/normal")):
            self.assertEqual(experiment_home(), Path("/home/normal"))

    def plan(self, output, phases=PHASES, manifest=None):
        return build_plan(manifest or REPO / "controller_refactoring/paired_evaluation.json",
                          ROOT / "generated/coverage_v1", list(phases), Path("/unused/fave"),
                          "/unused/ryu-manager", output)

    def test_all_eight_receive_identical_240_case_matrix(self):
        plan = self.plan(Path("/unused/results"))
        self.assertEqual(len(plan["sources"]), 8)
        self.assertEqual(len(plan["jobs"]), 120)
        self.assertEqual(plan["planned_case_executions"], 1920)
        self.assertEqual(len({j["id"] for j in plan["jobs"]}), 120)
        matrices = {}
        for name in plan["sources"]:
            matrices[name] = {(j["phase"], j["configuration"], case)
                              for j in plan["jobs"] if j["controller"] == name for case in j["cases"]}
        self.assertTrue(all(len(matrix) == 240 for matrix in matrices.values()))
        self.assertTrue(all(matrix == next(iter(matrices.values())) for matrix in matrices.values()))
        self.assertIn("Helpers/combined_environment.py", plan["evaluator_source_sha256"])

    def test_single_phase_is_supported(self):
        plan = self.plan(Path("/unused/results"), ["generated_histories"])
        self.assertEqual(len(plan["jobs"]), 24)
        self.assertEqual(plan["planned_case_executions"], 480)

    def test_original_only_scope_excludes_all_generated_scenarios_and_topologies(self):
        plan = self.plan(Path("/unused/results"), ["existing_baseline"])
        self.assertEqual(len(plan["jobs"]), 56)
        self.assertEqual(plan["planned_case_executions"], 840)
        self.assertTrue(all(len(j["cases"]) == 15 for j in plan["jobs"]))
        self.assertTrue(all(not case.startswith("generated_") for j in plan["jobs"] for case in j["cases"]))
        self.assertTrue(all(not j["configuration"].startswith("generated_") for j in plan["jobs"]))
        self.assertTrue(all("--stop-on-error" in j["command"] for j in plan["jobs"]))

    def test_missing_pair_duplicate_or_wrong_hash_is_rejected(self):
        original = json.loads((REPO / "controller_refactoring/paired_evaluation.json").read_text())
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "manifest.json"
            for mode in ("missing", "duplicate", "changed_hash"):
                changed = copy.deepcopy(original)
                if mode == "missing":
                    changed["controllers"].pop()
                elif mode == "duplicate":
                    changed["controllers"][0] = changed["controllers"][1]
                else:
                    changed["controllers"][0]["sha256"] = "0" * 64
                manifest.write_text(json.dumps(changed))
                with self.assertRaises(ValueError):
                    self.plan(Path("/unused/results"), ["existing_baseline"], manifest)

    def test_completion_needs_complete_case_evidence_and_consistent_exit_code(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            evidence = target / "timestamp"
            evidence.mkdir()
            summary = evidence / "summary.json"
            job = {"output": str(target), "configuration": "config", "cases": ["one", "two"]}
            rows = [{"configuration": "config", "id": name, "status": "PASS"} for name in job["cases"]]
            summary.write_text(json.dumps(rows))
            self.assertEqual(collect(job, 0)["suite_outcome"], "PASS")
            self.assertEqual(collect(job, 1)["suite_outcome"], "INVALID")
            rows[0]["status"] = "FAIL"
            summary.write_text(json.dumps(rows))
            self.assertEqual(collect(job, 1)["suite_outcome"], "FAIL")
            for bad in ("ERROR", "INCONCLUSIVE", "NOT_RUN"):
                rows[0]["status"] = bad
                summary.write_text(json.dumps(rows))
                self.assertEqual(collect(job, 2)["suite_outcome"], "INVALID")
            summary.write_text(json.dumps(rows[:1]))
            self.assertEqual(collect(job, 1)["suite_outcome"], "INVALID")
            summary.write_text('{"interrupted":')
            self.assertEqual(collect(job, 0)["suite_outcome"], "INVALID")
            summary.write_text(json.dumps([{"missing": "case fields"}]))
            self.assertEqual(collect(job, 0)["suite_outcome"], "INVALID")

    def test_report_is_replaceable_without_leaving_partial_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            save(path, {"complete": False})
            save(path, {"complete": True})
            self.assertEqual(json.loads(path.read_text()), {"complete": True})
            self.assertFalse(path.with_suffix(".tmp").exists())

    def test_stopped_status_replaces_running_status(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            write_status(output, "RUNNING", "job one")
            self.assertTrue((output / "STATUS.txt").read_text().startswith("RUNNING\n"))
            write_status(output, "STOPPED_ERROR", "startup exception")
            text = (output / "STATUS.txt").read_text()
            self.assertTrue(text.startswith("STOPPED_ERROR\n"))
            self.assertIn("startup exception", text)
            self.assertFalse((output / "STATUS.tmp").exists())

    def test_job_runs_child_and_preserves_previous_attempt_before_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "job"
            script = ("import json,sys; from pathlib import Path; "
                      "p=Path(sys.argv[1])/'stamp'; p.mkdir(); "
                      "(p/'summary.json').write_text(json.dumps(["
                      "{'configuration':'config','id':'case','status':'PASS'}])); print('done')")
            job = {"output": str(target), "configuration": "config", "cases": ["case"],
                   "command": [sys.executable, "-c", script, str(target)]}
            self.assertEqual(run_job(job)["suite_outcome"], "PASS")
            self.assertEqual(run_job(job)["suite_outcome"], "PASS")
            self.assertTrue((target.with_name("job.previous_01") / "stamp/summary.json").is_file())


if __name__ == "__main__":
    unittest.main()
