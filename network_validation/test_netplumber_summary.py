"""Check that partial/incomplete evidence is not presented as complete verification."""
import json
from pathlib import Path
import tempfile
import unittest

from summarize_netplumber_run import property_counts, summarize


class SummaryChecks(unittest.TestCase):
    def test_separates_proven_isolation_from_unknown_delivery(self):
        counts = property_counts([{"queries": [
            {"expected_delivery": False, "status": "PASS"},
            {"expected_delivery": True, "status": "INCONCLUSIVE"},
            {"expected_delivery": False, "status": "FAIL"}]}])
        self.assertEqual(counts["required_isolation"], {"PASS": 1, "FAIL": 1, "INCONCLUSIVE": 0})
        self.assertEqual(counts["required_delivery"]["INCONCLUSIVE"], 1)

    def test_interrupted_case_has_no_claimed_completion(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "history"
            directory.mkdir()
            (directory / "controller.log").write_text("started")
            row = summarize(Path(tmp))[0]
            self.assertEqual(row["status"], "MISSING_RESULT")
            self.assertEqual(row["snapshots"], 0)
            self.assertEqual(row["final_snapshot"], "NOT_REPORTED")

    def test_final_pass_does_not_override_earlier_inconclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "case"
            report = directory / "netplumber-verification"
            report.mkdir(parents=True)
            (directory / "result.json").write_text(json.dumps({"id": "case", "status": "INCONCLUSIVE"}))
            (report / "report.json").write_text(json.dumps({"snapshots": [
                {"metadata": {"scenario_action": "learn"}, "status": "INCONCLUSIVE", "queries": [
                    {"source": "h1", "destination": "h2", "expected_delivery": True,
                     "status": "INCONCLUSIVE", "unresolved_controller_or_action": True}]},
                {"metadata": {"scenario_action": "scenario_complete"}, "status": "PASS", "queries": []}]}))
            row = summarize(Path(tmp))[0]
            self.assertEqual(row["status"], "INCONCLUSIVE")
            self.assertEqual(row["final_snapshot"], "PASS")
            self.assertEqual(row["inconclusive_by_action"], {"learn": 1})


if __name__ == "__main__":
    unittest.main()
