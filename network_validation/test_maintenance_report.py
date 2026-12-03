"""Check maintenance evidence aggregation without running Ryu or Mininet."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

MODULE_PATH = Path(__file__).resolve().parents[1] / 'controller_simplification/evaluate_maintenance.py'
SPEC = importlib.util.spec_from_file_location('maintenance_report', MODULE_PATH)
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)


class MaintenanceReportTests(unittest.TestCase):
    def test_structure_counts_are_defined_and_starting_sources_are_frozen(self):
        records = REPORT.build_records()
        self.assertEqual([row['controller'] for row in records], ['attempt_01', 'attempt_02', 'attempt_05'])
        for row in records:
            self.assertEqual(row['controller_path'], 'week_three/PASS_%s/runtime/controller.py' % row['controller'])
        self.assertEqual(len(REPORT.trajectory_metrics(REPORT.DEFAULT_MANIFEST)), 12)
        for record in records:
            self.assertEqual(record['delta_physical_lines'], record['physical_lines'] - record['baseline_physical_lines'])
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'example.py'
            source.write_text('# comment\n\ndef f(x):\n    """Docstring."""\n    if x and x > 1:\n        for y in x:\n            pass\n')
            counts = REPORT.structure(source)
            self.assertEqual(counts['physical_lines'], 7)
            self.assertEqual(counts['nonblank_noncomment_lines'], 5)
            self.assertEqual(counts['functions'], 1)
            self.assertEqual(counts['if_statements'], 1)
            self.assertEqual(counts['boolean_operators'], 1)
            self.assertEqual(counts['loops'], 1)

    def test_failed_and_inconclusive_evidence_stays_distinct(self):
        record = REPORT.build_records()[0]
        with tempfile.TemporaryDirectory() as temporary:
            batch = Path(temporary)
            evidence = batch / 'run/timestamp_controller'
            evidence.mkdir(parents=True)
            results = [
                {'configuration': 'small', 'id': 'a', 'status': 'PASS', 'duration_seconds': 10,
                 'startup_seconds': 2, 'scenario_seconds': 7, 'cleanup_seconds': 1,
                 'forwarding_table_checks': {'PASS': 2, 'INCONCLUSIVE': 1}},
                {'configuration': 'small', 'id': 'b', 'status': 'FAIL', 'duration_seconds': 20,
                 'startup_seconds': 3, 'scenario_seconds': 15, 'cleanup_seconds': 2,
                 'forwarding_table_checks': {'FAIL': 1}},
            ]
            (evidence / 'summary.json').write_text(json.dumps(results))
            launches = [{'controller': record['controller'], 'directory': 'run', 'suite': 'history',
                         'repetition': 1, 'exit_code': 1, 'wall_seconds': 35}]
            row = REPORT.summarize(batch, [record], launches)[0]
            self.assertEqual((row['pass'], row['fail'], row['error']), (1, 1, 0))
            self.assertEqual(row['tables_inconclusive'], 1)
            self.assertEqual(row['median_case_seconds'], 15)
            self.assertEqual(row['launch_wall_seconds'], 35)
            self.assertEqual(row['scenario_seconds'], 22)
            launches[0]['directory'] = 'missing'
            row = REPORT.summarize(batch, [record], launches)[0]
            self.assertEqual(row['launch_errors'], 1)
            self.assertEqual(row['pass'], 0)


if __name__ == '__main__':
    unittest.main()
