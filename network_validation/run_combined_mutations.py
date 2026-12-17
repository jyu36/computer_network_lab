#!/usr/bin/env python3
"""Run all 15 cases against the passing control and existing single-bug controllers."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from Helpers.environment import load_test_cases
from Helpers.mutation_results import classify_test_run


ROOT = Path(__file__).resolve().parent
DETECTION_CASES = {
    "wrong_output_port": "known_destination_forwarding",
    "stale_host_location": "host_movement_after_cached_forwarding",
    "cached_policy_bypass": "runtime_block_and_unblock_cached_destination",
}


def detects_intended_bug(variant, row):
    if row.get("status") != "FAIL" or row.get("id") != DETECTION_CASES[variant]:
        return False
    if variant == "stale_host_location":
        details = row.get("details", {})
        return (row.get("failure_code") == "host_location"
                and isinstance(details.get("previous_port"), int)
                and details.get("observed") == details["previous_port"]
                and details.get("expected") != details["previous_port"])
    details = row.get("details", {})
    if row.get("failure_code") != "packet_delivery":
        return False
    expected, observed = details.get("expected"), details.get("observed")
    if not isinstance(expected, int) or not isinstance(observed, int):
        return False
    if variant == "cached_policy_bypass":
        return expected == 0 and observed > 0
    return (expected > 0 and observed == 0) or (expected == 0 and observed > 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fave-root", type=Path, required=True)
    parser.add_argument("--ryu-manager", required=True)
    parser.add_argument("--configuration", default="single_switch_3_hosts")
    parser.add_argument("--output", type=Path, required=True, help="A new result directory")
    parser.add_argument("--timeout-seconds", type=int, default=7200, help="Outer limit per controller")
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args()
    cases = load_test_cases(ROOT / "development_cases.json", "runtime")
    cases += load_test_cases(ROOT / "history_sequences/current_capabilities.json", "runtime")
    expected_cases = {(args.configuration, case["id"]) for case in cases}
    variants = ["reference_controller", *DETECTION_CASES]
    manifest = json.loads((ROOT / "controller_variants/Helpers/source_manifest.json").read_text())
    sources = {}
    for variant in variants:
        source = ROOT / "controller_variants" / (variant + ".py")
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        if digest != manifest["variants"][variant]:
            parser.error("Controller variant changed from its recorded manifest: " + variant)
        sources[variant] = {"path": str(source), "sha256": digest}
    if args.timeout_seconds < 1:
        parser.error("timeout must be positive")
    if args.plan:
        print(json.dumps({"oracle": "combined", "controllers": sources,
                          "cases": [case["id"] for case in cases],
                          "configuration": args.configuration,
                          "planned_case_runs": len(cases) * len(variants)}, indent=2))
        return 0
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {"created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "oracle": "combined", "complete": False, "passing_control_valid": False,
              "sources": sources, "planned_case_runs": len(cases) * len(variants), "runs": [],
              "note": "Detection of these curated bugs is evidence of sensitivity, not universal correctness."}
    report_path = output / "mutation_report.json"
    def save():
        report_path.write_text(json.dumps(report, indent=2))
    save()
    for variant in variants:
        variant_output = output / variant
        command = [sys.executable, str(ROOT / "run_network_tests.py"),
                   "--controller", sources[variant]["path"], "--ryu-manager", args.ryu_manager,
                   "--oracle", "combined", "--fave-root", str(args.fave_root.resolve()),
                   "--include-history-cases", "--configuration", args.configuration,
                   "--results-directory", str(variant_output), "--verbose"]
        print("Running %s: all %d scenarios" % (variant, len(cases)), flush=True)
        timed_out = False
        with (output / (variant + ".console.log")).open("w") as log:
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                deadline = time.monotonic() + args.timeout_seconds
                position = 0
                while process.poll() is None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, args.timeout_seconds)
                    try:
                        process.wait(timeout=min(5, remaining))
                    except subprocess.TimeoutExpired:
                        pass
                    with (output / (variant + ".console.log")).open() as progress:
                        progress.seek(position)
                        lines = progress.read().splitlines()
                        position = progress.tell()
                    if lines:
                        print("  %s: %s" % (variant, lines[-1]), flush=True)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                timed_out = True
                if isinstance(error, KeyboardInterrupt):
                    report["interrupted"] = True
        summaries = list(variant_output.glob("*/summary.json"))
        rows = json.loads(summaries[0].read_text()) if len(summaries) == 1 else []
        outcome = "INVALID" if timed_out else classify_test_run(process.returncode, rows, expected_cases)
        detected = variant != "reference_controller" and outcome == "FAIL" and any(
            detects_intended_bug(variant, row) for row in rows)
        run = {"variant": variant, "returncode": process.returncode, "suite_outcome": outcome,
               "intended_bug_detected": detected, "cases": rows, "command": command,
               "timed_out_or_interrupted": timed_out}
        report["runs"].append(run)
        print("%s: %s%s" % (variant, outcome, "; intended bug detected" if detected else ""), flush=True)
        if variant == "reference_controller":
            report["passing_control_valid"] = outcome == "PASS"
        save()
        if outcome == "INVALID" or (variant == "reference_controller" and outcome != "PASS"):
            print("Validation stopped. Inspect", output / (variant + ".console.log"), flush=True)
            return 2
    report["complete"] = report["passing_control_valid"] and all(
        run["intended_bug_detected"] for run in report["runs"][1:])
    save()
    print("Mutation validation:", "PASS" if report["complete"] else "NOT_ALL_BUGS_DETECTED", flush=True)
    print("Report:", report_path, flush=True)
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
