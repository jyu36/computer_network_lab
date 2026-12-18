#!/usr/bin/env python3
"""Compare the frozen eight controllers on saved, identical coverage phases."""
import argparse
from collections import Counter
import datetime
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from generate_coverage import ROOT, digest, validate_saved
from Helpers.mutation_results import classify_test_run
from run_generated_coverage import prepare, experiment_home

REPO = ROOT.parent
PHASES = ("existing_baseline", "generated_histories", "generated_topologies")


def build_plan(manifest_path, corpus, phases, fave, ryu, output):
    saved = validate_saved(corpus)
    rows = json.loads(manifest_path.read_text())["controllers"]
    expected_names = {a + "_" + b for a in ("attempt_01", "attempt_02", "attempt_05", "ryu_reference")
                      for b in ("original", "simplified")}
    if len(rows) != 8 or {r["controller"] for r in rows} != expected_names:
        raise ValueError("Paired manifest must contain exactly the expected eight controllers")
    sources = {}
    for row in rows:
        path = REPO / row["controller_path"]
        if digest(path.read_bytes()) != row["sha256"]:
            raise ValueError("Frozen controller hash mismatch: " + row["controller"])
        sources[row["controller"]] = {"path": str(path.resolve()), "sha256": row["sha256"]}
    phase_map = {p["name"]: p for p in saved["phases"]}
    jobs = []
    for phase in phases:
        spec = phase_map[phase]
        cases = json.loads((corpus / spec["cases"]).read_text())
        for config in json.loads((corpus / spec["configurations"]).read_text()):
            for row in rows:
                name = row["controller"]
                job_id = phase + "/" + config["name"] + "/" + name
                target = output / job_id
                prepared = prepare(corpus, phase, [config["name"]], False,
                                   Path(sources[name]["path"]), fave, ryu, target)
                prepared["command"].append("--stop-on-error")
                jobs.append({"id": job_id, "phase": phase, "configuration": config["name"],
                             "controller": name, "cases": [c["id"] for c in cases],
                             "output": str(target.resolve()), "command": prepared["command"]})
    return {"sources": sources, "corpus_manifest_sha256": digest((corpus / "manifest.json").read_bytes()),
            "paired_manifest_sha256": digest(manifest_path.read_bytes()),
            "evaluator_source_sha256": {str(p.relative_to(ROOT)): digest(p.read_bytes())
                                        for p in sorted(ROOT.rglob("*.py"))},
            "phases": phases, "planned_case_executions": sum(len(j["cases"]) for j in jobs), "jobs": jobs}


def collect(job, returncode):
    summaries = list(Path(job["output"]).glob("*/summary.json"))
    try:
        rows = json.loads(summaries[0].read_text()) if len(summaries) == 1 else []
        expected = {(job["configuration"], case) for case in job["cases"]}
        # ERROR/INCONCLUSIVE/NOT_RUN are incomplete evidence, never controller PASS.
        status = classify_test_run(returncode, rows, expected)
        return {"suite_outcome": status, "returncode": returncode, "cases": rows,
                "case_counts": dict(Counter(row["status"] for row in rows))}
    except (OSError, ValueError, KeyError, TypeError) as error:
        return {"suite_outcome": "INVALID", "returncode": returncode,
                "cases": [], "case_counts": {}, "evidence_error": repr(error)}


def save(path, report):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n")
    temporary.replace(path)


def write_status(output, state, detail):
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    temporary = output / "STATUS.tmp"
    temporary.write_text("%s\nUpdated: %s\nBatch PID: %d\n%s\n" % (state, stamp, os.getpid(), detail))
    temporary.replace(output / "STATUS.txt")


def run_job(job, heartbeat=None):
    target = Path(job["output"])
    if target.exists():
        # Never overwrite evidence from an interrupted/invalid attempt.
        number = 1
        while target.with_name(target.name + ".previous_%02d" % number).exists():
            number += 1
        target.rename(target.with_name(target.name + ".previous_%02d" % number))
    target.mkdir(parents=True)
    started = time.monotonic()
    with (target / "console.log").open("w") as log:
        process = subprocess.Popen(job["command"], stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            position = 0
            while process.poll() is None:
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
                with (target / "console.log").open() as progress:
                    progress.seek(position)
                    lines = progress.read().splitlines()
                    position = progress.tell()
                if lines:
                    print("  " + lines[-1], flush=True)
                if heartbeat:
                    heartbeat(process.pid, round(time.monotonic() - started, 1),
                              lines[-1] if lines else "Waiting for current test/checker output")
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGINT)
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            except ProcessLookupError:
                pass
            raise
    result = collect(job, process.returncode)
    result["wall_seconds"] = round(time.monotonic() - started, 3)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=REPO / "controller_refactoring/paired_evaluation.json")
    parser.add_argument("--corpus", type=Path, default=ROOT / "generated/coverage_v1")
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--all-phases", action="store_true")
    selection.add_argument("--phase", action="append", choices=PHASES)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fave-root", type=Path, default=experiment_home() / "verifier-trial/fave-project")
    parser.add_argument("--ryu-manager", default=str(experiment_home() / "sdn-project/.venv/bin/ryu-manager"))
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--resume", action="store_true", help="Skip complete passing/failing jobs; preserve and retry incomplete jobs")
    args = parser.parse_args()
    phases = list(PHASES) if args.all_phases else args.phase
    if len(set(phases)) != len(phases):
        parser.error("Duplicate phase")
    try:
        plan = build_plan(args.manifest, args.corpus, phases, args.fave_root,
                          args.ryu_manager, args.output)
    except (ValueError, KeyError, TypeError, OSError) as error:
        parser.error(str(error))
    print("Eight controllers; %d jobs; %d planned case executions; sequential." % (
        len(plan["jobs"]), plan["planned_case_executions"]), flush=True)
    print("Phases:", ", ".join(phases), flush=True)
    if args.plan:
        print("Sources:", json.dumps(plan["sources"], indent=2))
        return 0
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        parser.error("Execute on Ubuntu using sudo /usr/bin/python3")
    if not (args.fave_root / "net_plumber/build/net_plumber").is_file():
        parser.error("NetPlumber executable not found under --fave-root")
    import fcntl
    batch_lock = open("/run/lock/sdn-controller-comparison.lock", "w")
    try:
        fcntl.flock(batch_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        parser.error("Another controller-comparison batch is still running")
    def interrupted(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    if signal.getsignal(signal.SIGHUP) != signal.SIG_IGN:
        signal.signal(signal.SIGHUP, interrupted)
    path = args.output / "comparison_report.json"
    if args.resume:
        report = json.loads(path.read_text())
        if report["plan"] != plan:
            parser.error("Resume plan/source hashes differ; use a new output directory")
    else:
        args.output.mkdir(parents=True, exist_ok=False)
        report = {"plan": plan, "complete": False, "runs": {},
                  "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    save(path, report)
    write_status(args.output, "RUNNING", "Preparing first unfinished job")
    try:
        for number, job in enumerate(plan["jobs"], 1):
            previous = report["runs"].get(job["id"], {})
            if previous.get("suite_outcome") in {"PASS", "FAIL"}:
                # Re-read summary evidence before accepting a saved completion.
                if collect(job, previous["returncode"]) == {k: v for k, v in previous.items() if k != "wall_seconds"}:
                    continue
            if digest(Path(plan["sources"][job["controller"]]["path"]).read_bytes()) != plan["sources"][job["controller"]]["sha256"]:
                raise ValueError("Controller source changed during batch")
            print("[%d/%d] %s" % (number, len(plan["jobs"]), job["id"]), flush=True)
            def heartbeat(pid, elapsed, detail):
                write_status(args.output, "RUNNING", "Job %d/%d: %s\nTest PID: %d; job elapsed: %.1fs\n%s" %
                             (number, len(plan["jobs"]), job["id"], pid, elapsed, detail))
            heartbeat(0, 0, "Starting job")
            result = run_job(job, heartbeat)
            report["runs"][job["id"]] = result
            save(path, report)
            print("  %s %s" % (result["suite_outcome"], result["case_counts"]), flush=True)
            if result["suite_outcome"] == "INVALID":
                write_status(args.output, "STOPPED_ERROR", "Job: %s\nCounts: %s\nInspect: %s" %
                             (job["id"], result["case_counts"], Path(job["output"]) / "console.log"))
                print("Stopped on incomplete/error evidence. Inspect", Path(job["output"]) / "console.log", flush=True)
                return 2
    except KeyboardInterrupt:
        save(path, report)
        write_status(args.output, "INTERRUPTED", "Completed jobs saved; batch is not running")
        print("Interrupted; saved completed jobs. Rerun with --resume.", flush=True)
        return 130
    except Exception as error:
        write_status(args.output, "STOPPED_ERROR", repr(error))
        raise
    report["complete"] = True
    report["case_counts"] = dict(Counter(row["status"] for result in report["runs"].values() for row in result["cases"]))
    save(path, report)
    write_status(args.output, "COMPLETED", "Case results: %s\nReport: %s" % (report["case_counts"], path))
    print("Comparison completed:", report["case_counts"], flush=True)
    print("Report:", path, flush=True)
    return 1 if report["case_counts"].get("FAIL") else 0


if __name__ == "__main__":
    raise SystemExit(main())
