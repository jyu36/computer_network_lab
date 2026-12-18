#!/usr/bin/env python3
"""Run one explicit phase/topology selection from an already saved coverage corpus."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from generate_coverage import ROOT, digest, validate_saved


def experiment_home():
    """Resolve the invoking Ubuntu user's paths even when launched through sudo."""
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        import pwd
        return Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir)
    return Path.home()


def prepare(corpus, phase_name, configurations, all_configurations, controller, fave, ryu, output):
    manifest = validate_saved(corpus)
    phases = {phase["name"]: phase for phase in manifest["phases"]}
    if phase_name not in phases:
        raise ValueError("Unknown phase: " + phase_name)
    phase = phases[phase_name]
    config_file, case_file = corpus / phase["configurations"], corpus / phase["cases"]
    available = [cfg["name"] for cfg in json.loads(config_file.read_text())]
    selected = available if all_configurations else configurations
    if not selected or len(set(selected)) != len(selected) or not set(selected) <= set(available):
        raise ValueError("Select distinct configurations from: " + ", ".join(available))
    if not controller.is_file():
        raise ValueError("Controller source does not exist: " + str(controller))
    command = [sys.executable, str(ROOT / "run_network_tests.py"), "--controller", str(controller.resolve()),
               "--case-file", str(case_file.resolve()), "--configuration-file", str(config_file.resolve()),
               "--oracle", "combined", "--fave-root", str(fave.resolve()),
               "--ryu-manager", str(ryu), "--verbose"]
    for name in selected:
        command += ["--configuration", name]
    if output:
        command += ["--results-directory", str(output.resolve())]
    plan = {"phase": phase_name, "configurations": selected,
            "controller": str(controller.resolve()), "controller_sha256": digest(controller.read_bytes()),
            "corpus_manifest_sha256": digest((corpus / "manifest.json").read_bytes()),
            "case_executions": len(selected) * len(json.loads(case_file.read_text())),
            "command": command, "generated_during_execution": False,
            "note": "One controller only. Faulty-controller failures require inspection; this launcher does not attribute mutations."}
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=ROOT / "generated/coverage_v1")
    parser.add_argument("--phase", required=True,
                        choices=["existing_baseline", "generated_histories", "generated_topologies"])
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--configuration", action="append", help="Repeat for multiple saved topologies")
    selection.add_argument("--all-configurations", action="store_true", help="Explicitly select the entire phase")
    parser.add_argument("--controller", type=Path, default=ROOT / "controller_variants/reference_controller.py")
    parser.add_argument("--fave-root", type=Path, default=experiment_home() / "verifier-trial/fave-project")
    parser.add_argument("--ryu-manager", default=str(experiment_home() / "sdn-project/.venv/bin/ryu-manager"))
    parser.add_argument("--output", type=Path, help="New result directory, required for execution")
    parser.add_argument("--plan", action="store_true", help="Validate and print the plan; never start networking")
    args = parser.parse_args()
    if not args.plan and not args.output:
        parser.error("Execution requires --output pointing to a new directory")
    try:
        plan = prepare(args.corpus, args.phase, args.configuration, args.all_configurations,
                       args.controller, args.fave_root, args.ryu_manager, args.output)
    except (ValueError, KeyError, TypeError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(plan, indent=2), flush=True)
    if args.plan:
        return 0
    if not sys.platform.startswith("linux") or __import__("os").geteuid() != 0:
        parser.error("Execute on Ubuntu using sudo /usr/bin/python3; --plan is available on any machine")
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "coverage_launch.json").write_text(json.dumps(plan, indent=2) + "\n")
    return subprocess.run(plan["command"]).returncode


if __name__ == "__main__":
    raise SystemExit(main())
