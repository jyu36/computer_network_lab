#!/usr/bin/env python3
"""Check captured MAC-forwarding snapshots with an external NetPlumber engine."""
import argparse
import datetime
import hashlib
import importlib
import json
import socket
import subprocess
import sys
from pathlib import Path

from Helpers.netplumber_snapshot import compile_snapshot, classify


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def engine_provenance(root):
    def git(*args):
        result = subprocess.run(["git", "-c", "safe.directory=" + str(root), "-C", str(root), *args], capture_output=True,
                                text=True, timeout=10)
        return result.stdout if result.returncode == 0 else None
    binary = root / "net_plumber/build/net_plumber"
    return {"root": str(root), "commit": git("rev-parse", "HEAD"),
            "tracked_patch": git("diff", "HEAD", "--"),
            "binary_sha256": file_hash(binary)}


def run_plan(plan, np, socks, directory):
    np.destroy(socks)
    np.init(socks, plan["header_bytes"])
    for table in plan["tables"]:
        np.add_table(socks, table["id"], table["ports"])
        for rule in table["rules"]:
            np.add_rule(socks, *rule)
    for left, right in plan["links"]:
        np.add_link(socks, left, right)
    probes = {}
    for index, (host, port) in enumerate(plan["sink_ports"].items(), 1000000):
        probes[host] = np.add_source_probe(
            socks, [port], "existential", "", None, {"type": "true"}, index)
    unknown_probe = np.add_source_probe(
        socks, [plan["unknown_port"]], "existential", "", None,
        {"type": "true"}, 2000000)
    outcomes = []
    unknown_rules = {(r["table"] << 32) + r["index"]: r.get("unknown_kinds", [])
                     for r in plan["rule_map"]}
    for query in plan["queries"]:
        source = np.add_source(socks, 3000000, [query["header"]], None,
                               [query["source_port"]])
        output = directory / (query["source"] + "_to_" + query["destination"])
        output.mkdir()
        np.dump_flows(socks, str(output))
        payload = json.loads((output / "flows.json").read_text())
        paths = payload["flows"]
        if not isinstance(paths, list) or any(not isinstance(p, list) for p in paths):
            raise ValueError("Invalid NetPlumber flow-path dump")
        delivered = sorted(h for h, probe in probes.items()
                           if any(probe in path for path in paths))
        unknown = any(unknown_probe in path for path in paths)
        kinds = sorted({kind for path in paths if unknown_probe in path
                        for node in path for kind in unknown_rules.get(node, [])})
        if unknown and not kinds:
            kinds = ["unknown"]
        outcomes.append(dict(query, delivered_hosts=delivered,
                             unresolved_controller_or_action=unknown,
                             unresolved_kinds=kinds,
                             status=classify(query, delivered, unknown)))
        np.remove_source(socks, source)
    return outcomes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, action="append", default=[])
    parser.add_argument("--results-root", type=Path,
                        help="Find new-format snapshot bundles recursively")
    parser.add_argument("--fave-root", type=Path)
    parser.add_argument("--output", type=Path, required=True,
                        help="A new directory; existing evidence is never overwritten")
    parser.add_argument("--plan", action="store_true", help="Translate only; no verification")
    args = parser.parse_args()
    files = list(args.snapshot)
    if args.results_root:
        files += list(args.results_root.rglob("*.netplumber.json"))
    files = sorted({p.resolve() for p in files})
    if not files:
        parser.error("No snapshot bundles found; run the updated harness first")
    if not args.plan and not args.fave_root:
        parser.error("--fave-root is required unless --plan is used")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {"created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "scope": "Fixed installed state; exact endpoint MAC pairs; all other packet fields unconstrained. "
                       "Only table-0 exact MAC/in_port matches; no rewriting or timers. "
                       "Reachability/isolation only, not a loop-freedom or controller-program proof.",
              "mode": "PLAN_ONLY" if args.plan else "NETPLUMBER", "snapshots": []}
    engine = None
    socks = []
    log = None
    try:
        if not args.plan:
            root = args.fave_root.resolve()
            report["engine"] = engine_provenance(root)
            sys.path.insert(0, str(root / "fave"))
            np = importlib.import_module("netplumber.jsonrpc")
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            log = (output / "engine.log").open("w")
            engine = subprocess.Popen(
                [str(root / "net_plumber/build/net_plumber"),
                 "--server", "127.0.0.1", str(port)], stdout=log, stderr=subprocess.STDOUT)
            socks = [np.connect_to_netplumber("127.0.0.1", port)]
            socks[0].settimeout(15)
            if engine.poll() is not None:
                raise RuntimeError("Engine exited during startup; inspect engine.log")
        for index, path in enumerate(files):
            entry = {"snapshot": str(path), "file_sha256": file_hash(path)}
            report["snapshots"].append(entry)
            directory = output / ("snapshot_%04d" % index)
            directory.mkdir()
            try:
                snapshot = json.loads(path.read_text())
                (directory / "input.netplumber.json").write_text(json.dumps(snapshot, indent=2))
                plan = compile_snapshot(snapshot)
                (directory / "translation.json").write_text(json.dumps(plan, indent=2))
                entry["metadata"] = snapshot.get("metadata", {})
                if args.plan:
                    entry.update(status="PLAN_ONLY", planned_queries=len(plan["queries"]))
                else:
                    entry["queries"] = run_plan(plan, np, socks, directory)
                    counts = {name: sum(q["status"] == name for q in entry["queries"])
                              for name in ("PASS", "FAIL", "INCONCLUSIVE")}
                    entry["counts"] = counts
                    entry["status"] = ("FAIL" if counts["FAIL"] else
                                       "INCONCLUSIVE" if counts["INCONCLUSIVE"] else "PASS")
            except Exception as error:
                entry.update(status="ERROR", error="%s: %s" % (type(error).__name__, error))
            (output / "report.json").write_text(json.dumps(report, indent=2))
            print("%s: %s %s" % (entry["status"], path.name, entry.get("counts", "")), flush=True)
        summary = {status: sum(s["status"] == status for s in report["snapshots"])
                   for status in ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "PLAN_ONLY")}
        report["summary"] = summary
        (output / "report.json").write_text(json.dumps(report, indent=2))
        print("Snapshot totals:", summary)
        return (2 if summary["ERROR"] or summary["INCONCLUSIVE"] else 1 if summary["FAIL"] else 0)
    finally:
        for sock in socks:
            sock.close()
        if engine is not None and engine.poll() is None:
            engine.terminate()
            try:
                engine.wait(timeout=5)
            except subprocess.TimeoutExpired:
                engine.kill()
                engine.wait()
        if log:
            log.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as error:
        print("ERROR:", error, file=sys.stderr)
        sys.exit(2)
