#!/usr/bin/env python3
"""Explain existing verifier reports without rerunning experiments or changing verdicts."""
import argparse
from collections import Counter
import json
from pathlib import Path


def property_counts(entries):
    counts = {name: Counter() for name in ("required_isolation", "required_delivery")}
    for entry in entries:
        for query in entry.get("queries", []):
            group = "required_delivery" if query["expected_delivery"] else "required_isolation"
            counts[group][query["status"]] += 1
    return {name: {s: values[s] for s in ("PASS", "FAIL", "INCONCLUSIVE")}
            for name, values in counts.items()}


def summarize(root):
    directories = {p.parent for p in root.rglob("result.json")}
    directories.update(p.parent for p in root.rglob("controller.log"))
    rows = []
    for directory in sorted(directories):
        result_path = directory / "result.json"
        result = json.loads(result_path.read_text()) if result_path.exists() else {}
        report_path = directory / "netplumber-verification/report.json"
        report = json.loads(report_path.read_text()) if report_path.exists() else {}
        entries = report.get("snapshots", [])
        final = [entry for entry in entries if entry.get("metadata", {}).get("scenario_action") == "scenario_complete"]
        unknown_by_action = Counter()
        examples = []
        for entry in entries:
            action = entry.get("metadata", {}).get("scenario_action", "unlabeled")
            for query in entry.get("queries", []):
                if query["status"] == "INCONCLUSIVE":
                    unknown_by_action[action] += 1
                    if len(examples) < 2:
                        examples.append({"action": action, "source": query["source"],
                                         "destination": query["destination"],
                                         "expected_delivery": query["expected_delivery"],
                                         "unknown_terminal": query.get("unresolved_controller_or_action")})
        rows.append({"case": result.get("id", directory.name),
                     "status": result.get("status", "MISSING_RESULT"),
                     "path": str(directory), "snapshots": len(entries),
                     "properties": property_counts(entries),
                     "final_snapshot": final[-1].get("status") if final else "NOT_REPORTED",
                     "unverified_properties": result.get("unverified_properties", []),
                     "inconclusive_by_action": dict(unknown_by_action),
                     "examples": examples})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    rows = summarize(args.root)
    if not rows:
        parser.error("No case results/controller logs found under this directory")
    print("P/F/I = passing / failing / inconclusive endpoint checks (not scenarios).")
    for row in rows:
        def totals(name):
            values = row["properties"][name]
            return "/".join(str(values[s]) for s in ("PASS", "FAIL", "INCONCLUSIVE"))
        print("\n%s: %s; %d snapshots" % (row["case"], row["status"], row["snapshots"]))
        print("  Required isolation P/F/I: %s; required delivery P/F/I: %s" %
              (totals("required_isolation"), totals("required_delivery")))
        print("  Final snapshot: %s" % row["final_snapshot"])
        if row["inconclusive_by_action"]:
            print("  Inconclusive checks by action:", row["inconclusive_by_action"])
        if row["unverified_properties"]:
            print("  Outside snapshot verification:", "; ".join(row["unverified_properties"]))
        for example in row["examples"]:
            print("  Example: %(action)s %(source)s -> %(destination)s; "
                  "delivery expected=%(expected_delivery)s; unknown terminal=%(unknown_terminal)s" % example)
    print("\nCase result files:", sum(r["status"] != "MISSING_RESULT" for r in rows))
    print("Started cases without a result:", sum(r["status"] == "MISSING_RESULT" for r in rows))
    print("Existing case verdicts are unchanged; final-state PASS does not resolve earlier unknown states.")
    if args.json_output:
        args.json_output.write_text(json.dumps(rows, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
