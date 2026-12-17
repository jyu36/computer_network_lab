#!/usr/bin/env python3
"""Generate and independently audit a frozen controller-evaluation corpus.

Generation never launches a controller, Mininet, or NetPlumber. The runtime
topology class and controller code are deliberately not used to derive verdicts.
"""
import argparse
from collections import Counter, deque
import hashlib
import itertools
import json
from pathlib import Path
import random
import sys


ROOT = Path(__file__).resolve().parent
VERSION = 1
ROLES = ("$source", "$destination", "$other")
ACTIONS = ("block_B", "block_C", "block_BC", "block_ABC", "clear",
           "repeat", "move_A", "move_B", "move_C", "invalid")
POLICIES = {"block_B": [ROLES[1]], "block_C": [ROLES[2]],
            "block_BC": list(ROLES[1:]), "block_ABC": list(ROLES), "clear": []}
INVALID_BODIES = ({"blocked": [], "extra": True}, {"blocked": ["invalid"]},
                  {"blocked": "not-a-list"}, {}, {"blocked": [12]}, [], None)


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def action_walk(seed):
    """Euler walk of the complete directed action graph, including self edges."""
    rng = random.Random(seed)
    edges = {action: list(ACTIONS) for action in ACTIONS}
    for choices in edges.values():
        rng.shuffle(choices)
    stack, path = [rng.choice(ACTIONS)], []
    while stack:
        current = stack[-1]
        if edges[current]:
            stack.append(edges[current].pop())
        else:
            path.append(stack.pop())
    return path[::-1]


def observations(label, blocked):
    return [{"op": "observe", "label": label + "_%s_to_%s" % (a[1:], b[1:]),
             "source": a, "destination": b, "expect": {b: b not in blocked}}
            for a, b in itertools.permutations(ROLES, 2)]


def generate_histories(seed):
    walk = action_walk(seed)
    histories = []
    invalid_index = 0
    # 100 distinct directed pairs, five within-history transitions per case.
    for index in range(20):
        categories = walk[index * 5:index * 5 + 6]
        blocked = []
        steps = [{"op": "learn"}]
        steps += [{"op": "cache", "source": a, "destination": b}
                  for a, b in itertools.permutations(ROLES, 2)]
        steps += observations("initial", blocked)
        for position, action in enumerate(categories, 1):
            label = "action_%02d_%s" % (position, action)
            if action in POLICIES:
                blocked = list(POLICIES[action])
                event = {"op": "policy", "blocked": list(blocked)}
            elif action == "repeat":
                event = {"op": "policy", "blocked": list(blocked)}
            elif action.startswith("move_"):
                event = {"op": "move", "host": ROLES["ABC".index(action[-1])]}
            else:
                event = {"op": "invalid_policy",
                         "body": INVALID_BODIES[invalid_index % len(INVALID_BODIES)]}
                invalid_index += 1
            steps.append(dict(event, label=label))
            steps += observations(label, blocked)
        steps.append({"op": "policy", "label": "cleanup_clear", "blocked": []})
        steps += observations("cleanup_clear", [])
        histories.append({"id": "generated_history_%02d" % (index + 1), "stage": "runtime",
                          "scenario": "trace", "initial_blocked": [],
                          "description": "Six generated actions, then explicit policy recovery.",
                          "generation": {"version": VERSION, "seed": seed, "actions": categories},
                          "steps": steps})
    return histories


def graph_distances(switches, links):
    """Independent breadth-first connectivity, also used by the saved-file audit."""
    neighbors = {s: set() for s in switches}
    for left, _, right, _ in links:
        neighbors[left].add(right)
        neighbors[right].add(left)
    distances = {}
    for start in switches:
        found, pending = {start: 0}, deque([start])
        while pending:
            node = pending.popleft()
            for neighbor in sorted(neighbors[node]):
                if neighbor not in found:
                    found[neighbor] = found[node] + 1
                    pending.append(neighbor)
        distances[start] = found
    return distances


def generate_topologies(seed):
    rng = random.Random(seed)
    specs = [
        ("chain_3_switches_4_hosts", 3, [(0, 1), (1, 2)], [0, 1, 2, 2]),
        ("star_4_switches_6_hosts", 4, [(0, 1), (0, 2), (0, 3)], [0, 1, 1, 2, 3, 3]),
        ("broom_5_switches_8_hosts", 5, [(0, 1), (1, 2), (2, 3), (2, 4)],
         [0, 1, 2, 3, 3, 4, 4, 4]),
        ("asymmetric_5_switches_7_hosts", 5, [(0, 1), (1, 2), (1, 3), (3, 4)],
         [0, 0, 1, 2, 3, 4, 4]),
        ("chain_and_island_5_switches_8_hosts", 5, [(0, 1), (1, 2), (2, 3)],
         [0, 1, 2, 3, 3, 3, 3, 4]),
    ]
    configurations = []
    for name, count, edges, placements in specs:
        switches = ["s%d" % (i + 1) for i in range(count)]
        available = {s: rng.sample(range(2, 60), 30) for s in switches}
        host_switches = [switches[i] for i in placements]
        host_ports = [available[s].pop() for s in host_switches]
        links = [[switches[a], available[switches[a]].pop(),
                  switches[b], available[switches[b]].pop()] for a, b in edges]
        hosts = ["h%d" % (i + 1) for i in range(len(placements))]
        locations = dict(zip(hosts, host_switches))
        distances = graph_distances(switches, links)
        # Exercise a longest reachable host-to-host path, with a connected third actor.
        a, b = max(((a, b) for a, b in itertools.permutations(hosts, 2)
                    if locations[b] in distances[locations[a]]),
                   key=lambda pair: (distances[locations[pair[0]]][locations[pair[1]]], pair))
        others = [h for h in hosts if h not in (a, b)
                  and locations[h] in distances[locations[a]]]
        c = rng.choice(others)
        configurations.append({"name": "generated_" + name, "host_count": len(hosts),
                               "switches": switches, "host_switches": host_switches,
                               "host_ports": host_ports, "switch_links": links,
                               "roles": {"source": a, "destination": b, "other": c}})
    return configurations


def audit_topology(data):
    """Reject invalid attachments/ports/cycles without using the runtime validator."""
    count = data["host_count"]
    if type(count) is not int or count < 3:
        raise ValueError("Invalid host count")
    switches = data.get("switches", ["s1"])
    if switches != ["s%d" % (i + 1) for i in range(len(switches))] or not switches:
        raise ValueError("Invalid switch inventory")
    host_switches = data.get("host_switches", ["s1"] * count)
    host_ports = data.get("host_ports", list(range(1, count + 1)))
    if len(host_switches) != count or len(host_ports) != count:
        raise ValueError("Incomplete host attachments")
    occupied = set()
    def reserve(switch, port):
        if (switch not in switches or type(port) is not int or not 1 <= port < 65280
                or (switch, port) in occupied):
            raise ValueError("Invalid/duplicate physical port")
        occupied.add((switch, port))
    for switch, port in zip(host_switches, host_ports):
        reserve(switch, port)
    links = data.get("switch_links", [])
    # An edge closes a cycle exactly when its endpoints are already reachable.
    accepted = []
    for a, pa, b, pb in links:
        reserve(a, pa)
        reserve(b, pb)
        if b in graph_distances(switches, accepted)[a]:
            raise ValueError("Switch cycle")
        accepted.append([a, pa, b, pb])
    distances = graph_distances(switches, links)
    hosts = ["h%d" % (i + 1) for i in range(count)]
    locations = dict(zip(hosts, host_switches))
    roles = dict(zip(("source", "destination", "other"), hosts[:3]))
    roles.update(data.get("roles", {}))
    if (set(roles) != {"source", "destination", "other"} or len(set(roles.values())) != 3
            or any(h not in hosts for h in roles.values())):
        raise ValueError("Invalid actors")
    if any(locations[h] not in distances[locations[roles["source"]]] for h in roles.values()):
        raise ValueError("History actors must share a component")
    reachable = sum(locations[b] in distances[locations[a]] for a, b in itertools.permutations(hosts, 2))
    return {"switches": len(switches), "hosts": count,
            "components": len({tuple(sorted(found)) for found in distances.values()}),
            "maximum_switch_hops": max(d for found in distances.values() for d in found.values()),
            "reachable_directed_host_pairs": reachable,
            "disconnected_directed_host_pairs": count * (count - 1) - reachable}


def audit_history(case):
    """Replay serialized operations; derive policy without generation categories."""
    if case.get("initial_blocked") != [] or case.get("scenario") != "trace":
        raise ValueError("Generated history must start from an empty policy")
    denied, cached, observations_seen = set(), set(), 0
    labels = set()
    pending_pairs = set()
    for step in case["steps"]:
        label = step.get("label")
        if label:
            if label in labels:
                raise ValueError("Duplicate checkpoint label")
            labels.add(label)
        operation = step["op"]
        if operation == "observe":
            a, b = step["source"], step["destination"]
            if a not in ROLES or b not in ROLES or a == b:
                raise ValueError("Invalid observation actors")
            expected = {b: not (b in denied)}
            if step["expect"] != expected or any(type(v) is not bool for v in step["expect"].values()):
                raise ValueError("Incorrect generated delivery expectation")
            if (a, b) not in pending_pairs:
                raise ValueError("Duplicate/unexpected observation")
            pending_pairs.remove((a, b))
            observations_seen += 1
        elif operation == "cache":
            if step["destination"] in denied:
                raise ValueError("Cannot warm a denied path")
            cached.add((step["source"], step["destination"]))
        elif operation == "learn":
            if pending_pairs:
                raise ValueError("Incomplete observation sweep")
            pending_pairs = set(itertools.permutations(ROLES, 2))
        elif operation in {"policy", "move", "invalid_policy"}:
            if pending_pairs:
                raise ValueError("Missing intermediate pair checks")
            if operation == "policy":
                if len(set(step["blocked"])) != len(step["blocked"]) or not set(step["blocked"]) <= set(ROLES):
                    raise ValueError("Invalid generated policy")
                denied = set(step["blocked"])
            elif operation == "move" and step["host"] not in ROLES:
                raise ValueError("Unknown moved host")
            elif operation == "invalid_policy":
                body = step["body"]
                # Independent validation against the documented API shape/MAC format.
                import re
                valid = (isinstance(body, dict) and set(body) == {"blocked"}
                         and isinstance(body["blocked"], list)
                         and all(isinstance(mac, str) and re.fullmatch(
                             r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac)
                                 for mac in body["blocked"]))
                if valid:
                    raise ValueError("An alleged invalid request is valid")
            pending_pairs = set(itertools.permutations(ROLES, 2))
        else:
            raise ValueError("Unsupported generated operation")
    if pending_pairs or denied or cached != set(itertools.permutations(ROLES, 2)):
        raise ValueError("Incomplete history, warmup, or recovery")
    return observations_seen


def audit_corpus(histories, configurations):
    if len(histories) != 20 or len({h["id"] for h in histories}) != 20:
        raise ValueError("Expected 20 distinct histories")
    covered = Counter()
    core_signatures = set()
    checks = 0
    movement_contexts = Counter()
    repeat_sizes, invalid_sizes, policy_sizes = set(), set(), set()
    invalid_shapes = set()
    for case in histories:
        checks += audit_history(case)
        categories = case["generation"]["actions"]
        if len(categories) != 6 or any(a not in ACTIONS for a in categories):
            raise ValueError("Invalid action categories")
        actual = [s for s in case["steps"] if s["op"] in {"policy", "move", "invalid_policy"}]
        if len(actual) != 7 or actual[-1]["label"] != "cleanup_clear":
            raise ValueError("Invalid core/cleanup action count")
        previous = []
        for category, step in zip(categories, actual):
            if category in POLICIES:
                wanted = {"op": "policy", "blocked": POLICIES[category]}
                previous = list(POLICIES[category])
                policy_sizes.add(len(previous))
            elif category == "repeat":
                wanted = {"op": "policy", "blocked": previous}
                repeat_sizes.add(len(previous))
            elif category.startswith("move_"):
                wanted = {"op": "move", "host": ROLES["ABC".index(category[-1])]}
                movement_contexts[category + ("_blocked" if wanted["host"] in previous else "_allowed")] += 1
            else:
                wanted = {"op": "invalid_policy", "body": step.get("body")}
                invalid_sizes.add(len(previous))
                invalid_shapes.add(encode(step.get("body")))
            if {k: v for k, v in step.items() if k != "label"} != wanted:
                raise ValueError("Action label disagrees with executable operation")
        core_signatures.add(tuple(categories))
        covered.update(zip(categories, categories[1:]))
    expected = set(itertools.product(ACTIONS, repeat=2))
    if set(covered) != expected or len(core_signatures) != 20:
        raise ValueError("Missing action-pair coverage or duplicate histories")
    if len({c["name"] for c in configurations}) != len(configurations):
        raise ValueError("Duplicate topology names")
    topology_metrics = {c["name"]: audit_topology(c) for c in configurations}
    return {"action_categories": list(ACTIONS), "covered_ordered_action_pairs": len(covered),
            "possible_ordered_action_pairs": len(expected),
            "ordered_action_pairs": [list(pair) for pair in sorted(covered)],
            "movement_contexts": dict(sorted(movement_contexts.items())),
            "repeated_policy_blocked_actor_counts": sorted(repeat_sizes),
            "invalid_update_blocked_actor_counts": sorted(invalid_sizes),
            "policy_blocked_actor_counts": sorted(policy_sizes),
            "distinct_invalid_request_bodies": len(invalid_shapes),
            "explicit_role_pair_observations_per_topology": checks,
            "topology_metrics": topology_metrics}


def create_corpus(output, seed):
    histories = generate_histories(seed)
    topologies = generate_topologies(seed)
    existing = json.loads((ROOT / "network_configurations.json").read_text())
    baseline = json.loads((ROOT / "development_cases.json").read_text())
    baseline += json.loads((ROOT / "history_sequences/current_capabilities.json").read_text())
    audit = audit_corpus(histories, existing + topologies)
    representative_names = {"single_switch_3_hosts", "two_switches_4_hosts",
                            "branching_tree_3_switches_6_hosts"}
    representatives = [c for c in existing if c["name"] in representative_names]
    if len(representatives) != 3:
        raise ValueError("Representative baseline topologies changed")
    files = {"histories.json": histories, "topologies.json": topologies,
             "baseline_cases.json": baseline, "existing_topologies.json": existing,
             "representative_topologies.json": representatives}
    encoded = {name: encode(value) for name, value in files.items()}
    index = ["# Saved coverage batch", "", "Seed: `%d`. These inputs are frozen before execution." % seed,
             "", "A/B/C are the configurable source/destination/other actors.",
             "Every history learns and caches paths first, checks all six actor pairs after",
             "each action, and ends with an additional clear-policy recovery check.", "",
             "| History | Six core actions in order |", "|---|---|"]
    index += ["| %s | %s |" % (case["id"], " → ".join(case["generation"]["actions"]))
              for case in histories]
    index += ["", "`block_ABC` blocks the three actors, not every host in a larger network.",
              "`repeat` resubmits the current blocklist. `invalid` is a request that must be rejected.",
              "", "| New topology | Switches | Hosts | Components | Maximum switch hops |",
              "|---|---:|---:|---:|---:|"]
    for cfg in topologies:
        metrics = audit["topology_metrics"][cfg["name"]]
        index.append("| %s | %d | %d | %d | %d |" % (cfg["name"], metrics["switches"],
                     metrics["hosts"], metrics["components"], metrics["maximum_switch_hops"]))
    index += ["", "See `manifest.json` for hashes, measured coverage, phase sizes, and limitations."]
    encoded["INDEX.md"] = ("\n".join(index) + "\n").encode()
    # Audit serialized files, not just the in-memory generator products.
    audit_corpus(json.loads(encoded["histories.json"]),
                 json.loads(encoded["existing_topologies.json"]) + json.loads(encoded["topologies.json"]))
    phases = [
        {"name": "existing_baseline", "cases": "baseline_cases.json",
         "configurations": "existing_topologies.json", "case_executions_per_controller": len(baseline) * len(existing)},
        {"name": "generated_histories", "cases": "histories.json",
         "configurations": "representative_topologies.json", "case_executions_per_controller": 60},
        {"name": "generated_topologies", "cases": "baseline_cases.json",
         "configurations": "topologies.json", "case_executions_per_controller": 75},
    ]
    sources = ["development_cases.json", "history_sequences/current_capabilities.json",
               "network_configurations.json", "generate_coverage.py"]
    manifest = {"generator_version": VERSION, "python_version": sys.version.split()[0],
                "seed": seed, "histories": 20,
                "new_topologies": 5, "audit": audit, "phases": phases,
                "file_sha256": {name: digest(data) for name, data in encoded.items()},
                "source_sha256": {name: digest((ROOT / name).read_bytes()) for name in sources},
                "limits": ["Action-pair category coverage is not exhaustive controller-state coverage.",
                           "Policies vary three role hosts; extra hosts remain allowed by policy.",
                           "Movement renumbers a port on the same switch, not cross-switch roaming.",
                           "Generated histories begin learned and cached; original cases retain cold-start coverage.",
                           "No concurrent updates, link failures, switch reconnects, or looped networks.",
                           "Generation audits are not evidence of successful Mininet execution."]}
    output.mkdir(parents=True, exist_ok=False)
    for name, data in encoded.items():
        (output / name).write_bytes(data)
    (output / "manifest.json").write_bytes(encode(manifest))
    return manifest


def validate_saved(output):
    manifest = json.loads((output / "manifest.json").read_text())
    for name, expected in manifest["file_sha256"].items():
        if digest((output / name).read_bytes()) != expected:
            raise ValueError("Saved corpus file changed: " + name)
    audit = audit_corpus(json.loads((output / "histories.json").read_text()),
                         json.loads((output / "existing_topologies.json").read_text())
                         + json.loads((output / "topologies.json").read_text()))
    if audit != manifest["audit"]:
        raise ValueError("Saved audit differs from independently replayed files")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New corpus directory")
    parser.add_argument("--seed", type=int, default=20261217)
    parser.add_argument("--validate", action="store_true", help="Audit an existing saved corpus without generating")
    args = parser.parse_args()
    try:
        manifest = validate_saved(args.output) if args.validate else create_corpus(args.output, args.seed)
    except (ValueError, KeyError, TypeError, OSError) as error:
        parser.exit(2, "Corpus error: %s\n" % error)
    print("Saved corpus:", args.output.resolve())
    print("20 histories; 5 new topologies; ordered action pairs: %d/%d" % (
        manifest["audit"]["covered_ordered_action_pairs"], manifest["audit"]["possible_ordered_action_pairs"]))
    for phase in manifest["phases"]:
        print("%s: %d case executions per controller" % (phase["name"], phase["case_executions_per_controller"]))
    print("Generation/validation only: no network experiments ran.")


if __name__ == "__main__":
    main()
