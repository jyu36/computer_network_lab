#!/usr/bin/env python3
"""Create block/unblock states with one real controller, without packet-test verdicts."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import shutil
import sys

from Helpers.environment import NetworkTestEnvironment, validate_test_environment
from Helpers.topology import load_configurations


def warm_forwarding(environment):
    """Generate learning traffic; do not assert delivery or infer correctness."""
    hosts = environment.host_names
    for source in hosts:
        peer = next(host for host in hosts if host != source)
        environment.send_test_packets(source, peer, packet_kind="arp", packet_count=1)
    environment.wait_for_controller_updates()
    # Two rounds allow reactive rules along multi-switch paths to settle.
    for _ in range(2):
        for source in hosts:
            for destination in hosts:
                if source != destination and environment.delivery_expectation(source, destination)["allowed"]:
                    environment.send_test_packets(source, destination, packet_count=1)
        environment.wait_for_controller_updates()


def capture_sequence(environment, capture):
    warm_forwarding(environment)
    capture("01_allowed")
    blocked = environment.roles["destination"]
    environment.replace_destination_blocklist([blocked])
    capture("02_blocked_with_cached_rules")
    environment.replace_destination_blocklist([])
    capture("03_unblocked_before_learning")
    warm_forwarding(environment)
    capture("04_unblocked_after_learning")
    environment.replace_destination_blocklist([blocked])
    capture("05_reblocked")
    environment.replace_destination_blocklist([])
    warm_forwarding(environment)
    capture("06_cleared_after_learning")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controller", dest="controller_path", required=True)
    parser.add_argument("--ryu-manager", required=True)
    parser.add_argument("--configuration", default="single_switch_3_hosts")
    parser.add_argument("--configuration-file", type=Path,
                        default=Path(__file__).with_name("network_configurations.json"))
    parser.add_argument("--output", type=Path, required=True, help="A new capture directory")
    parser.add_argument("--openflow-port", type=int, default=6653)
    parser.add_argument("--controller-api-port", type=int, default=8080)
    parser.add_argument("--plan", action="store_true")
    options = parser.parse_args()
    configurations = load_configurations(options.configuration_file)
    candidates = [cfg for cfg in configurations if cfg.name == options.configuration]
    if len(candidates) != 1:
        parser.error("Unknown configuration: " + options.configuration)
    options.network_configuration = candidates[0]
    options.stock_controller_mode = False
    options.max_host_pairs = 0
    options.pair_seed = 0
    if options.plan:
        print(json.dumps({"controller": options.controller_path,
                          "configuration": options.configuration,
                          "mode": "State creation only; verdicts come from verify_netplumber.py",
                          "snapshots": ["allowed", "blocked", "unblocked before/after learning",
                                        "reblocked", "cleared"]}, indent=2))
        return 0
    validate_test_environment(options)
    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    snapshots = output / "snapshots"
    snapshots.mkdir()
    controller_bytes = Path(options.controller_path).read_bytes()
    (output / "controller_source.py").write_bytes(controller_bytes)
    manifest = {"controller": str(Path(options.controller_path).resolve()),
                "controller_sha256": hashlib.sha256(controller_bytes).hexdigest(),
                "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "mode": "CAPTURE_ONLY_NO_CORRECTNESS_VERDICT", "snapshots": []}
    environment = NetworkTestEnvironment(
        options, {"id": "netplumber_block_unblock_trial", "scenario": "runtime", "blocked": "$destination"},
        output)

    def capture(label):
        environment.checkpoint = label
        environment.wait_for_controller_updates()
        environment.save_network_snapshot(label)
        name = label + ".netplumber.json"
        shutil.copy2(output / name, snapshots / name)
        manifest["snapshots"].append(name)
        print("Captured:", label, flush=True)

    try:
        environment.start_network_and_controller()
        capture_sequence(environment, capture)
        manifest["capture_status"] = "COMPLETE"
        print("Captured six states; no controller correctness verdict has been assigned.")
        return 0
    except Exception as error:
        manifest.update(capture_status="ERROR", error="%s: %s" % (type(error).__name__, error))
        print("Capture ERROR:", error, file=sys.stderr)
        return 2
    finally:
        try:
            environment.cleanup()
        finally:
            (output / "capture_manifest.json").write_text(json.dumps(manifest, indent=2))
            print("Capture directory:", output, flush=True)


if __name__ == "__main__":
    sys.exit(main())
