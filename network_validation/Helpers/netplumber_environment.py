"""Run the existing scenarios with snapshot verification instead of packet oracles."""
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

from .environment import NetworkTestEnvironment, VALIDATION_DIRECTORY


class NetPlumberEnvironment(NetworkTestEnvironment):
    """Preserve scenario actions and API checks; defer data-plane judgments to NetPlumber."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.verifier_snapshots = []
        self.unverified_properties = set()

    def capture_verifier_state(self, reason):
        self.wait_for_controller_updates()
        label = "netplumber_%04d" % (len(self.verifier_snapshots) + 1)
        super().save_network_snapshot(label)
        path = self.evidence_directory / (label + ".netplumber.json")
        payload = json.loads(path.read_text())
        payload["metadata"]["scenario_action"] = reason
        path.write_text(json.dumps(payload, indent=2))
        self.verifier_snapshots.append(path)

    def learn_host_locations(self, host_names=None):
        super().learn_host_locations(host_names)
        self.capture_verifier_state("learn")

    def replace_destination_blocklist(self, hosts):
        # Capture immediately: sending new traffic first could hide cached-path bugs.
        super().replace_destination_blocklist(hosts)
        self.capture_verifier_state("policy_replacement")

    def send_controller_request(self, method, api_endpoint, json_body=None, expected_http_status=200):
        response = super().send_controller_request(method, api_endpoint, json_body, expected_http_status)
        if method == "PUT" and api_endpoint == "policy" and expected_http_status == 400:
            self.capture_verifier_state("invalid_policy_rejected")
        return response

    def relocate_host_port(self, host):
        super().relocate_host_port(host, check_rules=False)
        self.capture_verifier_state("host_moved")

    def establish_cached_forwarding(self, source, destination):
        if not self.delivery_expectation(source, destination)["allowed"]:
            raise ValueError("Scenario requested a cached path to a blocked/disconnected destination")
        self.send_test_packets(source, destination)
        self.capture_verifier_state("cache_traffic")

    def assert_packet_delivery(self, source_host_name, destination_host_name,
                               receiver_host_names, expected_delivery=True, packet_count=3):
        self.recorded_events.append({"netplumber_observation": {
            "source": source_host_name, "destination": destination_host_name,
            "receivers": receiver_host_names, "requested_expectation": expected_delivery}})
        # Preserve the scenario's traffic, but never use packet counts as the verdict.
        self.packet_identifier = self.packet_identifier % 65535 + 1
        self.send_test_packets(source_host_name, destination_host_name, packet_count=packet_count)
        self.capture_verifier_state("observe_after_traffic")

    def assert_forwarding_table_behavior(self, source, destination, expected_delivery):
        self.capture_verifier_state("forwarding_observation")
        return {"status": "DEFERRED_TO_NETPLUMBER"}

    def assert_ping_delivery(self, source_host_name, destination_host_name, expected_delivery=True):
        self.unverified_properties.add("Actual ARP/ICMP request-reply success")
        self.send_test_packets(source_host_name, destination_host_name)
        self.capture_verifier_state("ping_case_forwarding_state")

    def run_test_scenario(self):
        scenario = self.test_case["scenario"]
        if scenario == "known":
            # The packet version also checks hit counters; do not fabricate those here.
            self.unverified_properties.add("Cached-rule packet-counter increments")
            self.learn_host_locations()
            for source, destination in self.selected_host_pairs():
                if self.delivery_expectation(source, destination)["allowed"]:
                    self.establish_cached_forwarding(source, destination)
                self.assert_expected_destination_delivery(source, destination)
        elif scenario == "ping":
            self.learn_host_locations()
            for source, destination in self.selected_host_pairs():
                self.assert_expected_ping_delivery(source, destination)
        else:
            if scenario == "unknown":
                self.unverified_properties.add("Unknown-destination controller Packet-Out flooding")
            super().run_test_scenario()
        self.capture_verifier_state("scenario_complete")


def verify_case(environment, result):
    """Merge real-engine evidence without converting setup failures into PASS."""
    output = environment.evidence_directory / "netplumber-verification"
    result["oracle"] = "netplumber"
    result["retained_checks"] = ["API status/rejection", "barrier completion", "learning readiness"]
    result["unverified_properties"] = sorted(environment.unverified_properties)
    if not environment.verifier_snapshots:
        if result["status"] == "PASS":
            result.update(status="ERROR", error="No verifier snapshots were captured")
        return
    command = [sys.executable, str(VALIDATION_DIRECTORY / "verify_netplumber.py"),
               "--fave-root", str(Path(environment.options.fave_root).resolve()),
               "--output", str(output)]
    for path in environment.verifier_snapshots:
        command += ["--snapshot", str(path)]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, start_new_session=True)
    try:
        text, _ = process.communicate(timeout=max(120, 30 * len(environment.verifier_snapshots)))
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            text, _ = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            text, _ = process.communicate()
        (environment.evidence_directory / "netplumber-console.log").write_text(text)
        result.update(status="ERROR", error="Verifier exceeded its case deadline")
        return
    (environment.evidence_directory / "netplumber-console.log").write_text(text)
    report_path = output / "report.json"
    if not report_path.exists():
        result.update(status="ERROR", error="Verifier produced no report; inspect netplumber-console.log")
        return
    report = json.loads(report_path.read_text())
    entries = report.get("snapshots", [])
    result["netplumber_report"] = str(report_path)
    result["netplumber_counts"] = {
        status: sum(entry.get("counts", {}).get(status, 0) for entry in entries)
        for status in ("PASS", "FAIL", "INCONCLUSIVE")}
    statuses = [entry["status"] for entry in entries]
    result["unresolved_kinds"] = sorted({kind for entry in entries for query in entry.get("queries", [])
                                         for kind in query.get("unresolved_kinds", [])})
    settled = [entry for entry in entries
               if entry.get("metadata", {}).get("scenario_action", "").startswith("settled_after_")]
    result["settled_snapshot_counts"] = {status: sum(entry["status"] == status for entry in settled)
                                         for status in ("PASS", "FAIL", "INCONCLUSIVE", "ERROR")}
    result["snapshot_verification_status"] = (
        "ERROR" if len(entries) != len(environment.verifier_snapshots) or "ERROR" in statuses else
        "FAIL" if "FAIL" in statuses else "INCONCLUSIVE" if "INCONCLUSIVE" in statuses else
        "PASS" if statuses and all(s == "PASS" for s in statuses) else "ERROR")
    if result["status"] != "PASS":
        return  # Preserve a prior scenario/API/cleanup finding, retaining proof coverage.
    if len(entries) != len(environment.verifier_snapshots) or "ERROR" in statuses:
        result.update(status="ERROR", error="Incomplete/unsupported verifier analysis; inspect report")
    elif "FAIL" in statuses:
        result.update(status="FAIL", error="NetPlumber found a forwarding/policy violation")
    elif "INCONCLUSIVE" in statuses or environment.unverified_properties:
        result.update(status="INCONCLUSIVE", error="Controller-bound/unsupported behavior or an unverified case property")
    elif process.returncode != 0 or not statuses or any(s != "PASS" for s in statuses):
        result.update(status="ERROR", error="Unexpected verifier result")
