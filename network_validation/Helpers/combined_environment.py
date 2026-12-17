"""Combine real packet evidence with retained immediate and settled rule snapshots."""
from .environment import NetworkTestEnvironment
from .netplumber_environment import NetPlumberEnvironment, verify_case
from .results import BehaviorFailure


class CombinedEnvironment(NetPlumberEnvironment):
    """Execute the original scenarios and check all pairs at major checkpoints."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.execution_complete = False
        self.execution_checks = 0
        self.learning_scope_ready = False

    def assert_packet_delivery(self, source_host_name, destination_host_name,
                               receiver_host_names, expected_delivery=True, packet_count=3):
        receivers = list(receiver_host_names)
        expectations = (dict(expected_delivery) if isinstance(expected_delivery, dict)
                        else {host: expected_delivery for host in receivers})
        # Once sources have been deliberately announced, inspect every other host
        # for leakage. Preserve the original flooding expectations before learning.
        if self.learning_scope_ready:
            for host in self.host_names:
                if host != source_host_name and host not in receivers:
                    receivers.append(host)
                    expectations[host] = False
        self.capture_verifier_state("before_execution_probe")
        try:
            NetworkTestEnvironment.assert_packet_delivery(
                self, source_host_name, destination_host_name, receivers, expectations, packet_count)
        except BehaviorFailure:
            # Preserve the faulty installed state too; never hide the packet failure.
            try:
                self.capture_verifier_state("after_failed_execution_probe")
            except Exception as error:
                self.recorded_events.append({"failed_probe_snapshot_error": repr(error)})
            raise
        self.execution_checks += 1
        self.recorded_events.append({"combined_execution_check": {
            "source": source_host_name, "destination": destination_host_name,
            "checkpoint": self.checkpoint, "status": "PASS", "expect": expectations}})

    def assert_ping_delivery(self, source_host_name, destination_host_name, expected_delivery=True):
        NetworkTestEnvironment.assert_ping_delivery(self, source_host_name, destination_host_name, expected_delivery)
        self.execution_checks += 1
        self.capture_verifier_state("after_ping_execution")

    def assess_checkpoint(self, reason):
        # Immediate snapshots were taken by the caller BEFORE these extra probes.
        # Announcing all sources avoids assuming unicast behavior for unknown hosts.
        if not self.learning_scope_ready:
            NetworkTestEnvironment.learn_host_locations(self)
            self.learning_scope_ready = True
        self.recorded_events.append({"combined_checkpoint_probe_sweep": reason})
        if getattr(self.options, "verbose", False):
            print("    %s: checking %d directed pairs with real packets" %
                  (reason, len(self.host_names) * (len(self.host_names) - 1)), flush=True)
        for source in self.host_names:
            for destination in self.host_names:
                if source != destination:
                    self.assert_expected_destination_delivery(source, destination)
        self.capture_verifier_state("settled_after_" + reason)

    def learn_host_locations(self, host_names=None):
        NetworkTestEnvironment.learn_host_locations(self, host_names)
        self.learning_scope_ready = not host_names or set(host_names) == set(self.host_names)
        self.capture_verifier_state("learn")
        self.assess_checkpoint("learning")

    def establish_cached_forwarding(self, source, destination):
        NetworkTestEnvironment.establish_cached_forwarding(self, source, destination)
        self.capture_verifier_state("cache_traffic")

    def replace_destination_blocklist(self, hosts):
        super().replace_destination_blocklist(hosts)
        self.assess_checkpoint("policy_replacement")

    def relocate_host_port(self, host):
        super().relocate_host_port(host)
        self.assess_checkpoint("movement")

    def send_controller_request(self, method, api_endpoint, json_body=None, expected_http_status=200):
        response = super().send_controller_request(method, api_endpoint, json_body, expected_http_status)
        if method == "PUT" and api_endpoint == "policy" and expected_http_status == 400:
            self.assess_checkpoint("invalid_policy_rejection")
        return response

    def run_test_scenario(self):
        # Use the original packet/counter/ping scenario functions, including traces.
        NetworkTestEnvironment.run_test_scenario(self)
        self.assess_checkpoint("scenario_complete")
        self.capture_verifier_state("scenario_complete")
        self.execution_complete = True


def verify_combined_case(environment, result):
    """A functional PASS never relabels unresolved snapshots as formal proofs."""
    prior = result["status"]
    result["execution_status"] = ("PASS" if prior == "PASS" and environment.execution_complete
                                  else prior if prior != "PASS" else "INCOMPLETE")
    result["execution_checks"] = environment.execution_checks
    if result["execution_status"] == "INCOMPLETE":
        result.update(status="ERROR", error="Execution checks did not complete")
    verify_case(environment, result)
    result["oracle"] = "combined"
    result["assurance"] = "NO_COMPLETE_RESULT"
    if result["execution_status"] == "PASS" and result["status"] == "PASS":
        result["assurance"] = "EXECUTION_AND_CAPTURED_RULES_PASS"
    elif (result["execution_status"] == "PASS" and result["status"] == "INCONCLUSIVE"
          and not environment.unverified_properties
          and result.get("snapshot_verification_status") == "INCONCLUSIVE"
          and result.get("unresolved_kinds", []) == ["controller"]):
        result["status"] = "PASS"
        result["assurance"] = "EXECUTION_PASS_WITH_PARTIAL_SNAPSHOT_PROOF"
        result.pop("error", None)
    elif result["status"] == "FAIL":
        result["assurance"] = "VIOLATION_DETECTED"
