"""Check state creation separately from the verifier's correctness judgments."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from capture_netplumber_trial import capture_sequence, warm_forwarding


class CaptureChecks(unittest.TestCase):
    def environment(self):
        blocked = set()
        environment = SimpleNamespace(host_names=["h1", "h2", "h3"], roles={"destination": "h2"},
                                      send_test_packets=Mock(), wait_for_controller_updates=Mock())
        environment.delivery_expectation = lambda src, dst: {"allowed": dst not in blocked}
        def replace(hosts):
            blocked.clear()
            blocked.update(hosts)
        environment.replace_destination_blocklist = Mock(side_effect=replace)
        environment.blocked = blocked
        return environment

    def test_sequence_records_independent_policy_at_six_checkpoints(self):
        environment = self.environment()
        states = []
        capture_sequence(environment, lambda label: states.append((label, sorted(environment.blocked))))
        self.assertEqual([state for _, state in states], [[], ["h2"], [], [], ["h2"], []])
        self.assertEqual(len({label for label, _ in states}), 6)

    def test_warming_skips_blocked_destinations_for_unicast(self):
        environment = self.environment()
        environment.blocked.add("h2")
        warm_forwarding(environment)
        for call in environment.send_test_packets.call_args_list:
            if call.kwargs.get("packet_kind") != "arp":
                self.assertNotEqual(call.args[1], "h2")

    def test_sequence_does_not_call_packet_correctness_assertions(self):
        environment = self.environment()
        environment.assert_packet_delivery = Mock(side_effect=AssertionError("Unexpected packet oracle"))
        environment.assert_destination_delivery = Mock(side_effect=AssertionError("Unexpected packet oracle"))
        capture_sequence(environment, lambda label: None)
        environment.assert_packet_delivery.assert_not_called()
        environment.assert_destination_delivery.assert_not_called()


if __name__ == "__main__":
    unittest.main()
