"""Check history expectations and sensitivity using policy models, without Mininet.

These checks validate the test suite's assertions, not the real controllers.
"""
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from Helpers.environment import NetworkTestEnvironment
from Helpers.topology import load_configurations
from Helpers.topology import host_mac_address
from cases.trace import test_action_trace as run_trace

ROOT = Path(__file__).resolve().parent
CASES = json.loads((ROOT / 'history_sequences/current_capabilities.json').read_text())


class PolicyModel:
    """A small independent destination-policy model and deliberate faulty versions."""

    def __init__(self, case, fault=None):
        self.test_case = case
        self.fault = fault
        self.blocked = set()
        self.cached = set()
        self.recorded_events = []
        self.checkpoint = 'setup'

    def learn_host_locations(self):
        pass

    def establish_cached_forwarding(self, source, destination):
        assert destination not in self.blocked
        self.cached.add((source, destination))

    def replace_destination_blocklist(self, blocked):
        if self.fault == 'union_instead_of_replace':
            self.blocked.update(blocked)
        else:
            self.blocked = set(blocked)

    def relocate_host_port(self, host):
        if self.fault == 'movement_clears_policy':
            self.blocked.clear()

    def get_controller_status(self):
        return {'blocked': sorted(self.blocked)}

    def send_controller_request(self, method, endpoint, body, expected_http_status):
        assert (method, endpoint, expected_http_status) == ('PUT', 'policy', 400)
        if self.fault == 'invalid_update_clears_policy':
            self.blocked.clear()
        return {}

    def assert_packet_delivery(self, source, destination, receivers, expected):
        allowed = destination not in self.blocked
        if self.fault == 'block_source_too':
            allowed = allowed and source not in self.blocked
        if self.fault == 'cached_bypass' and (source, destination) in self.cached:
            allowed = True
        if self.fault == 'drop_everything':
            allowed = False
        assert expected == {destination: allowed}, (
            self.checkpoint, source, destination, expected, allowed
        )
        assert receivers == [destination]


class HistorySequenceTests(unittest.TestCase):
    def test_repeated_moves_keep_the_original_interface_name(self):
        configuration = load_configurations(
            ROOT / 'network_configurations.json', ['single_switch_3_hosts']
        )[0]
        environment = NetworkTestEnvironment(
            SimpleNamespace(network_configuration=configuration), CASES[2], ROOT
        )
        environment.send_test_packets = Mock()
        environment.save_network_snapshot = Mock()
        environment.wait_for_controller_updates = Mock()
        environment.get_controller_status = lambda: {
            'learned': {'1': {host_mac_address('h2'): configuration.attachments['h2'][1]}}
        }
        assigned = {}

        def command(arguments):
            if arguments[:3] == ['ovs-vsctl', 'set', 'Interface']:
                self.assertEqual(arguments[3], 's1-eth2')
                assigned[arguments[3]] = arguments[4].split('=')[1]
                return ''
            if arguments[:3] == ['ovs-vsctl', 'get', 'Interface']:
                return assigned[arguments[3]]
            return ''

        def wait(predicate):
            self.assertTrue(predicate())

        with patch('Helpers.environment.run_command', side_effect=command), patch(
            'Helpers.environment.wait_for_condition', side_effect=wait
        ):
            environment.relocate_host_port('h2')
            environment.relocate_host_port('h2')
        self.assertEqual(environment.send_test_packets.call_count, 2)

    def resolved(self, case, configuration):
        return NetworkTestEnvironment(
            SimpleNamespace(network_configuration=configuration), case, ROOT
        ).test_case

    def test_expected_histories_match_contract_on_every_fixture(self):
        configurations = load_configurations(ROOT / 'network_configurations.json', None)
        self.assertEqual(len(CASES), 6)
        self.assertEqual(len({case['id'] for case in CASES}), 6)
        for config in configurations:
            for case in CASES:
                with self.subTest(configuration=config.name, case=case['id']):
                    roles = config.roles
                    self.assertEqual(len(set(roles.values())), 3)
                    self.assertTrue(config.hosts_connected(roles['source'], roles['destination']))
                    self.assertTrue(config.hosts_connected(roles['source'], roles['other']))
                    run_trace(PolicyModel(self.resolved(case, config)))

    def test_histories_reject_deliberately_wrong_policy_models(self):
        configuration = load_configurations(
            ROOT / 'network_configurations.json', ['single_switch_3_hosts']
        )[0]
        detectors = {
            'union_instead_of_replace': 'history_policy_replacement',
            'cached_bypass': 'history_policy_replacement',
            'block_source_too': 'history_policy_replacement',
            'drop_everything': 'history_policy_replacement',
            'movement_clears_policy': 'history_blocked_destination_moves_twice',
            'invalid_update_clears_policy': 'history_invalid_updates_between_moves',
        }
        for fault, case_id in detectors.items():
            case = next(case for case in CASES if case['id'] == case_id)
            with self.subTest(fault=fault):
                with self.assertRaises(AssertionError):
                    run_trace(PolicyModel(self.resolved(case, configuration), fault))


if __name__ == '__main__':
    unittest.main()
