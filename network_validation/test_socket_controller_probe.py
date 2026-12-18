"""Avoid decoding binary OpenFlow greetings during Mininet's listener probe."""
import socket
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from Helpers.environment import SocketRemoteController
import run_network_tests as runner


class SocketControllerProbeTests(unittest.TestCase):
    def test_probe_never_uses_telnet_shell_or_decodes_openflow(self):
        node = SimpleNamespace(cmd=Mock(side_effect=AssertionError("telnet must not run")))
        connection = Mock()
        connection.recv.side_effect = AssertionError("binary OpenFlow must not be read as text")
        context = Mock()
        context.__enter__ = Mock(return_value=connection)
        context.__exit__ = Mock(return_value=False)
        with patch("Helpers.environment.socket.create_connection", return_value=context) as connect:
            self.assertTrue(SocketRemoteController.isListening(node, "127.0.0.1", 6653))
        connect.assert_called_once_with(("127.0.0.1", 6653), timeout=0.2)
        connection.recv.assert_not_called()
        node.cmd.assert_not_called()

    def test_real_open_listener_is_detected_and_closed_listener_rejected(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            self.assertTrue(SocketRemoteController.isListening(None, "127.0.0.1", port))
        self.assertFalse(SocketRemoteController.isListening(None, "127.0.0.1", port))

    def test_connection_failure_is_not_reported_as_ready(self):
        with patch("Helpers.environment.socket.create_connection", side_effect=TimeoutError):
            self.assertFalse(SocketRemoteController.isListening(None, "127.0.0.1", 6653))

    def test_infrastructure_error_stops_remaining_cases_and_saves_first_error(self):
        with tempfile.TemporaryDirectory() as directory:
            env = Mock()
            env.recorded_events = []
            env.start_network_and_controller.side_effect = RuntimeError("startup failed")
            arguments = ["runner", "--controller", str(runner.VALIDATION_DIRECTORY / "controller_variants/reference_controller.py"),
                         "--configuration", "single_switch_3_hosts", "--results-directory", directory, "--stop-on-error"]
            with patch.object(sys, "argv", arguments), patch.object(runner, "validate_test_environment"), patch.object(
                    runner, "NetworkTestEnvironment", return_value=env) as factory, patch.object(
                    runner, "run_command", return_value="test-version"), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(runner.main(), 2)
            self.assertEqual(factory.call_count, 1)
            env.cleanup.assert_called_once()
            summaries = list(Path(directory).glob("*/summary.json"))
            self.assertEqual(len(summaries), 1)
            rows = json.loads(summaries[0].read_text())
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "ERROR")


if __name__ == "__main__":
    unittest.main()
