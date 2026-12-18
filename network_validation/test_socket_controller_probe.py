"""Avoid decoding binary OpenFlow greetings during Mininet's listener probe."""
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from Helpers.environment import SocketRemoteController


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


if __name__ == "__main__":
    unittest.main()
