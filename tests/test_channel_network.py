"""Persistent connection lifecycle, isolated from unfinished identity helpers."""
import socket
import unittest
from unittest.mock import Mock, patch, sentinel

from treasury import network
from treasury.channel import Session, SecureChannel, receive_message, send_message
from treasury.config import SOCKET_TIMEOUT_SECONDS
from treasury.framing import ProtocolError


class StopServer(Exception):
    """End a mocked listener after a finite number of connections."""


class MemberSessionTests(unittest.TestCase):
    def test_connect_once_and_leave_successful_session_open_for_caller(self):
        sock = Mock(spec=socket.socket)
        session = Mock()
        certificate = {"name": "M1"}
        with patch("treasury.network.socket.create_connection", return_value=sock) as connect, \
                patch("treasury.channel.member_handshake", return_value=session) as handshake:
            result = network.open_member_session(
                "127.0.0.1", 6000, "M1", sentinel.signing_key, certificate,
                sentinel.founder_key, weak="unsigned-handshake")

        self.assertIs(result, session)
        connect.assert_called_once_with(("127.0.0.1", 6000),
                                        timeout=SOCKET_TIMEOUT_SECONDS)
        handshake.assert_called_once_with(
            sock, "M1", sentinel.signing_key, certificate, sentinel.founder_key,
            weak="unsigned-handshake")
        sock.close.assert_not_called()
        session.close.assert_not_called()

    def test_missing_identity_dependency_closes_socket_and_propagates(self):
        sock = Mock(spec=socket.socket)
        error = RuntimeError("Identity helpers must be integrated")
        with patch("treasury.network.socket.create_connection", return_value=sock), \
                patch("treasury.channel.member_handshake", side_effect=error):
            with self.assertRaises(RuntimeError) as raised:
                network.open_member_session(
                    "127.0.0.1", 5050, "M1", sentinel.signing_key, {},
                    sentinel.founder_key)
        self.assertIs(raised.exception, error)
        sock.close.assert_called_once_with()

    def test_rejected_handshake_closes_socket_and_propagates(self):
        sock = Mock(spec=socket.socket)
        with patch("treasury.network.socket.create_connection", return_value=sock), \
                patch("treasury.channel.member_handshake",
                      side_effect=ProtocolError("Invalid server signature")):
            with self.assertRaisesRegex(ProtocolError, "Invalid server signature"):
                network.open_member_session(
                    "127.0.0.1", 5050, "M2", sentinel.signing_key, {},
                    sentinel.founder_key)
        sock.close.assert_called_once_with()

    def test_connect_failure_does_not_start_handshake(self):
        with patch("treasury.network.socket.create_connection",
                   side_effect=ConnectionRefusedError("No listener")), \
                patch("treasury.channel.member_handshake") as handshake:
            with self.assertRaises(ConnectionRefusedError):
                network.open_member_session(
                    "127.0.0.1", 5050, "M1", sentinel.signing_key, {},
                    sentinel.founder_key)
        handshake.assert_not_called()


class ServerSessionTests(unittest.TestCase):
    def test_handler_gets_verified_session_and_session_always_closes(self):
        sock = Mock(spec=socket.socket)
        session = Mock()
        handler = Mock()
        certificate = {"name": "server"}
        with patch("treasury.channel.server_handshake", return_value=session) as handshake:
            network.handle_session(
                sock, handler, sentinel.signing_key, certificate,
                sentinel.founder_key, expected_member="M2", weak="no-encryption")

        sock.settimeout.assert_called_once_with(SOCKET_TIMEOUT_SECONDS)
        handshake.assert_called_once_with(
            sock, sentinel.signing_key, certificate, sentinel.founder_key,
            expected_member="M2", weak="no-encryption")
        handler.assert_called_once_with(session)
        session.close.assert_called_once_with()
        sock.close.assert_not_called()  # Session owns its socket after handshaking.

    def test_handler_failure_is_not_swallowed_and_closes_session(self):
        sock = Mock(spec=socket.socket)
        session = Mock()
        error = ValueError("Application handler failed")
        handler = Mock(side_effect=error)
        with patch("treasury.channel.server_handshake", return_value=session):
            with self.assertRaises(ValueError) as raised:
                network.handle_session(sock, handler, sentinel.signing_key, {},
                                       sentinel.founder_key)
        self.assertIs(raised.exception, error)
        session.close.assert_called_once_with()

    def test_missing_identity_dependency_closes_unowned_socket(self):
        sock = Mock(spec=socket.socket)
        handler = Mock()
        error = RuntimeError("Certificate verification is not implemented")
        with patch("treasury.channel.server_handshake", side_effect=error):
            with self.assertRaises(RuntimeError) as raised:
                network.handle_session(sock, handler, sentinel.signing_key, {},
                                       sentinel.founder_key)
        self.assertIs(raised.exception, error)
        handler.assert_not_called()
        sock.close.assert_called_once_with()

    def test_timeout_setup_failure_also_closes_socket(self):
        sock = Mock(spec=socket.socket)
        sock.settimeout.side_effect = OSError("Socket is unavailable")
        with patch("treasury.channel.server_handshake") as handshake:
            with self.assertRaises(OSError):
                network.handle_session(sock, Mock(), sentinel.signing_key, {},
                                       sentinel.founder_key)
        handshake.assert_not_called()
        sock.close.assert_called_once_with()

    def test_two_encrypted_messages_share_one_handler_session(self):
        member_sock, server_sock = socket.socketpair()
        member_sock.settimeout(2)
        server_sock.settimeout(2)
        member = Session(member_sock, "M1", "server", sentinel.server_key,
                         SecureChannel(b"m" * 32, b"s" * 32))
        server = Session(server_sock, "M1", "M1", sentinel.member_key,
                         SecureChannel(b"s" * 32, b"m" * 32))
        received = []

        def handle(session):
            self.assertIs(session, server)
            for _ in range(2):
                message = receive_message(session)
                received.append(message)
                send_message(session, {"type": "reply", "seq": message["seq"]})

        try:
            send_message(member, {"type": "first", "seq": 1})
            send_message(member, {"type": "second", "seq": 2})
            with patch("treasury.channel.server_handshake", return_value=server) as handshake:
                network.handle_session(server_sock, handle, sentinel.signing_key,
                                       {}, sentinel.founder_key)
            handshake.assert_called_once()
            self.assertEqual(received, [{"type": "first", "seq": 1},
                                        {"type": "second", "seq": 2}])
            self.assertTrue(server.closed)
            self.assertEqual(receive_message(member), {"type": "reply", "seq": 1})
            self.assertEqual(receive_message(member), {"type": "reply", "seq": 2})
            self.assertIsNone(receive_message(member))
            self.assertTrue(member.closed)
        finally:
            member.close()
            server.close()


class SessionListenerTests(unittest.TestCase):
    def listener(self):
        listener = unittest.mock.MagicMock(spec=socket.socket)
        listener.__enter__.return_value = listener
        return listener

    def test_protocol_rejection_is_logged_and_next_connection_is_served(self):
        listener = self.listener()
        first, second = Mock(spec=socket.socket), Mock(spec=socket.socket)
        listener.accept.side_effect = [(first, ("127.0.0.1", 1111)),
                                       (second, ("127.0.0.1", 2222)), StopServer()]
        logger, handler = Mock(), Mock()
        with patch("treasury.network.socket.socket", return_value=listener), \
                patch("treasury.network.handle_session",
                      side_effect=[ProtocolError("Unexpected counter"), None]) as handle:
            with self.assertRaises(StopServer):
                network.serve_sessions(
                    handler, sentinel.signing_key, {}, sentinel.founder_key,
                    host="127.0.0.1", port=5051, expected_member="M2",
                    weak="unsigned-handshake", logger=logger)
        listener.bind.assert_called_once_with(("127.0.0.1", 5051))
        listener.listen.assert_called_once_with()
        self.assertEqual(handle.call_count, 2)
        for call, sock in zip(handle.call_args_list, (first, second)):
            self.assertEqual(call.args,
                             (sock, handler, sentinel.signing_key, {}, sentinel.founder_key))
            self.assertEqual(call.kwargs,
                             {"expected_member": "M2", "weak": "unsigned-handshake"})
        logger.warning.assert_called_once()
        self.assertIn("Unexpected counter", str(logger.warning.call_args.args[-1]))

    def test_dependency_failure_stops_listener_after_cleaning_connection(self):
        listener = self.listener()
        conn = Mock(spec=socket.socket)
        listener.accept.return_value = (conn, ("127.0.0.1", 1111))
        handler, logger = Mock(), Mock()
        with patch("treasury.network.socket.socket", return_value=listener), \
                patch("treasury.channel.server_handshake",
                      side_effect=RuntimeError("Identity helper is missing")):
            with self.assertRaisesRegex(RuntimeError, "Identity helper is missing"):
                network.serve_sessions(handler, sentinel.signing_key, {},
                                       sentinel.founder_key, logger=logger)
        conn.close.assert_called_once_with()
        handler.assert_not_called()
        listener.accept.assert_called_once_with()
        logger.warning.assert_not_called()


if __name__ == "__main__":
    unittest.main()
