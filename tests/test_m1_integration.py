"""End-to-end Milestone 1 test over a real loopback TCP socket.

Drives founder/server/member through the same functions their CLIs call
(minus argparse), so this exercises the full wiring: handshake, certificate
checks, registration, both login modes and a signed request landing in the
ledger. Identity files are redirected into a temp directory so this never
touches the real runtime/ folder.
"""
import logging
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from treasury import channel, founder, member, network, server
from treasury.requests import ServerState


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class M1IntegrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.data_dir = root / "data"
        self.public_dir = root / "public"
        for mod in (founder, server, member):
            self._patch(mod, "DATA_DIR", self.data_dir)
            self._patch(mod, "PUBLIC_DIR", self.public_dir)
        # Match the existing test suite's convention of not writing real log files.
        self._patch(channel, "get_logger", Mock(return_value=Mock(spec=logging.Logger)))
        self.log = Mock(spec=logging.Logger)
        self.port = _free_port()

        founder.init_key(self.log)
        server.init_key(self.log)
        founder.issue_certificate("server", "2026-12-31", self.log)
        for name in ("M1", "M2"):
            member.init_key(name, self.log)
            founder.issue_certificate(name, "2026-12-31", self.log)

        self._start_server()

    def _patch(self, module, name, value):
        p = patch.object(module, name, value)
        p.start()
        self.addCleanup(p.stop)
        return value

    def _start_server(self):
        signing_key, certificate, founder_public_key = server._load_identity()
        self.state = ServerState(server._state_path())

        def handler(session):
            server.dispatch(session, self.state)

        def run():
            network.serve_sessions(handler, signing_key, certificate, founder_public_key,
                                   host="127.0.0.1", port=self.port, logger=None)

        self.server_thread = threading.Thread(target=run, daemon=True)
        self.server_thread.start()
        self._wait_until_listening()

    def _wait_until_listening(self, timeout=5.0):
        import time

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.02)
        raise AssertionError("server never started listening")

    def _connect(self, name, weak=None):
        signing_key, certificate, founder_public_key = member._load_identity(name)
        session = network.open_member_session("127.0.0.1", self.port, name, signing_key,
                                              certificate, founder_public_key, weak=weak)
        return session, signing_key

    def test_member_registers_logs_in_interactively_and_spends(self):
        session, signing_key = self._connect("M1")
        try:
            last_seq = member.authenticate(session, "M1", "interactive", self.log)
            self.assertEqual(last_seq, 0)
            result = member.send_request(session, "M1", signing_key, 1, "spend",
                                         {"amount": 50, "reason": "pizza"}, self.log)
            self.assertEqual(result, {"type": "request_result", "ok": True, "seq": 1})
        finally:
            session.close()
        self.assertEqual(self.state.last_sequence("M1"), 1)

    def test_member_registers_logs_in_noninteractively_and_spends(self):
        session, signing_key = self._connect("M2")
        try:
            member.authenticate(session, "M2", "noninteractive", self.log)
            result = member.send_request(session, "M2", signing_key, 1, "spend",
                                         {"amount": 20, "reason": "snacks"}, self.log)
            self.assertTrue(result["ok"])
        finally:
            session.close()
        self.assertEqual(self.state.last_sequence("M2"), 1)

    def test_two_members_each_get_their_own_sequence_and_ledger_entry(self):
        for name, amount in (("M1", 50), ("M2", 20)):
            session, signing_key = self._connect(name)
            try:
                member.authenticate(session, name, "interactive", self.log)
                member.send_request(session, name, signing_key, 1, "spend",
                                    {"amount": amount, "reason": "x"}, self.log)
            finally:
                session.close()
        self.assertEqual(self.state.last_sequence("M1"), 1)
        self.assertEqual(self.state.last_sequence("M2"), 1)
        self.assertEqual(len(self.state._state["ledger"]), 2)

    def test_reconnecting_and_logging_in_again_keeps_the_sequence(self):
        session, signing_key = self._connect("M1")
        try:
            member.authenticate(session, "M1", "interactive", self.log)
            member.send_request(session, "M1", signing_key, 1, "spend",
                                {"amount": 10, "reason": "x"}, self.log)
        finally:
            session.close()

        session2, signing_key2 = self._connect("M1")
        try:
            last_seq = member.authenticate(session2, "M1", "interactive", self.log)
            self.assertEqual(last_seq, 1)
            result = member.send_request(session2, "M1", signing_key2, 2, "spend",
                                         {"amount": 5, "reason": "y"}, self.log)
            self.assertTrue(result["ok"])
        finally:
            session2.close()
        self.assertEqual(self.state.last_sequence("M1"), 2)

    def test_replaying_an_old_sequence_on_a_new_connection_is_rejected(self):
        session, signing_key = self._connect("M1")
        try:
            member.authenticate(session, "M1", "interactive", self.log)
            member.send_request(session, "M1", signing_key, 1, "spend",
                                {"amount": 10, "reason": "x"}, self.log)
        finally:
            session.close()

        session2, signing_key2 = self._connect("M1")
        try:
            member.authenticate(session2, "M1", "interactive", self.log)
            result = member.send_request(session2, "M1", signing_key2, 1, "spend",
                                         {"amount": 10, "reason": "x"}, self.log)
            self.assertEqual(result, {"type": "error", "code": "stale_sequence"})
        finally:
            session2.close()
        self.assertEqual(self.state.last_sequence("M1"), 1)

    def test_tampered_certificate_group_is_rejected(self):
        # Tamper with M1's own stored certificate to claim a different group.
        # Re-signing it is impossible without the founder key, so both the
        # GROUP check and the signature check would independently reject it.
        import json
        cert_path = self.public_dir / "certificates" / "M1.json"
        certificate = json.loads(cert_path.read_text())
        certificate["group"] = "99999999-99999999-99999999"
        cert_path.write_text(json.dumps(certificate))
        with self.assertRaises(Exception):
            session, _ = self._connect("M1")
            session.close()


if __name__ == "__main__":
    unittest.main()
