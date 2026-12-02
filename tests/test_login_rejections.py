"""Malformed auth input, one-use nonces and public login demonstration logs."""
import logging
import unittest
from unittest.mock import patch

from treasury.encoding import H
from treasury.group_params import G, P, Q
from treasury.login import handle_auth_message, make_noninteractive_response
from test_login_handlers import FakeServerState, fake_session


class LoginRejectionTests(unittest.TestCase):
    def setUp(self):
        self.state = FakeServerState()
        self.secret = int("123456789abcdef0123456789abcdef0", 16)
        self.public = pow(G, self.secret, P)
        self.state.register("M1", self.public)
        self.send_patch = patch("treasury.channel.send_message")
        self.send = self.send_patch.start()
        self.addCleanup(self.send_patch.stop)

    def start_noninteractive(self, session):
        handle_auth_message(session, {"type": "login_start", "mode": "noninteractive"},
                            self.state)
        return session.pending_login["N"]

    def response(self, N):
        R, z = make_noninteractive_response("M1", self.secret, self.public, N, P, Q, G)
        return {"type": "login_response", "R": format(R, "x"), "z": format(z, "x")}

    def test_non_string_message_types_are_protocol_rejections(self):
        for message_type in ([], {}, None, 1, True):
            with self.subTest(message_type=message_type):
                session = fake_session()
                handle_auth_message(session, {"type": message_type}, self.state)
                self.assertEqual(self.send.call_args.args[1],
                                 {"type": "error", "code": "unexpected_message"})
                self.assertFalse(session.logged_in)
                self.assertIsNone(session.pending_login)

    def test_wrong_proof_consumes_nonce_before_rejecting_and_closing(self):
        session = fake_session()
        N = self.start_noninteractive(session)
        message = self.response(N)
        message["z"] = format((int(message["z"], 16) + 1) % Q, "x")
        with patch.object(self.state, "consume_nonce", wraps=self.state.consume_nonce) as consume:
            handle_auth_message(session, message, self.state)
        consume.assert_called_once_with(N)
        self.assertIn(N, self.state._used)
        self.assertTrue(session.closed)
        self.assertFalse(session.logged_in)
        self.assertIsNone(session.pending_login)
        self.assertEqual(self.send.call_args.args[1],
                         {"type": "error", "code": "invalid_login"})

    def test_malformed_proof_also_consumes_nonce_and_closes(self):
        bad_responses = (
            {"type": "login_response", "R": "4"},
            {"type": "login_response", "R": "nothex", "z": "1"},
            {"type": "login_response", "R": "04", "z": "1"},
            {"type": "login_response", "R": "4", "z": True},
            {"type": "login_response", "R": "4", "z": "1", "N": "0"},
        )
        for message in bad_responses:
            with self.subTest(message=message):
                session = fake_session()
                N = self.start_noninteractive(session)
                handle_auth_message(session, message, self.state)
                self.assertIn(N, self.state._used)
                self.assertTrue(session.closed)
                self.assertFalse(session.logged_in)
                self.assertIsNone(session.pending_login)
                self.assertEqual(self.send.call_args.args[1],
                                 {"type": "error", "code": "bad_request"})

    def test_valid_proof_consumes_once_before_authentication_and_cannot_replay(self):
        session = fake_session()
        N = self.start_noninteractive(session)
        message = self.response(N)
        consume_nonce = self.state.consume_nonce

        def consume(nonce):
            self.assertFalse(session.logged_in)
            self.assertIsNone(session.pending_login)
            consume_nonce(nonce)

        with patch.object(self.state, "consume_nonce", side_effect=consume) as consume_call:
            handle_auth_message(session, message, self.state)
            self.assertTrue(session.logged_in)
            handle_auth_message(session, message, self.state)
        consume_call.assert_called_once_with(N)
        self.assertEqual(self.send.call_args.args[1],
                         {"type": "error", "code": "unexpected_message"})

    def test_malformed_interactive_response_closes(self):
        session = fake_session()
        handle_auth_message(session, {"type": "login_start", "mode": "interactive", "R": "4"},
                            self.state)
        handle_auth_message(session, {"type": "login_response", "z": "01"}, self.state)
        self.assertTrue(session.closed)
        self.assertIsNone(session.pending_login)
        self.assertFalse(session.logged_in)

    def test_consumption_failure_cannot_authenticate(self):
        session = fake_session()
        N = self.start_noninteractive(session)
        message = self.response(N)
        self.state.consume_nonce(N)
        handle_auth_message(session, message, self.state)
        self.assertTrue(session.closed)
        self.assertFalse(session.logged_in)
        self.assertEqual(self.send.call_args.args[1],
                         {"type": "error", "code": "invalid_login"})

    def test_success_logs_public_noninteractive_values_and_not_secrets(self):
        logger = logging.getLogger("test.login.public-values")
        session = fake_session()
        session._logger = logger
        k = int("fedcba9876543210fedcba9876543210", 16)
        R = pow(G, k, P)
        with self.assertLogs(logger, level="INFO") as captured:
            N = self.start_noninteractive(session)
            e = H("login", "M1", self.public, R, N, q=Q)
            z = (k + e * self.secret) % Q
            handle_auth_message(session, {"type": "login_response", "R": format(R, "x"),
                                          "z": format(z, "x")}, self.state)
        output = "\n".join(captured.output)
        for label, value in (("R", R), ("e", e), ("z", z), ("N", N)):
            self.assertIn(f"{label}={format(value, 'x')[:8]}", output)
        self.assertIn("g^z = R*X^e: OK", output)
        self.assertIn("decision=accepted", output)
        self.assertIn("nonce consumed", output)
        self.assertNotIn(format(self.secret, "x"), output)
        self.assertNotIn(format(k, "x"), output)

    def test_failed_interactive_proof_logs_failed_equation_and_decision(self):
        logger = logging.getLogger("test.login.failed-values")
        session = fake_session()
        session._logger = logger
        with self.assertLogs(logger, level="INFO") as captured:
            with patch("treasury.login.secrets.randbelow", return_value=1):
                handle_auth_message(session,
                                    {"type": "login_start", "mode": "interactive", "R": "4"},
                                    self.state)
            handle_auth_message(session, {"type": "login_response", "z": "0"}, self.state)
        output = "\n".join(captured.output)
        self.assertIn("R=4 e=1 z=0", output)
        self.assertIn("g^z = R*X^e: FAILED", output)
        self.assertIn("decision=rejected", output)
        self.assertIn("invalid_login", output)
        self.assertNotIn(format(self.secret, "x"), output)


if __name__ == "__main__":
    unittest.main()
