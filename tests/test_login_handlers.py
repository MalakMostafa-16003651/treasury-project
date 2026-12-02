import secrets
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from treasury.group_params import G, P, Q
from treasury.login import (
    handle_auth_message,
    make_interactive_commitment,
    make_interactive_response,
    make_noninteractive_response,
    register_login_secret,
    start_auth,
)

# This is a test double for Kenzy's ServerState (treasury/requests.py), not
# her implementation: it exists so login.py's handlers can be tested against
# the agreed interface (get_registration/register/last_sequence/
# issue_login_nonce/consume_nonce) without depending on, or asserting
# anything about, requests.py itself. Compare test_channel_handshake.py,
# which does the same for the identity helpers.


class FakeServerState:
    def __init__(self):
        self._members = {}
        self._issued = set()
        self._used = set()

    def get_registration(self, name):
        return self._members.get(name)

    def register(self, name, X_M):
        existing = self._members.get(name)
        if existing is not None:
            if existing != X_M:
                raise ValueError(f"{name} is already registered with a different X_M")
            return
        self._members[name] = X_M

    def last_sequence(self, name):
        return 0

    def issue_login_nonce(self):
        while True:
            N = secrets.randbelow(1 << 128)
            if N not in self._issued:
                self._issued.add(N)
                return N

    def consume_nonce(self, N):
        if N not in self._issued:
            raise ValueError("Login nonce was never issued by this server")
        if N in self._used:
            raise ValueError("Login nonce has already been consumed")
        self._used.add(N)


def fake_session(name="M1", logged_in=False, pending_login=None):
    session = SimpleNamespace(member_name=name, logged_in=logged_in,
                              pending_login=pending_login, closed=False)

    def close():
        session.closed = True
        session.logged_in = False
        session.pending_login = None

    session.close = close
    return session


class AuthHandlerTests(unittest.TestCase):
    def setUp(self):
        self.state = FakeServerState()
        self.send_patch = patch("treasury.channel.send_message")
        self.send = self.send_patch.start()
        self.addCleanup(self.send_patch.stop)

    def _last(self):
        return self.send.call_args.args[1]

    def test_start_auth_reports_unregistered(self):
        session = fake_session()
        start_auth(session, self.state)
        self.send.assert_called_once_with(session, {"type": "auth_status", "registered": False})

    def test_start_auth_reports_registered(self):
        self.state.register("M1", 5)
        session = fake_session()
        start_auth(session, self.state)
        self.send.assert_called_once_with(session, {"type": "auth_status", "registered": True})

    def test_register_then_interactive_login_round_trip(self):
        session = fake_session()
        x_M, X_M = register_login_secret("M1", P, Q, G)
        handle_auth_message(session, {"type": "register", "X_M": format(X_M, "x")}, self.state)
        self.assertEqual(self._last(), {"type": "register_result", "ok": True})
        self.assertEqual(self.state.get_registration("M1"), X_M)

        k, R = make_interactive_commitment(P, Q, G)
        handle_auth_message(session, {"type": "login_start", "mode": "interactive",
                                      "R": format(R, "x")}, self.state)
        challenge = self._last()
        self.assertEqual(challenge["type"], "login_challenge")
        e = int(challenge["e"], 16)
        z = make_interactive_response(x_M, k, e, Q)
        handle_auth_message(session, {"type": "login_response", "z": format(z, "x")}, self.state)
        self.assertEqual(self._last(), {"type": "login_result", "ok": True, "last_seq": 0})
        self.assertTrue(session.logged_in)
        self.assertFalse(session.closed)

    def test_register_then_noninteractive_login_round_trip(self):
        session = fake_session("M2")
        x_M, X_M = register_login_secret("M2", P, Q, G)
        handle_auth_message(session, {"type": "register", "X_M": format(X_M, "x")}, self.state)
        self.assertTrue(self._last()["ok"])

        handle_auth_message(session, {"type": "login_start", "mode": "noninteractive"}, self.state)
        nonce_message = self._last()
        self.assertEqual(nonce_message["type"], "login_nonce")
        N = int(nonce_message["N"], 16)
        R, z = make_noninteractive_response("M2", x_M, X_M, N, P, Q, G)
        handle_auth_message(session, {"type": "login_response", "R": format(R, "x"),
                                      "z": format(z, "x")}, self.state)
        self.assertEqual(self._last(), {"type": "login_result", "ok": True, "last_seq": 0})
        self.assertTrue(session.logged_in)

    def test_wrong_z_in_interactive_login_is_rejected_and_closes(self):
        session = fake_session()
        x_M, X_M = register_login_secret("M1", P, Q, G)
        self.state.register("M1", X_M)
        _, R = make_interactive_commitment(P, Q, G)
        handle_auth_message(session, {"type": "login_start", "mode": "interactive",
                                      "R": format(R, "x")}, self.state)
        handle_auth_message(session, {"type": "login_response", "z": "1"}, self.state)
        self.assertEqual(self._last(), {"type": "error", "code": "invalid_login"})
        self.assertTrue(session.closed)
        self.assertFalse(session.logged_in)

    def test_replaying_a_noninteractive_login_response_is_rejected_and_closes(self):
        session = fake_session("M2")
        x_M, X_M = register_login_secret("M2", P, Q, G)
        self.state.register("M2", X_M)
        handle_auth_message(session, {"type": "login_start", "mode": "noninteractive"}, self.state)
        N = int(self._last()["N"], 16)
        R, z = make_noninteractive_response("M2", x_M, X_M, N, P, Q, G)
        handle_auth_message(session, {"type": "login_response", "R": format(R, "x"),
                                      "z": format(z, "x")}, self.state)
        self.assertTrue(session.logged_in)

        # A fresh session replays the captured (R, z, N): the equation still
        # holds, but the nonce was already consumed.
        replay_session = fake_session("M2")
        replay_session.pending_login = {"mode": "noninteractive", "N": N}
        handle_auth_message(replay_session, {"type": "login_response", "R": format(R, "x"),
                                             "z": format(z, "x")}, self.state)
        self.assertEqual(self._last(), {"type": "error", "code": "invalid_login"})
        self.assertTrue(replay_session.closed)
        self.assertFalse(replay_session.logged_in)

    def test_second_login_start_while_pending_is_rejected(self):
        session = fake_session()
        self.state.register("M1", 5)
        handle_auth_message(session, {"type": "login_start", "mode": "noninteractive"}, self.state)
        handle_auth_message(session, {"type": "login_start", "mode": "noninteractive"}, self.state)
        self.assertEqual(self._last(), {"type": "error", "code": "unexpected_message"})

    def test_login_response_without_a_pending_login_is_rejected(self):
        session = fake_session()
        self.state.register("M1", 5)
        handle_auth_message(session, {"type": "login_response", "z": "1"}, self.state)
        self.assertEqual(self._last(), {"type": "error", "code": "unexpected_message"})

    def test_login_start_before_registration_is_rejected(self):
        session = fake_session()
        handle_auth_message(session, {"type": "login_start", "mode": "noninteractive"}, self.state)
        self.assertEqual(self._last(), {"type": "error", "code": "not_registered"})

    def test_registering_a_different_value_is_rejected_and_closes(self):
        session = fake_session()
        self.state.register("M1", 5)
        handle_auth_message(session, {"type": "register", "X_M": "6"}, self.state)
        self.assertEqual(self._last(), {"type": "error", "code": "already_registered"})
        self.assertTrue(session.closed)

    def test_registering_the_same_value_twice_still_succeeds(self):
        session = fake_session()
        x_M, X_M = register_login_secret("M1", P, Q, G)
        handle_auth_message(session, {"type": "register", "X_M": format(X_M, "x")}, self.state)
        handle_auth_message(session, {"type": "register", "X_M": format(X_M, "x")}, self.state)
        self.assertEqual(self._last(), {"type": "register_result", "ok": True})
        self.assertFalse(session.closed)

    def test_rejects_non_canonical_hex_and_invalid_group_elements(self):
        session = fake_session()
        for bad_X_M in ("007", "0x5", "", "not-hex", "1"):  # "1" fails valid_group_element (u>1 required)
            with self.subTest(bad_X_M=bad_X_M):
                handle_auth_message(session, {"type": "register", "X_M": bad_X_M}, self.state)
                self.assertEqual(self._last(), {"type": "error", "code": "bad_request"})
                self.assertIsNone(self.state.get_registration("M1"))

    def test_nothing_is_accepted_once_logged_in(self):
        session = fake_session(logged_in=True)
        handle_auth_message(session, {"type": "register", "X_M": "5"}, self.state)
        self.assertEqual(self._last(), {"type": "error", "code": "unexpected_message"})

    def test_unknown_message_type_is_rejected(self):
        session = fake_session()
        handle_auth_message(session, {"type": "banana"}, self.state)
        self.assertEqual(self._last(), {"type": "error", "code": "unexpected_message"})


if __name__ == "__main__":
    unittest.main()
