"""Signed requests, sequence numbers, the ledger and ServerState persistence."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from treasury import crypto_utils, requests
from treasury.config import GROUP
from treasury.group_params import G, P, Q
from treasury.requests import (RequestRejected, ServerState, handle_request_message,
                               request_transcript, sign_request, verify_request)

BODY = {"amount": 50, "reason": "pizza"}


def X_M(value=12345):
    return pow(G, value, P)


class SignVerifyTests(unittest.TestCase):
    def setUp(self):
        self.private, self.public = crypto_utils.generate_p256_keypair()

    def test_transcript_matches_specification(self):
        self.assertEqual(request_transcript(GROUP, "M1", 3, "spend", BODY),
                         ["request", GROUP, "M1", 3, "spend", BODY])

    def test_signed_request_verifies(self):
        request = sign_request(self.private, GROUP, "M1", 1, "spend", BODY)
        self.assertEqual(set(request), {"op", "seq", "body", "sig"})
        self.assertTrue(verify_request(self.public, request, 0, expected_name="M1"))
        self.assertTrue(verify_request(self.public, {"type": "request", **request}, 0,
                                       expected_name="M1"))

    def test_changes_are_rejected(self):
        request = sign_request(self.private, GROUP, "M1", 5, "spend", BODY)
        changed = [
            {**request, "body": {"amount": 51, "reason": "pizza"}},
            {**request, "seq": 6},
            {**request, "op": "spendx"},
            {**request, "sig": request["sig"][:-2] + ("00" if request["sig"][-2:] != "00" else "01")},
            {**request, "type": "other"},
            {**request, "extra": 1},
        ]
        for value in changed:
            with self.subTest(value=value):
                self.assertFalse(verify_request(self.public, value, 0, expected_name="M1"))
        # Another member's name, another key, or another GROUP does not verify.
        self.assertFalse(verify_request(self.public, request, 0, expected_name="M2"))
        _, other = crypto_utils.generate_p256_keypair()
        self.assertFalse(verify_request(other, request, 0, expected_name="M1"))
        foreign = sign_request(self.private, "1-2-3", "M1", 5, "spend", BODY)
        self.assertFalse(verify_request(self.public, foreign, 0, expected_name="M1"))

    def test_sequence_must_increase(self):
        request = sign_request(self.private, GROUP, "M1", 5, "spend", BODY)
        self.assertTrue(verify_request(self.public, request, 4, expected_name="M1"))
        self.assertFalse(verify_request(self.public, request, 5, expected_name="M1"))
        self.assertFalse(verify_request(self.public, request, 9, expected_name="M1"))

    def test_bool_and_nonpositive_sequences_refused(self):
        with self.assertRaises(ValueError):
            sign_request(self.private, GROUP, "M1", 0, "spend", BODY)
        with self.assertRaises(ValueError):
            sign_request(self.private, GROUP, "M1", True, "spend", BODY)


class ServerStateTests(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.path = Path(self._dir.name) / "server" / "state.json"
        self.state = ServerState(self.path)
        self.private, self.public = crypto_utils.generate_p256_keypair()
        self.state.register("M1", X_M())

    def signed(self, seq, body=BODY, op="spend"):
        return {"type": "request", **sign_request(self.private, GROUP, "M1", seq, op, body)}

    def assert_rejected(self, code, request, name="M1", key=None):
        before = self.path.read_bytes()
        with self.assertRaises(RequestRejected) as caught:
            self.state.accept_request(name, key or self.public, request)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(self.path.read_bytes(), before, "rejection changed state")

    def test_accept_updates_ledger_and_sequence_together(self):
        self.state.accept_request("M1", self.public, self.signed(1))
        self.state.accept_request("M1", self.public, self.signed(4))
        self.assertEqual(self.state.last_sequence("M1"), 4)
        ledger = ServerState(self.path).ledger()
        self.assertEqual([(e["name"], e["seq"], e["body"]) for e in ledger],
                         [("M1", 1, BODY), ("M1", 4, BODY)])

    def test_rejections_leave_state_unchanged(self):
        self.state.accept_request("M1", self.public, self.signed(2))
        self.assert_rejected("stale_sequence", self.signed(2))
        self.assert_rejected("stale_sequence", self.signed(1))
        tampered = self.signed(3)
        tampered["body"] = {"amount": 51, "reason": "pizza"}
        self.assert_rejected("bad_signature", tampered)
        _, other = crypto_utils.generate_p256_keypair()
        self.assert_rejected("bad_signature", self.signed(3), key=other)
        self.assert_rejected("bad_request", self.signed(3, op="withdraw"))
        for body in ({"amount": 0, "reason": "x"}, {"amount": True, "reason": "x"},
                     {"amount": 5, "reason": " "}, {"amount": 5}, {**BODY, "x": 1}):
            with self.subTest(body=body):
                self.assert_rejected("bad_request", self.signed(3, body=body))
        self.assert_rejected("bad_request", {**self.signed(3), "seq": True})
        self.assert_rejected("not_registered", self.signed(3), name="M2")
        self.assertEqual(self.state.last_sequence("M1"), 2)

    def test_registration_first_wins_and_persists(self):
        self.state.register("M1", X_M())  # same value retry is fine
        with self.assertRaises(ValueError):
            self.state.register("M1", X_M(999))
        self.assertEqual(ServerState(self.path).get_registration("M1"), X_M())
        self.assertIsNone(self.state.get_registration("M2"))
        self.assertEqual(self.state.last_sequence("M2"), 0)
        with self.assertRaises(ValueError):
            self.state.register("M2", 1)

    def test_nonces_are_single_use_across_restart(self):
        N = self.state.issue_login_nonce()
        self.assertTrue(0 <= N < 1 << 128)
        with self.assertRaises(ValueError):
            self.state.consume_nonce(N + 1 if N + 1 < 1 << 128 else N - 1)
        self.state.consume_nonce(N)
        with self.assertRaises(ValueError):
            ServerState(self.path).consume_nonce(N)

    def test_bad_state_files_are_refused(self):
        self.state.accept_request("M1", self.public, self.signed(1))
        good = json.loads(self.path.read_text())
        variants = [
            {**good, "group": "other"},
            {k: v for k, v in good.items() if k != "ledger"},
            {**good, "members": {"M1": {**good["members"]["M1"], "last_seq": 7}}},
            {**good, "used_login_nonces": ["abc"]},
            # A registered member with last_seq > 0 but no ledger entry at all.
            {**good, "members": {**good["members"],
                                 "M2": {"X_M": format(X_M(777), "x"), "last_seq": 7}}},
            # A ledger entry for a member that is not registered.
            {**good, "ledger": good["ledger"] + [{"name": "M3", "seq": 1, "op": "spend",
                                                  "body": BODY, "sig": "00"}]},
        ]
        for variant in variants:
            with self.subTest(variant=variant):
                self.path.write_text(json.dumps(variant))
                with self.assertRaises(ValueError):
                    ServerState(self.path)
        self.path.write_text("{not json")
        with self.assertRaises(ValueError):
            ServerState(self.path)


class HandlerTests(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.state = ServerState(Path(self._dir.name) / "state.json")
        self.state.register("M1", X_M())
        self.private, self.public = crypto_utils.generate_p256_keypair()
        self.session = SimpleNamespace(member_name="M1", peer_public_key=self.public,
                                       logged_in=True, _logger=None)
        patcher = patch.object(requests.channel, "send_message")
        self.sent = patcher.start()
        self.addCleanup(patcher.stop)

    def reply(self):
        return self.sent.call_args.args[1]

    def request(self, seq, name="M1"):
        return {"type": "request", **sign_request(self.private, GROUP, name, seq, "spend", BODY)}

    def test_accepts_then_rejects_replay(self):
        handle_request_message(self.session, self.request(1), self.state)
        self.assertEqual(self.reply(), {"type": "request_result", "ok": True, "seq": 1})
        handle_request_message(self.session, self.request(1), self.state)
        self.assertEqual(self.reply(), {"type": "error", "code": "stale_sequence"})
        self.assertEqual(len(self.state.ledger()), 1)

    def test_requires_login(self):
        self.session.logged_in = False
        handle_request_message(self.session, self.request(1), self.state)
        self.assertEqual(self.reply(), {"type": "error", "code": "login_required"})
        self.assertEqual(self.state.ledger(), [])

    def test_identity_comes_from_session_not_message(self):
        # A request signed as M2 by M1's key cannot land in the ledger for anyone.
        handle_request_message(self.session, self.request(1, name="M2"), self.state)
        self.assertEqual(self.reply(), {"type": "error", "code": "bad_signature"})
        self.assertEqual(self.state.ledger(), [])


if __name__ == "__main__":
    unittest.main()
