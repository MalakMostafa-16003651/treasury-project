import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from treasury import crypto_utils
from treasury.config import GROUP
from treasury.requests import (
    RequestRejected,
    ServerState,
    handle_request_message,
    request_transcript,
    sign_request,
    verify_request,
)


class SignVerifyRequestTests(unittest.TestCase):
    def setUp(self):
        self.private_key, self.public_key = crypto_utils.generate_p256_keypair()

    def test_request_transcript_matches_the_official_list(self):
        self.assertEqual(
            request_transcript(GROUP, "M1", 3, "spend", {"amount": 50, "reason": "pizza"}),
            ["request", GROUP, "M1", 3, "spend", {"amount": 50, "reason": "pizza"}])

    def test_sign_then_verify_round_trip(self):
        request = sign_request(self.private_key, GROUP, "M1", 1, "spend",
                               {"amount": 50, "reason": "pizza"})
        self.assertEqual(set(request), {"op", "seq", "body", "sig"})
        self.assertTrue(verify_request(self.public_key, request, 0, expected_name="M1"))

    def test_verify_rejects_stale_or_equal_sequence(self):
        request = sign_request(self.private_key, GROUP, "M1", 5, "spend",
                               {"amount": 1, "reason": "x"})
        self.assertFalse(verify_request(self.public_key, request, 5, expected_name="M1"))
        self.assertFalse(verify_request(self.public_key, request, 6, expected_name="M1"))

    def test_verify_rejects_wrong_signer_or_wrong_name(self):
        request = sign_request(self.private_key, GROUP, "M1", 1, "spend",
                               {"amount": 1, "reason": "x"})
        self.assertFalse(verify_request(self.public_key, request, 0, expected_name="M2"))
        other_private, _ = crypto_utils.generate_p256_keypair()
        forged = sign_request(other_private, GROUP, "M1", 1, "spend", {"amount": 1, "reason": "x"})
        self.assertFalse(verify_request(self.public_key, forged, 0, expected_name="M1"))

    def test_verify_rejects_tampered_body(self):
        request = sign_request(self.private_key, GROUP, "M1", 1, "spend",
                               {"amount": 50, "reason": "pizza"})
        request["body"]["amount"] = 51
        self.assertFalse(verify_request(self.public_key, request, 0, expected_name="M1"))

    def test_verify_accepts_the_optional_request_type_field(self):
        request = sign_request(self.private_key, GROUP, "M1", 1, "spend", {"amount": 1, "reason": "x"})
        request["type"] = "request"
        self.assertTrue(verify_request(self.public_key, request, 0, expected_name="M1"))
        request["type"] = "something-else"
        self.assertFalse(verify_request(self.public_key, request, 0, expected_name="M1"))

    def test_verify_rejects_missing_or_extra_fields(self):
        request = sign_request(self.private_key, GROUP, "M1", 1, "spend", {"amount": 1, "reason": "x"})
        del request["seq"]
        self.assertFalse(verify_request(self.public_key, request, 0, expected_name="M1"))

    def test_verify_rejects_boolean_or_non_positive_sequence(self):
        for bad_seq in (True, 0, -1):
            request = sign_request(self.private_key, GROUP, "M1", 1, "spend", {"amount": 1, "reason": "x"})
            request["seq"] = bad_seq
            with self.subTest(bad_seq=bad_seq):
                self.assertFalse(verify_request(self.public_key, request, 0, expected_name="M1"))


class ServerStateTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "state.json"
        self.state = ServerState(self.path)
        self.private_key, self.public_key = crypto_utils.generate_p256_keypair()

    def test_fresh_state_has_no_registrations(self):
        self.assertIsNone(self.state.get_registration("M1"))
        self.assertEqual(self.state.last_sequence("M1"), 0)

    def test_register_then_persists_across_instances(self):
        self.state.register("M1", 42)
        reloaded = ServerState(self.path)
        self.assertEqual(reloaded.get_registration("M1"), 42)

    def test_registering_the_same_value_twice_succeeds(self):
        self.state.register("M1", 42)
        self.state.register("M1", 42)  # must not raise
        self.assertEqual(self.state.get_registration("M1"), 42)

    def test_registering_a_different_value_is_refused(self):
        self.state.register("M1", 42)
        with self.assertRaises(ValueError):
            self.state.register("M1", 43)
        self.assertEqual(self.state.get_registration("M1"), 42)

    def test_issue_login_nonce_is_unique_and_persisted(self):
        nonces = {self.state.issue_login_nonce() for _ in range(20)}
        self.assertEqual(len(nonces), 20)

    def test_consume_nonce_requires_prior_issuance(self):
        with self.assertRaises(ValueError):
            self.state.consume_nonce(12345)

    def test_consume_nonce_rejects_reuse(self):
        N = self.state.issue_login_nonce()
        self.state.consume_nonce(N)
        with self.assertRaises(ValueError):
            self.state.consume_nonce(N)

    def test_accept_request_commits_and_bumps_sequence(self):
        self.state.register("M1", 42)
        request = sign_request(self.private_key, GROUP, "M1", 1, "spend",
                               {"amount": 50, "reason": "pizza"})
        self.state.accept_request("M1", self.public_key, request)
        self.assertEqual(self.state.last_sequence("M1"), 1)
        reloaded = ServerState(self.path)
        self.assertEqual(reloaded._state["ledger"], [
            {"name": "M1", "seq": 1, "op": "spend",
             "body": {"amount": 50, "reason": "pizza"}, "sig": request["sig"]}])

    def test_accept_request_rejects_unregistered_member(self):
        request = sign_request(self.private_key, GROUP, "M1", 1, "spend",
                               {"amount": 1, "reason": "x"})
        with self.assertRaises(RequestRejected) as raised:
            self.state.accept_request("M1", self.public_key, request)
        self.assertEqual(raised.exception.code, "not_registered")

    def test_accept_request_rejects_stale_sequence_without_mutating_state(self):
        self.state.register("M1", 42)
        first = sign_request(self.private_key, GROUP, "M1", 5, "spend", {"amount": 1, "reason": "x"})
        self.state.accept_request("M1", self.public_key, first)
        replay = sign_request(self.private_key, GROUP, "M1", 5, "spend", {"amount": 1, "reason": "x"})
        with self.assertRaises(RequestRejected) as raised:
            self.state.accept_request("M1", self.public_key, replay)
        self.assertEqual(raised.exception.code, "stale_sequence")
        self.assertEqual(self.state.last_sequence("M1"), 5)

    def test_accept_request_rejects_bad_signature_without_mutating_state(self):
        self.state.register("M1", 42)
        other_private, _ = crypto_utils.generate_p256_keypair()
        forged = sign_request(other_private, GROUP, "M1", 1, "spend", {"amount": 1, "reason": "x"})
        with self.assertRaises(RequestRejected) as raised:
            self.state.accept_request("M1", self.public_key, forged)
        self.assertEqual(raised.exception.code, "bad_signature")
        self.assertEqual(self.state.last_sequence("M1"), 0)

    def test_accept_request_rejects_unsupported_op_and_bad_body(self):
        self.state.register("M1", 42)
        for body in ({"amount": -1, "reason": "x"}, {"amount": 1, "reason": ""}, {"amount": True, "reason": "x"}):
            request = sign_request(self.private_key, GROUP, "M1", 1, "spend", body)
            with self.subTest(body=body):
                with self.assertRaises(RequestRejected) as raised:
                    self.state.accept_request("M1", self.public_key, request)
                self.assertEqual(raised.exception.code, "bad_request")
        unsupported = sign_request(self.private_key, GROUP, "M1", 1, "withdraw",
                                   {"amount": 1, "reason": "x"})
        with self.assertRaises(RequestRejected) as raised:
            self.state.accept_request("M1", self.public_key, unsupported)
        self.assertEqual(raised.exception.code, "bad_request")

    def test_rejects_state_file_for_a_different_group(self):
        self.path.write_text('{"group": "other", "members": {}, '
                             '"issued_login_nonces": [], "used_login_nonces": [], "ledger": []}')
        with self.assertRaises(RuntimeError):
            ServerState(self.path)


class HandleRequestMessageTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = ServerState(Path(self._tmp.name) / "state.json")
        self.private_key, self.public_key = crypto_utils.generate_p256_keypair()
        self.state.register("M1", 42)
        self.session = SimpleNamespace(member_name="M1", peer_public_key=self.public_key,
                                       logged_in=True, closed=False)

    def _send_patch(self):
        return patch("treasury.channel.send_message")

    def test_rejects_when_not_logged_in(self):
        self.session.logged_in = False
        with self._send_patch() as send:
            handle_request_message(self.session, {"type": "request"}, self.state)
        send.assert_called_once_with(self.session, {"type": "error", "code": "login_required"})

    def test_accepts_a_valid_request_and_replies_with_the_sequence(self):
        request = sign_request(self.private_key, GROUP, "M1", 1, "spend",
                               {"amount": 50, "reason": "pizza"})
        request["type"] = "request"
        with self._send_patch() as send:
            handle_request_message(self.session, request, self.state)
        send.assert_called_once_with(self.session, {"type": "request_result", "ok": True, "seq": 1})
        self.assertEqual(self.state.last_sequence("M1"), 1)

    def test_rejected_request_reports_the_matching_code(self):
        other_private, _ = crypto_utils.generate_p256_keypair()
        forged = sign_request(other_private, GROUP, "M1", 1, "spend", {"amount": 1, "reason": "x"})
        forged["type"] = "request"
        with self._send_patch() as send:
            handle_request_message(self.session, forged, self.state)
        send.assert_called_once_with(self.session, {"type": "error", "code": "bad_signature"})
        self.assertEqual(self.state.last_sequence("M1"), 0)


if __name__ == "__main__":
    unittest.main()
