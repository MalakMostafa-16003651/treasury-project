"""Encrypted yes/no ballots: encrypt_vote, verify_ballot, member --vote (Lama, M3)."""
import logging
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from m2_fixtures import decrypt_file, make_vault

from treasury import channel, crypto_utils, member, role_files, vault_opening, vote, voting
from treasury.config import GROUP
from treasury.group_params import G, P, Q
from treasury.requests import ServerState


def _h(seed: int = 9) -> int:
    return pow(G, seed, P)


class EncryptVoteTests(unittest.TestCase):
    def test_round_trips_through_the_m2_combiner(self):
        # Decrypting a lone ElGamal ballot the same way M2/M3 decrypt the
        # aggregate: m = c2 / h^r = c2 / c1^s, here with the dealer's own s.
        s = 424242 % Q
        h = pow(G, s, P)
        for v in (0, 1):
            c1, c2 = voting.encrypt_vote(v, h, P, Q, G)
            m = (c2 * pow(pow(c1, s, P), -1, P)) % P
            self.assertEqual(m, pow(G, v, P))

    def test_fresh_randomness_every_call(self):
        a = voting.encrypt_vote(1, _h(), P, Q, G)
        b = voting.encrypt_vote(1, _h(), P, Q, G)
        self.assertNotEqual(a, b)

    def test_rejects_a_vote_outside_0_1(self):
        for v in (2, -1, True, "1"):
            with self.subTest(v=v):
                with self.assertRaises(ValueError):
                    voting.encrypt_vote(v, _h(), P, Q, G)

    def test_rejects_a_public_key_outside_the_subgroup(self):
        for bad_h in (0, 1, P - 1, True):
            with self.subTest(bad_h=bad_h):
                with self.assertRaises(ValueError):
                    voting.encrypt_vote(1, bad_h, P, Q, G)

    def test_works_for_a_smaller_example_group(self):
        # q=11 (prime), p=23, g=2 generates the order-11 subgroup of Z_23^*.
        p, q, g, s = 23, 11, 2, 5
        h = pow(g, s, p)
        for v in (0, 1):
            c1, c2 = voting.encrypt_vote(v, h, p, q, g)
            m = (c2 * pow(pow(c1, s, p), -1, p)) % p
            self.assertEqual(m, pow(g, v, p))


class VerifyBallotTests(unittest.TestCase):
    def setUp(self):
        self.private, self.public = crypto_utils.generate_p256_keypair()
        self.c1, self.c2 = voting.encrypt_vote(1, _h(), P, Q, G)

    def _sign(self, c1, c2, vote_number=1, name="M1"):
        transcript = voting.ballot_transcript(GROUP, name, vote_number,
                                              format(c1, "x"), format(c2, "x"))
        return crypto_utils.sign_json(self.private, transcript)

    def test_accepts_an_honest_ballot(self):
        sig = self._sign(self.c1, self.c2)
        self.assertTrue(voting.verify_ballot(self.public, "M1", 1, self.c1, self.c2, sig))

    def test_rejects_a_tampered_c2(self):
        sig = self._sign(self.c1, self.c2)
        self.assertFalse(voting.verify_ballot(self.public, "M1", 1,
                                              self.c1, (self.c2 * G) % P, sig))

    def test_rejects_wrong_name_or_vote_number(self):
        sig = self._sign(self.c1, self.c2)
        self.assertFalse(voting.verify_ballot(self.public, "M2", 1, self.c1, self.c2, sig))
        self.assertFalse(voting.verify_ballot(self.public, "M1", 2, self.c1, self.c2, sig))

    def test_rejects_a_forged_signature(self):
        impostor_private, _ = crypto_utils.generate_p256_keypair()
        transcript = voting.ballot_transcript(GROUP, "M1", 1, format(self.c1, "x"),
                                              format(self.c2, "x"))
        forged = crypto_utils.sign_json(impostor_private, transcript)
        self.assertFalse(voting.verify_ballot(self.public, "M1", 1, self.c1, self.c2, forged))

    def test_rejects_malformed_input_without_raising(self):
        sig = self._sign(self.c1, self.c2)
        for c1, c2, vote_number, bad_sig in (
            (0, self.c2, 1, sig), (self.c1, 1, 1, sig),
            (self.c1, self.c2, True, sig), (self.c1, self.c2, 1, None),
            (self.c1, self.c2, 1, 123),
        ):
            with self.subTest(c1=c1, c2=c2, vote_number=vote_number, bad_sig=bad_sig):
                self.assertFalse(voting.verify_ballot(self.public, "M1", vote_number,
                                                      c1, c2, bad_sig))


class BallotEndToEndTests(unittest.TestCase):
    """member.run_ballot against the real, merged treasury.vote.VoteBox."""

    def setUp(self):
        self.founder_private, self.founder_public = crypto_utils.generate_p256_keypair()
        self.vault, self.shares, self.plaintext = make_vault(
            3, 5, founder_private=self.founder_private)
        tmp = tempfile.TemporaryDirectory(prefix="m3-ballot-", ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.state = ServerState(Path(tmp.name) / "state.json")
        self.keys = {}
        for i, name in enumerate(member.MEMBER_NAMES, start=1):
            self.keys[name] = crypto_utils.generate_p256_keypair()
            self.state.register(name, pow(G, 1000 + i, P))
        self.log = logging.getLogger(f"m3-ballot-{id(self)}")
        self.log.handlers.clear()
        self.log.addHandler(logging.NullHandler())
        self.log.propagate = False
        self.opener = vault_opening.VaultOpener(self.vault, decrypt_file=decrypt_file,
                                                logger=self.log, output_path=None)
        self.box = vote.VoteBox(self.vault, logger=self.log, complaints=self.opener.complaints)
        self.inbox = []
        self.seqs = {name: 1 for name in member.MEMBER_NAMES}
        for name, fn in (("send_message", self._send), ("receive_message", self._recv)):
            patcher = patch.object(channel, name, fn)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(role_files, "next_sequence", lambda name: self.seqs[name])
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(role_files, "load_share", self._load_share)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _load_share(self, name):
        index = int(name[1:])
        return index, self.shares[index]

    def member_session(self, name):
        return SimpleNamespace(member_name=name, _peer=(name, self.keys[name][1]))

    def _send(self, session, message):
        peer = getattr(session, "_peer", None)
        if peer is None:
            self.inbox.append(message)
            return
        name, pub = peer
        server_session = SimpleNamespace(member_name=name, peer_public_key=pub,
                                         logged_in=True, _logger=None)
        kind = message.get("type")
        op = message.get("op") if kind == "request" else None
        if kind in vault_opening.VAULT_MESSAGE_TYPES or op in vault_opening.VAULT_OPS:
            vault_opening.handle_vault_message(server_session, message, self.state, self.opener)
        else:
            vote.handle_vote_message(server_session, message, self.state, self.box, self.box.tally)

    def _recv(self, session):
        return self.inbox.pop(0) if self.inbox else None

    def spend(self, name):
        seq = self.seqs[name]
        request = crypto_utils.sign_json(self.keys[name][0],
                                         ["request", GROUP, name, seq, "spend",
                                          {"amount": 50, "reason": "pizza"}])
        self.inbox.clear()
        self._send(self.member_session(name), {"type": "request", "op": "spend", "seq": seq,
                                                "body": {"amount": 50, "reason": "pizza"},
                                                "sig": request})
        self.seqs[name] = seq + 1
        return self.inbox.pop(0)

    def cast(self, name, vote_value, args=None):
        self.inbox.clear()
        result = member.run_ballot(self.member_session(name),
                                   args or SimpleNamespace(vote=vote_value),
                                   self.keys[name][0], self.founder_public, name, self.log)
        return result

    def test_ballot_is_accepted_and_opens_the_vote_toward_closing(self):
        self.spend("M1")
        result = self.cast("M1", "yes")
        self.assertEqual(result, {"type": "ballot_result", "vote_number": 1, "ok": True,
                                  "voted": 1, "closed": False})
        self.assertIn("M1", self.box.vote["voted"])

    def test_duplicate_ballot_from_the_same_member_is_rejected(self):
        self.spend("M1")
        self.cast("M1", "yes")
        with self.assertRaises(Exception):
            self.cast("M1", "no")

    def test_tally_recovers_the_correct_total(self):
        self.spend("M1")
        for name, value in zip(member.MEMBER_NAMES, ("yes", "no", "yes", "no", "yes")):
            self.cast(name, value)
        self.assertEqual(self.box.vote["status"], "closed")
        result = None
        for name in ("M1", "M3", "M5"):
            result = member.run_tally(self.member_session(name), SimpleNamespace(seq=None),
                                      self.keys[name][0], self.founder_public, name, self.log)
        self.assertEqual(result["status"], "tallied")
        self.assertEqual(result["yes"], 3)
        self.assertEqual(result["no"], 2)
        self.assertTrue(result["passed"])

    def test_server_log_never_shows_the_vote_value(self):
        self.spend("M1")
        with self.assertLogs(self.log, "INFO") as logs:
            self.cast("M1", "yes")
        text = "\n".join(logs.output)
        self.assertIn("ballot from M1", text)
        self.assertNotIn("vote=1", text)
        self.assertNotIn("v=1", text)

    def test_no_open_vote_is_rejected(self):
        with self.assertRaises(ValueError):
            self.cast("M1", "yes")


if __name__ == "__main__":
    unittest.main()
