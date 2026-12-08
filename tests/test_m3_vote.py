"""End-to-end M3 vote workflow: Kiki's lifecycle against Malak's tally.

A member's signed spend request opens a vote; members cast signed ballots; the
vote closes (all voted, or a signed close_vote); the frozen aggregate is tallied
by three members. The server vote lifecycle (treasury.vote), the tally
(treasury.tally) and Kiki's member tally flow (treasury.member.run_tally /
run_close_vote) and Lama's ballot encryption (treasury.voting.encrypt_vote) all
run for real over an in-process wire. Only two things are doubles: the founder
setup (m2_fixtures) and the socket.
"""
import logging
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from m2_fixtures import decrypt_file, make_vault

from treasury import (channel, crypto_utils, member, role_files, tally,
                      vault_opening, vote, voting)
from treasury.config import GROUP
from treasury.group_params import G, P, Q
from treasury.opening import make_decryption_share
from treasury.requests import ServerState


def encrypt_vote(h, v):
    """Lama's real ballot encryption: fresh r, (g^r, g^v * h^r)."""
    return voting.encrypt_vote(v, h, P, Q, G)


class Harness:
    def __init__(self, test, t=3, n=5):
        self.test = test
        self.founder_private, self.founder_public = crypto_utils.generate_p256_keypair()
        self.vault, self.shares, self.plaintext = make_vault(
            t, n, founder_private=self.founder_private)
        tmp = tempfile.TemporaryDirectory(prefix="m3-e2e-", ignore_cleanup_errors=True)
        test.addCleanup(tmp.cleanup)
        self.state = ServerState(Path(tmp.name) / "state.json")
        self.keys = {}
        for i, name in enumerate(member.MEMBER_NAMES, start=1):
            self.keys[name] = crypto_utils.generate_p256_keypair()
            self.state.register(name, pow(G, 1000 + i, P))
        self.log = logging.getLogger(f"m3-e2e-{id(self)}")
        self.log.handlers.clear()
        self.log.addHandler(logging.NullHandler())
        self.log.propagate = False
        self.opener = vault_opening.VaultOpener(self.vault, decrypt_file=decrypt_file,
                                                logger=self.log, output_path=None)
        self.box = vote.VoteBox(self.vault, logger=self.log, complaints=self.opener.complaints)
        self.h = self.vault.commitments[0]
        self.inbox = []
        self.last_reply = None
        self.seqs = {name: 1 for name in member.MEMBER_NAMES}
        for name, fn in (("send_message", self._send), ("receive_message", self._recv)):
            self._patch(channel, name, fn)
        self._patch(role_files, "load_share", self._load_share)
        self._patch(role_files, "next_sequence", lambda name: self.seqs[name])
        self._patch(role_files, "save_next_sequence", self._save_seq)

    def _patch(self, obj, name, fn):
        patcher = patch.object(obj, name, fn)
        patcher.start()
        self.test.addCleanup(patcher.stop)

    def _load_share(self, name):
        index = int(name[1:])
        if index not in self.shares:
            raise ValueError(f"No share file for {name}")
        return index, self.shares[index]

    def _save_seq(self, name, value):
        self.seqs[name] = value

    def member_session(self, name):
        return SimpleNamespace(member_name=name, _peer=(name, self.keys[name][1]))

    def _send(self, session, message):
        peer = getattr(session, "_peer", None)
        if peer is None:                          # server -> member
            self.inbox.append(message)
            self.last_reply = message
            return
        name, pub = peer                          # member -> server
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

    # -- helpers that act as the members --

    def _deliver(self, name, message):
        """Send one member message and return the single server reply."""
        self.inbox.clear()
        self._send(self.member_session(name), message)
        return self.inbox.pop(0)

    def spend(self, name, amount=50, reason="pizza", seq=None):
        seq = seq or self.seqs[name]
        request = crypto_utils.sign_json(self.keys[name][0],
                                         ["request", GROUP, name, seq, "spend",
                                          {"amount": amount, "reason": reason}])
        reply = self._deliver(name, {"type": "request", "op": "spend", "seq": seq,
                                     "body": {"amount": amount, "reason": reason}, "sig": request})
        if reply.get("type") == "request_result":
            self.seqs[name] = seq + 1
        return reply

    def ballot(self, name, v, vote_number=None, *, tamper_c2_times_g=False, sign_as=None):
        vote_number = vote_number if vote_number is not None else self.box.vote["number"]
        c1, c2 = encrypt_vote(self.h, v)
        c1_hex, c2_hex = format(c1, "x"), format(c2, "x")
        # Sign over the honest ballot, then (optionally) tamper with c2 on the
        # wire, so the signature no longer matches what is sent.
        signer = self.keys[sign_as or name][0]
        sig = crypto_utils.sign_json(signer, voting.ballot_transcript(
            GROUP, name, vote_number, c1_hex, c2_hex))
        if tamper_c2_times_g:
            c2_hex = format((c2 * G) % P, "x")
        return self._deliver(name, {"type": "ballot", "vote_number": vote_number,
                                    "c1": c1_hex, "c2": c2_hex, "sig": sig})

    def run_vote(self, votes, *, close_with=None):
        """Open a vote (M1 requests), cast ballots for M1..Mn, and close."""
        self.spend("M1")
        names = list(member.MEMBER_NAMES)[:self.vault.n]
        for name, v in zip(names, votes):
            self.ballot(name, v)
        if close_with is not None:                # a partial vote closed by hand
            member.run_close_vote(self.member_session(close_with), SimpleNamespace(seq=None),
                                  self.keys[close_with][0], close_with, 0, self.log)

    def tally_with(self, members):
        result = None
        for name in members:
            result = member.run_tally(self.member_session(name), SimpleNamespace(seq=None),
                                      self.keys[name][0], self.founder_public, name, self.log)
        return result


class VoteLifecycleTests(unittest.TestCase):
    def test_spend_opens_a_fresh_vote_and_is_ledgered(self):
        h = Harness(self)
        reply = h.spend("M1", amount=40, reason="books")
        self.assertEqual(reply["type"], "request_result")
        self.assertEqual(reply["vote_number"], 1)
        self.assertEqual(h.box.vote["request"], {"name": "M1", "amount": 40, "reason": "books"})
        entry = h.state.ledger()[-1]
        self.assertEqual((entry["name"], entry["op"]), ("M1", "spend"))

    def test_one_vote_at_a_time(self):
        h = Harness(self)
        h.spend("M1")
        self.assertEqual(h.spend("M2"), {"type": "error", "code": "vote_in_progress"})
        self.assertEqual(h.state.last_sequence("M2"), 0)   # the 2nd request was not ledgered

    def test_fresh_vote_number_after_close(self):
        h = Harness(self)
        h.run_vote([1, 0, 1, 0, 1])                 # all five vote -> auto-close
        self.assertEqual(h.box.vote["status"], "closed")
        second = h.spend("M2")
        self.assertEqual(second["vote_number"], 2)  # a new, never-reused number


class BallotAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)

    def test_one_signed_ballot_per_member(self):
        self.h.spend("M1")
        self.assertEqual(self.h.ballot("M1", 1)["type"], "ballot_result")
        self.assertEqual(self.h.ballot("M1", 0), {"type": "error", "code": "duplicate_ballot"})

    def test_ballot_before_any_vote_is_refused(self):
        self.assertEqual(self.h.ballot("M1", 1, vote_number=1),
                         {"type": "error", "code": "no_vote"})

    def test_wrong_vote_number(self):
        self.h.spend("M1")
        self.assertEqual(self.h.ballot("M2", 1, vote_number=99),
                         {"type": "error", "code": "wrong_vote"})

    def test_tampered_or_forged_ballot_signature_is_rejected(self):
        self.h.spend("M1")
        # payload tampering: c2 * g, but the signature covers the original c2
        tampered = self.h.ballot("M2", 0, tamper_c2_times_g=True)
        self.assertEqual(tampered, {"type": "error", "code": "bad_signature"})
        # a ballot for M3 signed with M2's key
        forged = self.h.ballot("M3", 1, sign_as="M2")
        self.assertEqual(forged, {"type": "error", "code": "bad_signature"})


    def test_only_members_of_this_vault_vote(self):
        h = Harness(self, t=2, n=4)               # a 2-of-4 vault: M5 is not a member
        h.spend("M1")
        self.assertEqual(h.ballot("M5", 1), {"type": "error", "code": "not_member"})
        for name in ("M1", "M2", "M3", "M4"):
            self.assertEqual(h.ballot(name, 1)["type"], "ballot_result")
        self.assertEqual(sorted(h.box.tally.ballots), ["M1", "M2", "M3", "M4"])


class TallyTests(unittest.TestCase):
    def test_other_threshold_two_of_four(self):
        h = Harness(self, t=2, n=4)
        h.run_vote([1, 0, 1, 1])
        result = h.tally_with(["M2", "M4"])
        self.assertEqual((result["status"], result["yes"], result["ballots"], result["passed"]),
                         ("tallied", 3, 4, True))

    def test_five_members_vote_and_the_total_is_correct(self):
        for votes, yes in (([1, 0, 1, 0, 1], 3), ([0, 0, 0, 0, 0], 0), ([1, 1, 1, 1, 1], 5)):
            with self.subTest(votes=votes):
                h = Harness(self)
                h.run_vote(votes)
                result = h.tally_with(["M1", "M3", "M5"])
                self.assertEqual(result["status"], "tallied")
                self.assertEqual(result["yes"], yes)
                self.assertEqual(result["no"], len(votes) - yes)
                self.assertEqual(result["passed"], yes >= 3)

    def test_pass_boundary_three_yes_passes_two_does_not(self):
        passing = Harness(self)
        passing.run_vote([1, 1, 1, 0, 0])
        self.assertTrue(passing.tally_with(["M2", "M4", "M5"])["passed"])
        failing = Harness(self)
        failing.run_vote([1, 1, 0, 0, 0])
        self.assertFalse(failing.tally_with(["M1", "M2", "M3"])["passed"])

    def test_close_vote_freezes_a_partial_ballot_set(self):
        h = Harness(self)
        h.spend("M1")
        for name, v in (("M1", 1), ("M2", 1), ("M3", 1)):   # only three of five vote
            h.ballot(name, v)
        member.run_close_vote(h.member_session("M4"), SimpleNamespace(seq=None),
                              h.keys["M4"][0], "M4", 0, h.log)
        self.assertEqual(h.box.vote["status"], "closed")
        result = h.tally_with(["M1", "M3", "M5"])
        self.assertEqual(result["ballots"], 3)
        self.assertEqual(result["yes"], 3)

    def test_only_the_aggregate_is_decrypted(self):
        # A share made for one member's own ballot c1 (not the aggregate C1)
        # fails the proof against C1, so no single ballot can be opened.
        h = Harness(self)
        h.run_vote([1, 0, 1, 0, 1])
        own_c1 = h.box.tally.ballots["M1"][0]
        d_i, proof = make_decryption_share(h.shares[1], 1, own_c1, list(h.vault.commitments))
        sess = h.member_session("M1")
        channel.send_message(sess, {"type": "tally_share", "tally_id": h.box.tally.id,
                                    "d": format(d_i, "x"),
                                    "proof": {k: format(v, "x") for k, v in proof.items()}})
        self.assertEqual(h.last_reply, {"type": "error", "code": "invalid_proof"})

    def test_two_members_cannot_tally(self):
        h = Harness(self)
        h.run_vote([1, 0, 1, 0, 1])
        first = member.run_tally(h.member_session("M1"), SimpleNamespace(seq=None),
                                 h.keys["M1"][0], h.founder_public, "M1", h.log)
        self.assertEqual(first["status"], "accepted")
        second = member.run_tally(h.member_session("M3"), SimpleNamespace(seq=None),
                                  h.keys["M3"][0], h.founder_public, "M3", h.log)
        self.assertEqual(second["status"], "accepted")
        self.assertIsNone(h.box.tally.result)      # still needs the third


class SpendRequestLogTests(unittest.TestCase):
    """A spend request that opens a vote is logged with the M1 request values."""

    def test_accepted_and_changed_requests_show_seq_and_signature(self):
        h = Harness(self)
        log = logging.getLogger("m3-spend-log-test")
        log.handlers.clear()
        log.propagate = False
        key, pub = h.keys["M1"]
        body = {"amount": 50, "reason": "pizza"}
        sig = crypto_utils.sign_json(key, ["request", GROUP, "M1", 1, "spend", body])
        changed = {"type": "request", "op": "spend", "seq": 1,
                   "body": {"amount": 51, "reason": "pizza"}, "sig": sig}
        session = SimpleNamespace(member_name="M1", peer_public_key=pub, logged_in=True,
                                  _logger=log)
        with self.assertLogs(log, "INFO") as logs:
            vote.handle_spend_request(session, changed, h.state, h.box)
            vote.handle_spend_request(session, {**changed, "body": body}, h.state, h.box)
        self.assertIn(f"request M1 seq 1 spend: sig={sig[:8]} last_seq=0;", logs.output[0])
        self.assertIn("rejected (bad_signature)", logs.output[0])
        self.assertIn(f"request M1 seq 1 spend 50 (pizza): sig={sig[:8]} signature OK, "
                      "seq 1 > 0, added to ledger", logs.output[1])
        self.assertEqual(h.box.vote["number"], 1)


class NoClearVoteInLogsTests(unittest.TestCase):
    def test_server_log_never_shows_a_vote(self):
        h = Harness(self)
        with self.assertLogs(h.log, "INFO") as logs:
            h.run_vote([1, 0, 1, 0, 1])
            h.tally_with(["M1", "M3", "M5"])
        text = "\n".join(logs.output)
        self.assertIn("ballot from M1", text)        # it logged ballots
        self.assertIn("yes", text)                   # and the final total
        # but never a per-member vote value
        self.assertNotIn("vote=1", text)
        self.assertNotIn("vote=0", text)
        self.assertNotIn("v=1", text)


if __name__ == "__main__":
    unittest.main()
