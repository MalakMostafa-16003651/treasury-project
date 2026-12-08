"""M3 aggregate and threshold tally (Malak).

Ballots come from encrypt_vote below, a stand-in for Lama's ballot function
(same formula: c1 = g^r, c2 = g^v * h^r). Decryption shares use Kiki's real
opening.make_decryption_share; the vault and shares come from m2_fixtures.
"""
import logging
import secrets
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from m2_fixtures import make_vault

from treasury import tally as tally_mod
from treasury.config import GROUP
from treasury.group_params import G, P, Q
from treasury.opening import make_decryption_share
from treasury.tally import (PASS_THRESHOLD, Tally, TallyError, aggregate_ballots, find_total,
                            passes, tally_id, verify_tally_info)
from treasury.vault_opening import OpeningRejected


def encrypt_vote(h, v):
    """Stand-in for Lama's ballot encryption: (g^r, g^v * h^r) with fresh r."""
    r = secrets.randbelow(Q - 1) + 1
    return pow(G, r, P), (pow(G, v, P) * pow(h, r, P)) % P


def quiet_logger(name):
    log = logging.getLogger(name)
    log.handlers.clear()
    log.addHandler(logging.NullHandler())
    log.propagate = False
    log.setLevel(logging.INFO)
    return log


class Election:
    """A vault, its shares, and the five members' ballots for one vote."""

    def __init__(self, votes, t=3, n=5, vote_number=1, **kwargs):
        self.vault, self.shares, _ = make_vault(t, n)
        self.h = self.vault.commitments[0]
        self.votes = dict(votes)
        self.ballots = {name: encrypt_vote(self.h, v) for name, v in self.votes.items()}
        self.log = quiet_logger(f"tally-test-{id(self)}")
        self.tally = Tally(vote_number, self.ballots, self.vault, logger=self.log, **kwargs)

    def share(self, i, *, c1=None, cheat=False):
        c1 = self.tally.C1 if c1 is None else c1
        forged = (pow(c1, self.shares[i], P) * G) % P if cheat else None
        return make_decryption_share(self.shares[i], i, c1, list(self.vault.commitments),
                                     d_i=forged)

    def give(self, i, **kwargs):
        d_i, proof = self.share(i, **kwargs)
        return self.tally.submit_share(f"M{i}", self.tally.id, d_i, proof)

    def run(self, members):
        result = None
        for i in members:
            result = self.give(i)
        return result


def votes_from(pattern):
    return {f"M{i}": v for i, v in enumerate(pattern, start=1)}


class AggregateTests(unittest.TestCase):
    def test_multiplying_ballots_adds_the_votes(self):
        vault, _, _ = make_vault(3, 5)
        h = vault.commitments[0]
        rs, vs = [5, 7, 11], [1, 0, 1]
        ballots = [(pow(G, r, P), (pow(G, v, P) * pow(h, r, P)) % P) for r, v in zip(rs, vs)]
        C1, C2 = aggregate_ballots(ballots)
        self.assertEqual(C1, pow(G, sum(rs), P))
        self.assertEqual(C2, (pow(G, sum(vs), P) * pow(h, sum(rs), P)) % P)

    def test_bad_ballot_sets_are_refused(self):
        good = encrypt_vote(pow(G, 9, P), 1)
        for bad in ([], [(0, good[1])], [(good[0], P - 1)], [(good[0],)], [(1, good[1])]):
            with self.subTest(bad=bad), self.assertRaises(TallyError):
                aggregate_ballots(bad)

    def test_find_total_tries_zero_to_max(self):
        for T in range(6):
            self.assertEqual(find_total(pow(G, T, P), 5), T)
        self.assertIsNone(find_total(pow(G, 6, P), 5))
        self.assertIsNone(find_total(pow(G, 12345, P), 5))

    def test_pass_rule_is_three_yes_votes_not_t(self):
        self.assertEqual(PASS_THRESHOLD, 3)
        self.assertEqual([passes(T) for T in range(6)], [False, False, False, True, True, True])

    def test_tally_id_binds_vote_number_and_aggregate(self):
        ids = {tally_id(1, 10, 20), tally_id(2, 10, 20), tally_id(1, 11, 20), tally_id(1, 10, 21)}
        self.assertEqual(len(ids), 4)
        for bad in (0, -1, True, "1", None):
            with self.assertRaises(TallyError):
                tally_id(bad, 10, 20)


class TallyResultTests(unittest.TestCase):
    def check(self, pattern, members=(1, 3, 5), **kwargs):
        e = Election(votes_from(pattern), **kwargs)
        result = e.run(members)
        self.assertEqual(result["status"], "tallied", pattern)
        self.assertEqual(result["yes"], sum(pattern), pattern)
        self.assertEqual(result["no"], len(pattern) - sum(pattern))
        self.assertEqual(result["passed"], sum(pattern) >= 3)
        return e, result

    def test_three_yes_two_no_passes(self):
        self.check([1, 0, 1, 0, 1])

    def test_two_yes_three_no_is_rejected(self):
        _, result = self.check([0, 1, 0, 1, 0])
        self.assertFalse(result["passed"])

    def test_all_no_and_all_yes(self):
        self.check([0, 0, 0, 0, 0])
        self.check([1, 1, 1, 1, 1])

    def test_boundary_two_versus_three(self):
        self.assertFalse(self.check([1, 1, 0, 0, 0])[1]["passed"])
        self.assertTrue(self.check([1, 1, 1, 0, 0])[1]["passed"])

    def test_any_t_members_get_the_same_total(self):
        e = Election(votes_from([1, 0, 1, 1, 0]))
        first = e.run([1, 3, 5])
        again = Tally(1, e.ballots, e.vault, logger=e.log)
        e.tally = again
        second = e.run([2, 4, 5])
        self.assertEqual((first["yes"], second["yes"]), (3, 3))

    def test_other_thresholds_keep_the_three_yes_rule(self):
        _, result = self.check([1, 1, 0, 0], members=(2, 3), t=2, n=4)
        self.assertFalse(result["passed"])                   # T=2 >= t but < 3
        _, result = self.check([1, 1, 1, 0, 0], members=(1, 2, 4, 5), t=4, n=5)
        self.assertTrue(result["passed"])

    def test_fewer_ballots_than_members(self):
        e = Election({"M1": 1, "M2": 1, "M4": 1})
        result = e.run([1, 2, 3])
        self.assertEqual((result["yes"], result["ballots"], result["passed"]), (3, 3, True))


class TallyShareTests(unittest.TestCase):
    def test_fewer_than_t_shares_give_no_result(self):
        e = Election(votes_from([1, 0, 1, 0, 1]))
        self.assertEqual(e.give(1), {"status": "accepted", "accepted": 1, "t": 3})
        self.assertEqual(e.give(2)["accepted"], 2)
        self.assertIsNone(e.tally.result)

    def test_invalid_proof_is_rejected_and_another_member_finishes(self):
        e = Election(votes_from([1, 1, 1, 0, 0]))
        e.give(1)
        with self.assertRaises(OpeningRejected) as caught:
            e.give(3, cheat=True)
        self.assertEqual(caught.exception.code, "invalid_proof")
        with self.assertRaises(OpeningRejected) as caught:   # no second try in this tally
            e.give(3)
        self.assertEqual(caught.exception.code, "excluded")
        e.give(4)
        result = e.give(5)
        self.assertEqual((result["members"], result["yes"]), ([1, 4, 5], 3))

    def test_a_share_for_a_single_ballot_is_rejected(self):
        """Only the aggregate can be decrypted: d_i = c1^s_i for M2's own ballot fails."""
        e = Election(votes_from([0, 1, 0, 0, 1]))
        own_c1 = e.ballots["M2"][0]
        d_i, proof = e.share(1, c1=own_c1)
        with self.assertRaises(OpeningRejected) as caught:
            e.tally.submit_share("M1", e.tally.id, d_i, proof)
        self.assertEqual(caught.exception.code, "invalid_proof")
        self.assertEqual(e.tally.shares, {})

    def test_share_checks(self):
        e = Election(votes_from([1, 0, 1, 0, 1]), complained={"M4"})
        d_i, proof = e.share(1)
        for name, ref, code in (("M1", "0" * 64, "wrong_tally"), ("Mallory", e.tally.id, "not_member"),
                                ("M4", e.tally.id, "complained")):
            with self.subTest(code=code), self.assertRaises(OpeningRejected) as caught:
                e.tally.submit_share(name, ref, d_i, proof)
            self.assertEqual(caught.exception.code, code)
        with self.assertRaises(OpeningRejected) as caught:
            e.tally.submit_share("M1", e.tally.id, 1, proof)
        self.assertEqual(caught.exception.code, "bad_request")
        e.give(1)
        with self.assertRaises(OpeningRejected) as caught:
            e.give(1)
        self.assertEqual(caught.exception.code, "duplicate_share")
        e.give(2)
        e.give(3)
        with self.assertRaises(OpeningRejected) as caught:
            e.give(5)
        self.assertEqual(caught.exception.code, "tally_closed")

    def test_ballots_only_from_members_of_this_vault(self):
        vault, _, _ = make_vault(2, 4)
        ballots = {f"M{i}": encrypt_vote(vault.commitments[0], 1) for i in (1, 2, 5)}
        with self.assertRaises(OpeningRejected) as caught:
            Tally(1, ballots, vault)
        self.assertEqual(caught.exception.code, "not_member")

    def test_ballot_set_is_frozen(self):
        e = Election(votes_from([1, 1, 1, 0, 0]))
        e.ballots["M5"] = encrypt_vote(e.h, 1)                # changing the caller's dict later
        e.ballots["M6"] = encrypt_vote(e.h, 1)
        self.assertEqual(e.run([1, 2, 3])["yes"], 3)
        self.assertEqual(len(e.tally.ballots), 5)


class OutOfRangeVoteTests(unittest.TestCase):
    """Signatures authenticate ballots, not v in {0, 1} (the M3 'be ready to explain')."""

    def test_v_five_that_overflows_fails_safely(self):
        e = Election(votes_from([5, 1, 1, 0, 0]))            # T = 7 > 5 ballots
        result = e.run([1, 2, 3])
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("yes", result)
        self.assertEqual(e.tally.result["status"], "failed")

    def test_v_five_inside_the_range_is_not_caught(self):
        e = Election(votes_from([5, 0, 0, 0, 0]))            # one member, "five yes votes"
        result = e.run([1, 2, 3])
        self.assertEqual((result["yes"], result["passed"]), (5, True))


class TallyLogTests(unittest.TestCase):
    def test_log_shows_the_total_but_no_individual_vote(self):
        votes = votes_from([1, 0, 1, 0, 1])
        e = Election.__new__(Election)
        e.vault, e.shares, _ = make_vault(3, 5)
        e.h = e.vault.commitments[0]
        e.ballots = {name: encrypt_vote(e.h, v) for name, v in votes.items()}
        e.log = quiet_logger("tally-log-test")
        with self.assertLogs(e.log, "INFO") as logs:
            e.tally = Tally(1, e.ballots, e.vault, logger=e.log)
            e.run([1, 3, 5])
        text = "\n".join(logs.output)
        self.assertIn("T=3 yes, 2 no of 5 ballots; spending request PASSES", text)
        for line in logs.output:
            if "yes" in line or "no of" in line:
                self.assertNotRegex(line, r"M\d")            # the total names no voter
        for name, v in votes.items():
            self.assertNotIn(f"{name}=", text)
            self.assertNotIn(f"{name}: {v}", text)


class MemberCheckTests(unittest.TestCase):
    def test_member_recomputes_aggregate_and_id(self):
        e = Election(votes_from([1, 0, 1, 0, 1]))
        info = e.tally.summary()
        checked = verify_tally_info(info)
        self.assertEqual((checked["C1"], checked["C2"], checked["tally_id"]),
                         (e.tally.C1, e.tally.C2, e.tally.id))

    def test_member_detects_a_changed_aggregate_or_ballot_list(self):
        e = Election(votes_from([1, 0, 1, 0, 1]))
        info = e.tally.summary()
        dropped = {k: v for k, v in info["ballots"].items() if k != "M2"}
        other_c2 = format((e.tally.C2 * G) % P, "x")
        for bad in ({**info, "C2": other_c2}, {**info, "ballots": dropped},
                    {**info, "vote_number": 2}, {**info, "tally_id": "0" * 64},
                    {**info, "ballots": {}}, "not a dict"):
            with self.assertRaises(TallyError):
                verify_tally_info(bad)


class TallyHandlerTests(unittest.TestCase):
    def setUp(self):
        self.e = Election(votes_from([1, 1, 0, 1, 0]))
        patcher = patch.object(tally_mod.channel, "send_message")
        self.sent = patcher.start()
        self.addCleanup(patcher.stop)

    def handle(self, i, message, logged_in=True, tally="default"):
        session = SimpleNamespace(member_name=f"M{i}", logged_in=logged_in, _logger=None)
        tally_mod.handle_tally_message(session, message,
                                       self.e.tally if tally == "default" else tally)
        return self.sent.call_args.args[1]

    def share_message(self, i, **kwargs):
        d_i, proof = self.e.share(i, **kwargs)
        return {"type": "tally_share", "tally_id": self.e.tally.id, "d": format(d_i, "x"),
                "proof": {k: format(v, "x") for k, v in proof.items()}}

    def test_full_tally_over_handlers(self):
        info = self.handle(2, {"type": "tally_info"})
        self.assertEqual(info["type"], "tally_info")
        self.assertEqual(verify_tally_info(info)["tally_id"], self.e.tally.id)
        self.assertEqual(self.handle(1, self.share_message(1))["status"], "accepted")
        self.assertEqual(self.handle(2, self.share_message(2, cheat=True)),
                         {"type": "error", "code": "invalid_proof"})
        self.handle(3, self.share_message(3))
        result = self.handle(4, self.share_message(4))
        self.assertEqual(result["type"], "tally_result")
        self.assertEqual((result["status"], result["yes"], result["passed"]), ("tallied", 3, True))
        self.assertEqual(self.handle(5, {"type": "tally_info"})["result"]["yes"], 3)

    def test_handler_checks(self):
        good = self.share_message(1)
        self.assertEqual(self.handle(1, good, logged_in=False),
                         {"type": "error", "code": "login_required"})
        self.assertEqual(self.handle(1, good, tally=None), {"type": "error", "code": "no_tally"})
        self.assertEqual(self.handle(1, {"type": "vote_info"}),
                         {"type": "error", "code": "unexpected_message"})
        no_proof = {k: v for k, v in good.items() if k != "proof"}
        for bad in (no_proof, {**good, "x": 1}, {**good, "d": "0x1"}, {**good, "tally_id": "ab"},
                    {**good, "proof": {"T1": "1"}}, {"type": "tally_info", "x": 1}):
            self.assertEqual(self.handle(1, bad), {"type": "error", "code": "bad_request"}, bad)
        self.assertEqual(self.e.tally.shares, {})


class TallyDemoTests(unittest.TestCase):
    def test_guided_demo_reports_the_expected_total(self):
        import contextlib
        import io
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from tools import demo_tally
        out = io.StringIO()
        with patch("sys.argv", ["demo_tally", "--votes", "1", "1", "0", "1", "0",
                                "--decrypt-with", "M2", "M4", "M5"]), \
                contextlib.redirect_stdout(out):
            demo_tally.main()
        self.assertIn("T=3 yes, 2 no of 5 ballots; spending request PASSES", out.getvalue())
        self.assertIn("'members': [2, 4, 5]", out.getvalue())


if __name__ == "__main__":
    unittest.main()
