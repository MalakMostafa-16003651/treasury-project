"""End-to-end M2 opening: Kiki's member (consent) side against Malak's server.

The member code in treasury.member runs for real (fetch vault, verify the
founder commitments, check its own share, sign the open request, make a
decryption share with its proof, read the result). A small in-process "wire"
carries each message straight into Malak's treasury.vault_opening handlers and
the real ServerState ledger, and the replies back. Only two things are doubles,
exactly as in Malak's tests: Lama's founder setup / file format (m2_fixtures,
which signs the real founder key) and the socket itself. This covers the
handout's "show live" list and the A5 attack from the member's side.
"""
import logging
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from m2_fixtures import decrypt_file, make_vault

from treasury import channel, crypto_utils, member, role_files, vault_opening
from treasury.framing import ProtocolError
from treasury.group_params import G, P, Q
from treasury.requests import ServerState


class Harness:
    """One verified vault, a real ledger, and the member<->server wire."""

    def __init__(self, test, t=3, n=5, weak=None):
        self.test = test
        self.founder_private, self.founder_public = crypto_utils.generate_p256_keypair()
        self.vault, self.shares, self.plaintext = make_vault(
            t, n, founder_private=self.founder_private)
        tmp = tempfile.TemporaryDirectory(prefix="m2-e2e-", ignore_cleanup_errors=True)
        test.addCleanup(tmp.cleanup)
        self.output_path = Path(tmp.name) / "opened.bin"
        self.state = ServerState(Path(tmp.name) / "state.json")
        # Every member has an identity; only members 1..n of this vault hold a
        # share (deal() produced shares for exactly those indices).
        self.keys = {}
        for i, name in enumerate(member.MEMBER_NAMES, start=1):
            self.keys[name] = crypto_utils.generate_p256_keypair()
            self.state.register(name, pow(G, 1000 + i, P))
        self.log = logging.getLogger(f"m2-e2e-{id(self)}")
        self.log.handlers.clear()
        self.log.addHandler(logging.NullHandler())
        self.log.propagate = False
        self.opener = vault_opening.VaultOpener(
            self.vault, weak=weak, decrypt_file=decrypt_file, logger=self.log,
            output_path=self.output_path)
        self.inbox = []
        self.last_reply = None
        self.seqs = {f"M{i}": 1 for i in range(1, n + 1)}
        for target, fn in (("send_message", self._send), ("receive_message", self._recv)):
            self._patch(channel, target, fn)
        self._patch(role_files, "load_share", self._load_share)
        self._patch(role_files, "next_sequence", lambda name: self.seqs[name])
        self._patch(role_files, "save_next_sequence", self._save_seq)

    def _patch(self, obj, name, fn):
        patcher = patch.object(obj, name, fn)
        patcher.start()
        self.test.addCleanup(patcher.stop)

    def _load_share(self, name):
        index = int(name[1:])
        if index not in self.shares:   # no share file for a member outside this vault's n
            raise ValueError(f"No share file for {name}")
        return index, self.shares[index]

    def _save_seq(self, name, value):
        self.seqs[name] = value

    def member_session(self, name):
        return SimpleNamespace(member_name=name, _peer=(name, self.keys[name][1]))

    def _send(self, session, message):
        peer = getattr(session, "_peer", None)
        if peer is not None:                      # member -> server
            name, pub = peer
            server_session = SimpleNamespace(member_name=name, peer_public_key=pub,
                                             logged_in=True, _logger=None)
            vault_opening.handle_vault_message(server_session, message, self.state, self.opener)
        else:                                     # server -> member
            self.inbox.append(message)
            self.last_reply = message

    def _recv(self, session):
        return self.inbox.pop(0) if self.inbox else None

    def run(self, name, *, open_vault=False, contribute=False, check_share=False,
            weak=None, cheat=False):
        session = self.member_session(name)
        args = SimpleNamespace(open_vault=open_vault, contribute=contribute,
                               check_share=check_share, vault_weak=weak, cheat=cheat, seq=None)
        member.run_vault(session, args, self.keys[name][0], self.founder_public, name, 0, self.log)
        return self.last_reply

    def open_with(self, members, **first_kwargs):
        """First member requests and contributes; the rest contribute."""
        self.run(f"M{members[0]}", open_vault=True, **first_kwargs)
        for i in members[1:]:
            last = self.run(f"M{i}", contribute=True)
        return last


class ShowLiveTests(unittest.TestCase):
    def test_required_subsets_open_the_same_file(self):
        h = Harness(self)
        first = h.open_with([1, 3, 5])
        self.assertEqual(first["status"], "opened")
        self.assertEqual(h.output_path.read_bytes(), h.plaintext)
        sha_first = first["sha256"]
        second = h.open_with([2, 4, 5])
        self.assertEqual(second["status"], "opened")
        self.assertEqual(second["sha256"], sha_first)
        self.assertEqual(h.output_path.read_bytes(), h.plaintext)

    def test_two_members_cannot_open(self):
        h = Harness(self)
        h.run("M1", open_vault=True)
        reply = h.run("M3", contribute=True)
        self.assertEqual(reply, {"type": "share_result", "opening_id": reply["opening_id"],
                                 "status": "accepted", "accepted": 2, "t": 3})
        self.assertEqual(h.opener.summary()["accepted"], [1, 3])  # still waiting for a third
        self.assertFalse(h.output_path.exists())

    def test_open_vault_request_reaches_the_ledger(self):
        h = Harness(self)
        h.run("M1", open_vault=True)
        entry = h.state.ledger()[-1]
        self.assertEqual((entry["name"], entry["op"], entry["seq"]), ("M1", "open_vault", 1))
        self.assertEqual(entry["body"], {"vault_id": h.vault.vault_id})

    def test_alternate_thresholds(self):
        for t, n, subset in ((2, 4, [1, 4]), (2, 4, [2, 3]), (4, 5, [1, 2, 3, 5])):
            with self.subTest(t=t, n=n, subset=subset):
                h = Harness(self, t=t, n=n)
                result = h.open_with(subset)
                self.assertEqual(result["status"], "opened", (t, n, subset))
                self.assertEqual(h.output_path.read_bytes(), h.plaintext)

    def test_member_outside_n_cannot_consent(self):
        h = Harness(self, t=2, n=4)         # M5 holds no share for an n=4 vault
        h.run("M1", open_vault=True)
        with self.assertRaises(ValueError):
            h.run("M5", contribute=True)


class ShareCheckTests(unittest.TestCase):
    def test_member_refuses_a_share_that_contradicts_the_commitments(self):
        h = Harness(self)
        h.shares[2] = (h.shares[2] + 1) % Q        # founder handed M2 a bad share
        with self.assertRaises(ValueError):
            h.run("M2", open_vault=True)
        self.assertIsNone(h.opener.summary())      # no opening was even started
        self.assertEqual(h.state.ledger()[-1]["op"], "share_complaint")

    def test_check_share_with_a_good_share_sends_nothing(self):
        h = Harness(self)
        h.run("M4", check_share=True)
        self.assertEqual(h.state.ledger(), [])
        self.assertEqual(h.opener.complaints, {})


class A6AttackTests(unittest.TestCase):
    """A6, the dishonest founder: M4's share is f(4) + 1."""

    def bad_m4(self):
        h = Harness(self)
        h.shares[4] = (h.shares[4] + 1) % Q
        return h

    def test_secure_check_share_sends_a_signed_complaint_at_setup(self):
        h = self.bad_m4()
        with self.assertRaises(ValueError):
            h.run("M4", check_share=True)
        entry = h.state.ledger()[-1]
        self.assertEqual((entry["name"], entry["op"], entry["seq"]), ("M4", "share_complaint", 1))
        self.assertEqual(entry["body"], {"vault_id": h.vault.vault_id})
        self.assertEqual(h.opener.complaints, {"M4": 1})
        self.assertEqual(h.seqs["M4"], 2)                  # the complaint used up seq 1
        # Openings go ahead without M4: it refuses, and the server would not count it.
        h.run("M1", open_vault=True)
        with self.assertRaises(ValueError):
            h.run("M4", contribute=True)
        h.run("M2", contribute=True)
        result = h.run("M5", contribute=True)
        self.assertEqual((result["status"], result["members"]), ("opened", [1, 2, 5]))
        self.assertEqual(h.output_path.read_bytes(), h.plaintext)

    def test_weak_no_share_check_every_opening_with_m4_fails(self):
        h = self.bad_m4()
        h.run("M4", check_share=True, weak="no-share-check")   # notices nothing
        self.assertEqual(h.state.ledger(), [])
        # M4 starts an opening itself; its own share is then rejected.
        with self.assertRaises(ProtocolError) as caught:
            h.run("M4", open_vault=True, weak="no-share-check")
        self.assertIn("invalid_proof", str(caught.exception))
        self.assertEqual(h.opener.summary()["accepted"], [])
        h.run("M1", contribute=True)
        h.run("M2", contribute=True)
        result = h.run("M3", contribute=True)
        self.assertEqual(result["members"], [1, 2, 3])  # only an opening without M4 succeeds
        self.assertEqual(result["status"], "opened")

    def test_vault_id_binds_the_signed_consent_to_this_ciphertext(self):
        h = Harness(self)
        info = member.fetch_vault(h.member_session("M1"), h.founder_public, h.log)
        self.assertEqual(info["vault_id"], vault_opening.ciphertext_id(info["c1"], info["c2"]))


class A5AttackTests(unittest.TestCase):
    """A5, the cheating member (--weak no-proof) and its secure rejection."""

    def test_secure_mode_rejects_the_cheater_and_opens_with_a_replacement(self):
        h = Harness(self)
        h.run("M1", open_vault=True)
        with self.assertRaises(ProtocolError) as caught:       # M3 cheats, proof fails
            h.run("M3", contribute=True, cheat=True)
        self.assertIn("invalid_proof", str(caught.exception))
        self.assertEqual(h.opener.summary()["accepted"], [1])  # M3 not counted
        h.run("M5", contribute=True)
        result = h.run("M4", contribute=True)                  # opens with a replacement
        self.assertEqual(result["status"], "opened")
        self.assertEqual(result["members"], [1, 4, 5])
        self.assertEqual(h.output_path.read_bytes(), h.plaintext)

    def test_weak_no_proof_breaks_the_opening_without_attribution(self):
        h = Harness(self, weak="no-proof")
        h.run("M1", open_vault=True, weak="no-proof")
        h.run("M3", contribute=True, weak="no-proof", cheat=True)
        with self.assertLogs(h.log, "INFO") as logs:
            result = h.run("M5", contribute=True, weak="no-proof")
        self.assertEqual(result["status"], "failed")
        self.assertIn("nobody can tell which share was wrong", "\n".join(logs.output))
        self.assertFalse(h.output_path.exists())               # the vault did not open
        self.assertIsNone(h.opener.summary())                  # opening ended; a new one is needed


class VaultFlagTests(unittest.TestCase):
    """The vault weaknesses are refused outside the modes they belong to."""

    def parse_error(self, *argv):
        with patch("sys.argv", ["member", *argv]), \
                patch("sys.stderr"), self.assertRaises(SystemExit) as caught:
            member.main()
        return caught.exception.code

    def test_vault_weaknesses_need_a_vault_mode(self):
        self.assertEqual(self.parse_error("--weak", "no-share-check"), 2)
        self.assertEqual(self.parse_error("--weak", "no-proof", "--check-share"), 2)
        self.assertEqual(self.parse_error("--cheat", "--check-share"), 2)


if __name__ == "__main__":
    unittest.main()
