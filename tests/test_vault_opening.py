"""Server opening state, package checks and vault message handlers (Malak, M2)."""
import json
import logging
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from m2_fixtures import (deal, decrypt_file, elgamal, encrypt_file, make_vault,
                         packages, prove)

from treasury import crypto_utils, server, vault_opening
from treasury.config import GROUP
from treasury.group_params import G, P, Q
from treasury.requests import ServerState, sign_request
from treasury.vault_opening import (OpeningRejected, VaultOpener, VaultSetupError,
                                    load_public_vault, verify_commitment_package,
                                    verify_vault_package)


def opener_for(vault, weak=None, output_path=None):
    logger = logging.getLogger(f"test-vault-{id(vault)}")
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return VaultOpener(vault, weak=weak, decrypt_file=decrypt_file, logger=logger,
                       output_path=output_path)


class OpenerTests(unittest.TestCase):
    def setUp(self):
        self.vault, self.shares, self.plaintext = make_vault(3, 5)

    def give(self, opener, opening_id, i, *, cheat=False, proof=True):
        d_honest = pow(self.vault.c1, self.shares[i], P)
        d_i, pf = prove(i, self.shares[i], self.vault.c1, list(self.vault.commitments),
                        d_i=(d_honest * G) % P if cheat else None)
        return opener.submit_share(f"M{i}", opening_id, d_i, pf if proof else None)

    def open_with(self, opener, members):
        opening_id = opener.start(f"M{members[0]}", 1)
        results = [self.give(opener, opening_id, i) for i in members]
        return results[-1]

    def test_required_subsets_open_the_same_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "opened.bin"
            opener = opener_for(self.vault, output_path=out)
            first = self.open_with(opener, [1, 3, 5])
            self.assertEqual(first["status"], "opened")
            self.assertEqual(out.read_bytes(), self.plaintext)
            second = self.open_with(opener, [2, 4, 5])
            self.assertEqual(second["status"], "opened")
            self.assertEqual(first["sha256"], second["sha256"])
            self.assertEqual(out.read_bytes(), self.plaintext)

    def test_two_members_cannot_open(self):
        opener = opener_for(self.vault)
        opening_id = opener.start("M1", 1)
        self.assertEqual(self.give(opener, opening_id, 1)["status"], "accepted")
        result = self.give(opener, opening_id, 3)
        self.assertEqual(result, {"status": "accepted", "accepted": 2, "t": 3})
        self.assertEqual(opener.summary()["accepted"], [1, 3])

    def test_a5_secure_rejects_m3_and_opens_with_another_member(self):
        opener = opener_for(self.vault)
        opening_id = opener.start("M1", 1)
        self.give(opener, opening_id, 1)
        with self.assertRaises(OpeningRejected) as caught:
            self.give(opener, opening_id, 3, cheat=True)
        self.assertEqual(caught.exception.code, "invalid_proof")
        self.assertEqual(opener.summary()["accepted"], [1])   # not counted
        with self.assertRaises(OpeningRejected) as caught:  # no second try in this opening
            self.give(opener, opening_id, 3)
        self.assertEqual(caught.exception.code, "excluded")
        self.give(opener, opening_id, 5)
        self.assertEqual(self.give(opener, opening_id, 4)["status"], "opened")

    def test_a5_weak_cheat_breaks_the_opening_without_attribution(self):
        opener = opener_for(self.vault, weak="no-proof")
        opening_id = opener.start("M1", 1)
        self.give(opener, opening_id, 1, proof=False)
        self.give(opener, opening_id, 3, cheat=True, proof=False)
        with self.assertLogs(opener.log, "INFO") as logs:
            result = self.give(opener, opening_id, 5, proof=False)
        self.assertEqual(result["status"], "failed")
        self.assertIn("nobody can tell which share was wrong", "\n".join(logs.output))
        self.assertIsNone(opener.summary())  # opening ended; a new request is needed

    def test_secure_mode_requires_a_proof(self):
        opener = opener_for(self.vault)
        opening_id = opener.start("M1", 1)
        with self.assertRaises(OpeningRejected) as caught:
            self.give(opener, opening_id, 2, proof=False)
        self.assertEqual(caught.exception.code, "invalid_proof")

    def test_each_member_counts_once_and_index_comes_from_name(self):
        opener = opener_for(self.vault)
        opening_id = opener.start("M1", 1)
        self.give(opener, opening_id, 2)
        with self.assertRaises(OpeningRejected) as caught:
            self.give(opener, opening_id, 2)
        self.assertEqual(caught.exception.code, "duplicate_share")
        # M4 presenting M2's valid share and proof: checked against h_4, rejected.
        d_2, proof_2 = prove(2, self.shares[2], self.vault.c1, list(self.vault.commitments))
        with self.assertRaises(OpeningRejected) as caught:
            opener.submit_share("M4", opening_id, d_2, proof_2)
        self.assertEqual(caught.exception.code, "invalid_proof")

    def test_opening_lifecycle(self):
        opener = opener_for(self.vault)
        with self.assertRaises(OpeningRejected) as caught:
            self.give(opener, "0" * 16, 1)
        self.assertEqual(caught.exception.code, "no_opening")
        opening_id = opener.start("M1", 1)
        with self.assertRaises(OpeningRejected) as caught:
            opener.start("M2", 2)
        self.assertEqual(caught.exception.code, "opening_in_progress")
        with self.assertRaises(OpeningRejected) as caught:
            self.give(opener, "f" * 16, 1)
        self.assertEqual(caught.exception.code, "wrong_opening")
        with self.assertRaises(OpeningRejected) as caught:
            opener.submit_share("M1", opening_id, 1, None)
        self.assertEqual(caught.exception.code, "bad_request")
        for i in (1, 2, 3):
            self.give(opener, opening_id, i)
        self.assertIsNone(opener.summary())
        self.assertNotEqual(opener.start("M2", 2), opening_id)

    def test_other_thresholds_and_members_outside_n(self):
        for t, n, members in ((2, 4, [1, 4]), (2, 4, [2, 3]), (4, 5, [1, 2, 3, 5]),
                              (4, 5, [2, 3, 4, 5])):
            vault, shares, plaintext = make_vault(t, n)
            self.vault, self.shares = vault, shares
            opener = opener_for(vault)
            opening_id = opener.start(f"M{members[0]}", 1)
            results = [self.give(opener, opening_id, i) for i in members]
            self.assertEqual([r["status"] for r in results[:-1]], ["accepted"] * (t - 1))
            self.assertEqual(results[-1]["status"], "opened", (t, n, members))
            if n == 4:
                opening_id = opener.start("M1", 2)
                with self.assertRaises(OpeningRejected) as caught:
                    opener.submit_share("M5", opening_id, 4, None)
                self.assertEqual(caught.exception.code, "not_member")
                opener.opening = None

    def test_missing_file_decryptor_fails_safely(self):
        opener = VaultOpener(self.vault, decrypt_file=None, output_path=None)
        with patch.object(vault_opening, "import_module",
                          side_effect=ModuleNotFoundError("x", name="treasury.vault")):
            result = self.open_with(opener, [1, 2, 3])
        self.assertEqual(result["status"], "failed")


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.founder, self.founder_pub = crypto_utils.generate_p256_keypair()
        _, _, self.C = deal(3, 5)
        m = pow(G, 5, P)
        self.c1, self.c2 = elgamal(self.C[0], m)
        self.file = encrypt_file(m, b"x")
        self.commitments, self.vault = packages(self.founder, 3, 5, self.C, self.c1,
                                                self.c2, self.file)

    def resign(self, package, **changes):
        unsigned = {k: v for k, v in package.items() if k != "sig"} | changes
        return {**unsigned, "sig": crypto_utils.sign_json(self.founder, unsigned)}

    def test_valid_packages(self):
        self.assertEqual(verify_commitment_package(self.commitments, self.founder_pub),
                         (3, 5, self.C))
        self.assertEqual(verify_vault_package(self.vault, self.founder_pub),
                         (self.c1, self.c2, self.file))

    def test_bad_commitment_packages(self):
        impostor = crypto_utils.generate_p256_keypair()[0]
        bad = [
            {**self.commitments, "t": 2},                                   # signature breaks
            {k: v for k, v in self.commitments.items() if k != "sig"},
            {**self.commitments, "sig": crypto_utils.sign_json(
                impostor, {k: v for k, v in self.commitments.items() if k != "sig"})},
            self.resign(self.commitments, group="10000001-10000002-10000003"),
            self.resign(self.commitments, t=2),                             # 3 commitments
            self.resign(self.commitments, t=6, n=6, commitments=self.commitments["commitments"] * 2),
            self.resign(self.commitments, t=4, n=3),
            self.resign(self.commitments, commitments=["1", "4", "10"]),     # 1 not allowed
            self.resign(self.commitments, commitments=[format(P - 1, "x"), "4", "10"]),
            self.resign(self.commitments, commitments=["04", "4", "10"]),    # not minimal hex
        ]
        for package in bad:
            with self.assertRaises(VaultSetupError, msg=package):
                verify_commitment_package(package, self.founder_pub)

    def test_bad_vault_packages(self):
        bad = [
            {**self.vault, "c2": format(self.c2 * G % P, "x")},
            self.resign(self.vault, c1=format(P - 1, "x")),
            self.resign(self.vault, file="ciphertext"),
            self.resign(self.vault, group="x"),
        ]
        for package in bad:
            with self.assertRaises(VaultSetupError):
                verify_vault_package(package, self.founder_pub)

    def test_load_from_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(VaultSetupError):
                load_public_vault(self.founder_pub, Path(tmp))
            (Path(tmp) / "commitments.json").write_text(json.dumps(self.commitments))
            (Path(tmp) / "vault.json").write_text(json.dumps(self.vault))
            vault = load_public_vault(self.founder_pub, Path(tmp))
        self.assertEqual((vault.t, vault.n, vault.c1, vault.c2), (3, 5, self.c1, self.c2))
        self.assertEqual(vault.vault_id, vault_opening.ciphertext_id(self.c1, self.c2))


class HandlerTests(unittest.TestCase):
    def setUp(self):
        self.vault, self.shares, self.plaintext = make_vault(3, 5)
        self.opener = opener_for(self.vault)
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.state = ServerState(Path(self._dir.name) / "state.json")
        self.keys = {}
        for i in range(1, 6):
            self.state.register(f"M{i}", pow(G, 1000 + i, P))
            self.keys[i] = crypto_utils.generate_p256_keypair()
        patcher = patch.object(vault_opening.channel, "send_message")
        self.sent = patcher.start()
        self.addCleanup(patcher.stop)

    def session(self, i, logged_in=True):
        return SimpleNamespace(member_name=f"M{i}", peer_public_key=self.keys[i][1],
                               logged_in=logged_in, _logger=None)

    def reply(self):
        return self.sent.call_args.args[1]

    def handle(self, i, message, logged_in=True, opener="default"):
        vault_opening.handle_vault_message(self.session(i, logged_in), message, self.state,
                                           self.opener if opener == "default" else opener)
        return self.reply()

    def open_request(self, i, seq, vault_id=None):
        body = {"vault_id": vault_id or self.vault.vault_id}
        return {"type": "request", **sign_request(self.keys[i][0], GROUP, f"M{i}", seq,
                                                  "open_vault", body)}

    def share_message(self, i, opening_id, cheat=False):
        d_honest = pow(self.vault.c1, self.shares[i], P)
        d_i, proof = prove(i, self.shares[i], self.vault.c1, list(self.vault.commitments),
                           d_i=(d_honest * G) % P if cheat else None)
        return {"type": "decryption_share", "opening_id": opening_id, "d": format(d_i, "x"),
                "proof": {k: format(v, "x") for k, v in proof.items()}}

    def test_full_opening_over_handlers(self):
        info = self.handle(2, {"type": "vault_info"})
        self.assertEqual(info["vault"]["vault_id"], self.vault.vault_id)
        self.assertIsNone(info["opening"])
        started = self.handle(1, self.open_request(1, 1))
        self.assertEqual(started["type"], "open_started")
        self.assertEqual(self.state.ledger()[-1]["op"], "open_vault")
        opening_id = started["opening_id"]
        self.assertEqual(self.handle(3, {"type": "vault_info"})["opening"]["opening_id"],
                         opening_id)
        self.assertEqual(self.handle(1, self.share_message(1, opening_id))["status"], "accepted")
        self.assertEqual(self.handle(3, self.share_message(3, opening_id, cheat=True)),
                         {"type": "error", "code": "invalid_proof"})
        self.assertEqual(self.handle(5, self.share_message(5, opening_id))["accepted"], 2)
        result = self.handle(4, self.share_message(4, opening_id))
        self.assertEqual(result["status"], "opened")
        self.assertEqual(result["members"], [1, 4, 5])

    def test_open_request_checks(self):
        self.assertEqual(self.handle(1, self.open_request(1, 1), logged_in=False),
                         {"type": "error", "code": "login_required"})
        self.assertEqual(self.handle(1, self.open_request(1, 1, vault_id="a" * 64)),
                         {"type": "error", "code": "bad_request"})
        self.assertEqual(self.handle(1, self.open_request(1, 1), opener=None),
                         {"type": "error", "code": "no_vault"})
        forged = self.open_request(2, 1)
        self.assertEqual(self.handle(1, forged), {"type": "error", "code": "bad_signature"})
        self.assertEqual(self.state.ledger(), [])
        self.handle(1, self.open_request(1, 1))
        # A second request while collecting is refused without using up seq 2.
        self.assertEqual(self.handle(2, self.open_request(2, 2)),
                         {"type": "error", "code": "opening_in_progress"})
        self.assertEqual(len(self.state.ledger()), 1)
        self.assertEqual(self.state.last_sequence("M2"), 0)

    def test_replayed_open_request_is_stale(self):
        request = self.open_request(1, 1)
        opening_id = self.handle(1, request)["opening_id"]
        for i in (1, 2, 3):
            self.handle(i, self.share_message(i, opening_id))
        self.assertEqual(self.handle(1, request), {"type": "error", "code": "stale_sequence"})

    def test_malformed_share_messages(self):
        opening_id = self.handle(1, self.open_request(1, 1))["opening_id"]
        good = self.share_message(2, opening_id)
        for bad in ({**good, "extra": 1}, {**good, "d": "0x12"}, {**good, "opening_id": "x"},
                    {**good, "proof": {"T1": "1"}}, {**good, "d": 7}):
            self.assertEqual(self.handle(2, bad), {"type": "error", "code": "bad_request"}, bad)
        self.assertEqual(self.handle(2, {"type": "vault_info", "x": 1}),
                         {"type": "error", "code": "bad_request"})


    # --- A6: signed share complaint ---

    def complaint(self, i, seq, vault_id=None):
        body = {"vault_id": vault_id or self.vault.vault_id}
        return {"type": "request", **sign_request(self.keys[i][0], GROUP, f"M{i}", seq,
                                                  "share_complaint", body)}

    def test_signed_complaint_is_logged_in_the_ledger(self):
        log = logging.getLogger("complaint-test")
        self.opener.log = log
        with self.assertLogs(log, "INFO") as logs:
            reply = self.handle(4, self.complaint(4, 1))
        self.assertEqual(reply, {"type": "complaint_recorded", "seq": 1,
                                 "vault_id": self.vault.vault_id})
        entry = self.state.ledger()[-1]
        self.assertEqual((entry["name"], entry["op"], entry["seq"]), ("M4", "share_complaint", 1))
        self.assertEqual(entry["body"], {"vault_id": self.vault.vault_id})
        self.assertIn("COMPLAINT from M4", "\n".join(logs.output))
        self.assertEqual(self.opener.complaints, {"M4": 1})

    def test_complaint_checks(self):
        self.assertEqual(self.handle(4, self.complaint(4, 1), logged_in=False),
                         {"type": "error", "code": "login_required"})
        self.assertEqual(self.handle(4, self.complaint(4, 1, vault_id="a" * 64)),
                         {"type": "error", "code": "bad_request"})
        self.assertEqual(self.handle(4, self.complaint(3, 1)),      # M3's signature, M4's session
                         {"type": "error", "code": "bad_signature"})
        self.assertEqual(self.state.ledger(), [])
        self.assertEqual(self.opener.complaints, {})
        request = self.complaint(4, 1)
        self.handle(4, request)
        self.assertEqual(self.handle(4, request), {"type": "error", "code": "stale_sequence"})
        self.assertEqual(len(self.state.ledger()), 1)

    def test_complained_member_is_excluded_from_openings(self):
        self.handle(4, self.complaint(4, 1))
        opening_id = self.handle(1, self.open_request(1, 1))["opening_id"]
        self.handle(1, self.share_message(1, opening_id))
        self.assertEqual(self.handle(4, self.share_message(4, opening_id)),
                         {"type": "error", "code": "complained"})
        self.handle(2, self.share_message(2, opening_id))
        result = self.handle(5, self.share_message(5, opening_id))
        self.assertEqual((result["status"], result["members"]), ("opened", [1, 2, 5]))

    def test_a6_bad_share_fails_the_proof_without_the_check(self):
        """Weak side of A6: M4 skipped the share check and uses f(4)+1."""
        opening_id = self.handle(1, self.open_request(1, 1))["opening_id"]
        self.shares[4] = (self.shares[4] + 1) % Q
        self.assertEqual(self.handle(4, self.share_message(4, opening_id)),
                         {"type": "error", "code": "invalid_proof"})
        self.assertEqual(self.opener.summary()["accepted"], [])


class ServerRoutingTests(unittest.TestCase):
    def test_complaint_request_is_routed_to_the_vault(self):
        vault, _, _ = make_vault(3, 5)
        slot = server.VaultSlot(None, loader=lambda _f: vault)
        message = {"type": "request", "op": "share_complaint", "seq": 1,
                   "body": {"vault_id": vault.vault_id}, "sig": "00"}
        session = SimpleNamespace(closed=False, logged_in=True, member_name="M4")
        inbox = [message, None]
        with patch.object(server.login, "start_auth"), \
                patch.object(server.channel, "receive_message", lambda _s: inbox.pop(0)), \
                patch.object(server.vault_opening, "handle_vault_message") as routed, \
                patch.object(server.requests, "handle_request_message") as spend:
            server.session_handler(object(), vault=slot)(session)
        routed.assert_called_once()
        spend.assert_not_called()

    def test_vault_slot_loads_lazily(self):
        vault, _, _ = make_vault(3, 5)
        calls = []

        def loader(_founder):
            calls.append(1)
            if len(calls) == 1:
                raise VaultSetupError("no vault yet")
            return vault

        slot = server.VaultSlot(None, loader=loader)
        self.assertIsNone(slot.get())
        opener = slot.get()
        self.assertIsInstance(opener, VaultOpener)
        self.assertIs(slot.get(), opener)
        self.assertEqual(len(calls), 2)

    def test_weak_no_proof_reaches_the_opener_only(self):
        vault, _, _ = make_vault(3, 5)
        slot = server.VaultSlot(None, weak="no-proof", loader=lambda _f: vault)
        self.assertEqual(slot.get().weak, "no-proof")
        with self.assertRaises(ValueError):
            VaultOpener(vault, weak="unsigned-handshake")



class OpenVaultOperationTests(unittest.TestCase):
    """requests.validate_operation accepts op open_vault with exactly {vault_id: 64 hex}."""

    def test_complaint_body_shape(self):
        from treasury.requests import RequestRejected, validate_operation
        validate_operation("share_complaint", {"vault_id": "ab" * 32})
        for body in ({}, {"vault_id": "ab" * 31}, {"vault_id": "ab" * 32, "x": 1}):
            with self.assertRaises(RequestRejected, msg=body):
                validate_operation("share_complaint", body)

    def test_body_shape(self):
        from treasury.requests import RequestRejected, validate_operation
        validate_operation("open_vault", {"vault_id": "ab" * 32})
        validate_operation("spend", {"amount": 5, "reason": "pizza"})
        for body in ({}, {"vault_id": "AB" * 32}, {"vault_id": "ab" * 31},
                     {"vault_id": "ab" * 32, "x": 1}, {"vault_id": 5}, "ab" * 32,
                     {"amount": 5, "reason": "pizza"}):
            with self.assertRaises(RequestRejected, msg=body):
                validate_operation("open_vault", body)


if __name__ == "__main__":
    unittest.main()
