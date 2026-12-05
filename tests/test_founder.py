import hashlib
import json
import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from m2_fixtures import prove  # stands in for Kiki's not-yet-merged member side

from treasury import certificates, crypto_utils, founder, sharing, vault_opening
from treasury.config import GROUP
from treasury.group_params import G, P, Q


class FounderIdentityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.data_dir = root / "data"
        self.public_dir = root / "public"
        self.patches = [
            patch.object(founder, "DATA_DIR", self.data_dir),
            patch.object(founder, "PUBLIC_DIR", self.public_dir),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        self.log = Mock(spec=logging.Logger)

    def test_init_key_creates_private_key_and_trust_key(self):
        founder.init_key(self.log)
        key_path = self.data_dir / "founder" / "signing.key.pem"
        trust_path = self.public_dir / "founder.pub"
        self.assertTrue(key_path.exists())
        self.assertTrue(trust_path.exists())
        private_key = crypto_utils.load_private_key(key_path.read_text())
        public_key = crypto_utils.load_public_key(trust_path.read_text())
        self.assertEqual(private_key.public_key().public_numbers(), public_key.public_numbers())

    def test_init_key_refuses_to_overwrite_an_existing_identity(self):
        founder.init_key(self.log)
        original = (self.data_dir / "founder" / "signing.key.pem").read_text()
        with self.assertRaises(SystemExit):
            founder.init_key(self.log)
        self.assertEqual((self.data_dir / "founder" / "signing.key.pem").read_text(), original)

    def test_init_key_preserves_existing_trust_key_when_private_key_is_missing(self):
        _, existing_public_key = crypto_utils.generate_p256_keypair()
        original = crypto_utils.public_key_to_pem(existing_public_key).encode("ascii")
        trust_path = self.public_dir / "founder.pub"
        trust_path.parent.mkdir(parents=True)
        trust_path.write_bytes(original)

        with self.assertRaises(SystemExit):
            founder.init_key(self.log)

        self.assertEqual(trust_path.read_bytes(), original)
        self.assertFalse((self.data_dir / "founder" / "signing.key.pem").exists())

    def test_init_key_does_not_overwrite_a_private_key_created_after_the_check(self):
        key_path = self.data_dir / "founder" / "signing.key.pem"
        existing_key, _ = crypto_utils.generate_p256_keypair()
        original = crypto_utils.private_key_to_pem(existing_key).encode("ascii")
        new_pair = crypto_utils.generate_p256_keypair()

        def create_identity_during_generation():
            key_path.parent.mkdir(parents=True)
            key_path.write_bytes(original)
            return new_pair

        with patch.object(crypto_utils, "generate_p256_keypair",
                          side_effect=create_identity_during_generation):
            with self.assertRaises(SystemExit):
                founder.init_key(self.log)

        self.assertEqual(key_path.read_bytes(), original)
        self.assertFalse((self.public_dir / "founder.pub").exists())

    def _write_key_request(self, name: str) -> crypto_utils.ec.EllipticCurvePrivateKey:
        private_key, public_key = crypto_utils.generate_p256_keypair()
        request_dir = self.public_dir / "key-requests"
        request_dir.mkdir(parents=True, exist_ok=True)
        (request_dir / f"{name}.pub").write_text(crypto_utils.public_key_to_pem(public_key))
        return private_key

    def test_issue_certificate_round_trip(self):
        founder.init_key(self.log)
        self._write_key_request("M1")
        founder.issue_certificate("M1", "2026-12-31", self.log)
        cert_path = self.public_dir / "certificates" / "M1.json"
        self.assertTrue(cert_path.exists())
        certificate = json.loads(cert_path.read_text())
        self.assertEqual(certificate["group"], GROUP)
        self.assertEqual(certificate["name"], "M1")
        founder_public = crypto_utils.load_public_key(
            (self.public_dir / "founder.pub").read_text())
        self.assertTrue(certificates.verify_certificate(certificate, founder_public, "M1"))

    def test_issue_certificate_rejects_unknown_name(self):
        founder.init_key(self.log)
        with self.assertRaises(SystemExit):
            founder.issue_certificate("Mallory", "2026-12-31", self.log)

    def test_issue_certificate_requires_a_key_request_file(self):
        founder.init_key(self.log)
        with self.assertRaises(SystemExit):
            founder.issue_certificate("M1", "2026-12-31", self.log)

    def test_issue_certificate_requires_the_founder_key_first(self):
        self._write_key_request("M1")
        with self.assertRaises(SystemExit):
            founder.issue_certificate("M1", "2026-12-31", self.log)

    def test_issue_certificate_rejects_a_non_p256_key_request(self):
        founder.init_key(self.log)
        request_dir = self.public_dir / "key-requests"
        request_dir.mkdir(parents=True, exist_ok=True)
        (request_dir / "M1.pub").write_text("not a real PEM key")
        with self.assertRaises(SystemExit):
            founder.issue_certificate("M1", "2026-12-31", self.log)


class FounderVaultSetupTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.data_dir = root / "data"
        self.public_dir = root / "public"
        for p in (patch.object(founder, "DATA_DIR", self.data_dir),
                  patch.object(founder, "PUBLIC_DIR", self.public_dir)):
            p.start()
            self.addCleanup(p.stop)
        self.log = Mock(spec=logging.Logger)
        founder.init_key(self.log)
        self.founder_public = crypto_utils.load_public_key(
            (self.public_dir / "founder.pub").read_text())
        self.plaintext = b"club treasure: 1000 coins"
        self.file_path = root / "treasury.txt"
        self.file_path.write_bytes(self.plaintext)

    def _share(self, name: str) -> dict:
        return json.loads((self.data_dir / name / "share.json").read_text())

    def test_setup_vault_publishes_a_verifiable_package_and_shares(self):
        founder.setup_vault(str(self.file_path), 3, 5, self.log)

        commitment_package = json.loads((self.public_dir / "vault" / "commitments.json")
                                        .read_text())
        vault_package = json.loads((self.public_dir / "vault" / "vault.json").read_text())
        t, n, commitments = vault_opening.verify_commitment_package(
            commitment_package, self.founder_public)
        self.assertEqual((t, n), (3, 5))
        c1, c2, file = vault_opening.verify_vault_package(vault_package, self.founder_public)

        for i in range(1, 6):
            share = self._share(f"M{i}")
            self.assertEqual(share, {"group": GROUP, "name": f"M{i}", "index": i,
                                     "share": share["share"]})
            s_i = int(share["share"], 16)
            self.assertTrue(sharing.verify_share(s_i, i, commitments, P, Q, G))

    def test_cheat_share_gives_only_that_member_a_bad_share(self):
        founder.setup_vault(str(self.file_path), 3, 5, self.log, cheat_share="M4")
        package = json.loads((self.public_dir / "vault" / "commitments.json").read_text())
        _, _, commitments = vault_opening.verify_commitment_package(package, self.founder_public)
        for i in range(1, 6):
            s_i = int(self._share(f"M{i}")["share"], 16)
            self.assertEqual(sharing.verify_share(s_i, i, commitments, P, Q, G), i != 4, i)
        self.log.warning.assert_called_once()
        self.assertIn("DISHONEST FOUNDER", self.log.warning.call_args.args[0])

    def test_cheat_share_must_name_a_member_of_this_vault(self):
        with self.assertRaises(SystemExit):
            founder.setup_vault(str(self.file_path), 2, 4, self.log, cheat_share="M5")
        self.assertFalse((self.public_dir / "vault").exists())

    def test_honest_setup_logs_no_warning(self):
        founder.setup_vault(str(self.file_path), 3, 5, self.log)
        self.log.warning.assert_not_called()

    def test_setup_vault_is_one_shot(self):
        founder.setup_vault(str(self.file_path), 3, 5, self.log)
        before = (self.public_dir / "vault" / "commitments.json").read_text()
        with self.assertRaises(SystemExit):
            founder.setup_vault(str(self.file_path), 3, 5, self.log)
        self.assertEqual((self.public_dir / "vault" / "commitments.json").read_text(), before)
        self.assertFalse((self.data_dir / "M1" / "share.json.1").exists())

    def test_setup_vault_rejects_bad_threshold(self):
        with self.assertRaises(SystemExit):
            founder.setup_vault(str(self.file_path), 6, 5, self.log)
        with self.assertRaises(SystemExit):
            founder.setup_vault(str(self.file_path), 0, 5, self.log)
        self.assertFalse((self.public_dir / "vault").exists())

    def test_setup_vault_requires_the_founder_key_first(self):
        (self.data_dir / "founder" / "signing.key.pem").unlink()
        with self.assertRaises(SystemExit):
            founder.setup_vault(str(self.file_path), 3, 5, self.log)

    def test_setup_vault_requires_a_readable_file(self):
        with self.assertRaises(SystemExit):
            founder.setup_vault(str(self.data_dir / "does-not-exist.txt"), 3, 5, self.log)

    def test_vault_opens_end_to_end_with_the_real_server_side(self):
        """Full interop check: founder's package and shares, opened through
        Malak's merged VaultOpener with Lama's own vault.decrypt_file."""
        founder.setup_vault(str(self.file_path), 3, 5, self.log)
        public_vault = vault_opening.load_public_vault(
            self.founder_public, self.public_dir / "vault")
        opener = vault_opening.VaultOpener(public_vault, decrypt_file=None, output_path=None)

        opening_id = opener.start("M1", 1)
        results = []
        for i in (1, 3, 5):
            s_i = int(self._share(f"M{i}")["share"], 16)
            d_i, proof = prove(i, s_i, public_vault.c1, list(public_vault.commitments))
            results.append(opener.submit_share(f"M{i}", opening_id, d_i, proof))

        self.assertEqual(results[-1]["status"], "opened")
        self.assertEqual(results[-1]["sha256"], hashlib.sha256(self.plaintext).hexdigest())


if __name__ == "__main__":
    unittest.main()
