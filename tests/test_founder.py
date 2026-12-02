import json
import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from treasury import certificates, crypto_utils, founder
from treasury.config import GROUP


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


if __name__ == "__main__":
    unittest.main()
