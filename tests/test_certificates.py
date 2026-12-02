import base64
import json
import unittest
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization

from treasury import crypto_utils
from treasury.certificates import create_certificate, verify_certificate
from treasury.config import GROUP

_UTC_TODAY = datetime.now(timezone.utc).date()
TOMORROW = (_UTC_TODAY + timedelta(days=1)).isoformat()
YESTERDAY = (_UTC_TODAY - timedelta(days=1)).isoformat()
TODAY = _UTC_TODAY.isoformat()


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.founder_private, self.founder_public = crypto_utils.generate_p256_keypair()
        self.member_private, self.member_public = crypto_utils.generate_p256_keypair()
        self.member_pem = crypto_utils.public_key_to_pem(self.member_public)

    def test_create_certificate_has_the_exact_five_fields(self):
        certificate = create_certificate(self.founder_private, "M1", self.member_pem, TOMORROW)
        self.assertEqual(set(certificate.to_dict()), {"group", "name", "public_key", "expires", "sig"})
        self.assertEqual(certificate.group, GROUP)
        self.assertEqual(certificate.name, "M1")
        self.assertEqual(certificate.expires, TOMORROW)

    def test_round_trip_through_json_still_verifies(self):
        certificate = create_certificate(self.founder_private, "M1", self.member_pem, TOMORROW)
        wire = json.loads(json.dumps(certificate.to_dict()))
        self.assertTrue(verify_certificate(wire, self.founder_public, "M1"))

    def test_valid_through_the_expiry_date_itself(self):
        certificate = create_certificate(self.founder_private, "M1", self.member_pem, TODAY)
        self.assertTrue(verify_certificate(certificate.to_dict(), self.founder_public, "M1"))

    def test_rejects_expired_certificate(self):
        certificate = create_certificate(self.founder_private, "M1", self.member_pem, YESTERDAY)
        self.assertFalse(verify_certificate(certificate.to_dict(), self.founder_public, "M1"))

    def test_rejects_wrong_expected_name(self):
        certificate = create_certificate(self.founder_private, "M1", self.member_pem, TOMORROW)
        self.assertFalse(verify_certificate(certificate.to_dict(), self.founder_public, "M2"))

    def test_rejects_certificate_from_another_group(self):
        certificate = create_certificate(self.founder_private, "M1", self.member_pem, TOMORROW)
        forged = certificate.to_dict()
        forged["group"] = "99999999-99999999-99999999"
        # re-sign so only the GROUP check (not the signature) is exercised
        forged["sig"] = crypto_utils.sign_json(
            self.founder_private, {k: v for k, v in forged.items() if k != "sig"})
        self.assertFalse(verify_certificate(forged, self.founder_public, "M1"))

    def test_rejects_signature_from_a_non_founder_key(self):
        impostor_private, _ = crypto_utils.generate_p256_keypair()
        certificate = create_certificate(impostor_private, "M1", self.member_pem, TOMORROW)
        self.assertFalse(verify_certificate(certificate.to_dict(), self.founder_public, "M1"))

    def test_rejects_tampered_public_key(self):
        certificate = create_certificate(self.founder_private, "M1", self.member_pem, TOMORROW)
        tampered = certificate.to_dict()
        _, other_public = crypto_utils.generate_p256_keypair()
        tampered["public_key"] = crypto_utils.public_key_to_pem(other_public)
        self.assertFalse(verify_certificate(tampered, self.founder_public, "M1"))

    def test_rejects_missing_or_extra_fields(self):
        certificate = create_certificate(self.founder_private, "M1", self.member_pem, TOMORROW).to_dict()
        missing = dict(certificate)
        del missing["expires"]
        self.assertFalse(verify_certificate(missing, self.founder_public, "M1"))
        extra = dict(certificate)
        extra["extra"] = "field"
        self.assertFalse(verify_certificate(extra, self.founder_public, "M1"))

    def test_rejects_non_dict_certificate(self):
        self.assertFalse(verify_certificate(["not", "a", "dict"], self.founder_public, "M1"))
        self.assertFalse(verify_certificate(None, self.founder_public, "M1"))

    def test_rejects_non_p256_public_key_at_creation(self):
        with self.assertRaises(ValueError):
            create_certificate(self.founder_private, "M1", "not a pem", TOMORROW)

    def test_rejects_malformed_expiry_at_creation(self):
        for expires in ("31/12/2026", "20261231", "2026-W53-4", "2026-02-30"):
            with self.subTest(expires=expires):
                with self.assertRaises(ValueError):
                    create_certificate(self.founder_private, "M1", self.member_pem, expires)

    def test_rejects_signed_compact_expiry(self):
        certificate = create_certificate(
            self.founder_private, "M1", self.member_pem, TOMORROW).to_dict()
        certificate["expires"] = TOMORROW.replace("-", "")
        certificate["sig"] = crypto_utils.sign_json(
            self.founder_private, {k: v for k, v in certificate.items() if k != "sig"})
        self.assertFalse(verify_certificate(certificate, self.founder_public, "M1"))

    def _unsupported_curve_pem(self):
        der = self.member_public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        # Change the named-curve OID from P-256 (1.2.840.10045.3.1.7) to .8.
        p256_oid = bytes.fromhex("06082a8648ce3d030107")
        self.assertEqual(der.count(p256_oid), 1)
        der = der.replace(p256_oid, bytes.fromhex("06082a8648ce3d030108"))
        return ("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode("ascii")
                + "\n-----END PUBLIC KEY-----\n")

    def test_rejects_unsupported_curve_without_a_valid_founder_signature(self):
        certificate = {"group": GROUP, "name": "M1", "expires": TOMORROW,
                       "public_key": self._unsupported_curve_pem(), "sig": "00"}
        self.assertFalse(verify_certificate(certificate, self.founder_public, "M1"))

    def test_creation_rejects_unsupported_curve_as_an_invalid_key_request(self):
        with self.assertRaises(ValueError):
            create_certificate(
                self.founder_private, "M1", self._unsupported_curve_pem(), TOMORROW)


if __name__ == "__main__":
    unittest.main()
