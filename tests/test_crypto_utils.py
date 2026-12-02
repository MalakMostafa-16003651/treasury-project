import unittest

from cryptography.hazmat.primitives.asymmetric import ec

from treasury import crypto_utils


class CryptoUtilsTests(unittest.TestCase):
    def test_generate_p256_keypair_returns_matching_pair(self):
        private_key, public_key = crypto_utils.generate_p256_keypair()
        self.assertIsInstance(private_key, ec.EllipticCurvePrivateKey)
        self.assertIsInstance(private_key.curve, ec.SECP256R1)
        self.assertEqual(public_key.public_numbers(), private_key.public_key().public_numbers())

    def test_generate_p256_keypair_is_fresh_every_call(self):
        first, _ = crypto_utils.generate_p256_keypair()
        second, _ = crypto_utils.generate_p256_keypair()
        self.assertNotEqual(first.private_numbers().private_value,
                            second.private_numbers().private_value)

    def test_sign_and_verify_json_round_trip(self):
        private_key, public_key = crypto_utils.generate_p256_keypair()
        value = {"b": 2, "a": [1, 2, 3], "c": "hello"}
        signature = crypto_utils.sign_json(private_key, value)
        self.assertIsInstance(signature, str)
        self.assertTrue(crypto_utils.verify_json(public_key, value, signature))

    def test_verify_json_rejects_tampered_value(self):
        private_key, public_key = crypto_utils.generate_p256_keypair()
        signature = crypto_utils.sign_json(private_key, {"amount": 50})
        self.assertFalse(crypto_utils.verify_json(public_key, {"amount": 51}, signature))

    def test_verify_json_rejects_signature_from_a_different_key(self):
        _, public_key = crypto_utils.generate_p256_keypair()
        other_private_key, _ = crypto_utils.generate_p256_keypair()
        signature = crypto_utils.sign_json(other_private_key, {"x": 1})
        self.assertFalse(crypto_utils.verify_json(public_key, {"x": 1}, signature))

    def test_verify_json_rejects_malformed_signature_without_raising(self):
        _, public_key = crypto_utils.generate_p256_keypair()
        for bad in ("", "not-hex", "abc", 12345, None, "a" * 10000):
            with self.subTest(bad=bad):
                self.assertFalse(crypto_utils.verify_json(public_key, {"x": 1}, bad))

    def test_public_key_pem_round_trips_through_load_public_key(self):
        _, public_key = crypto_utils.generate_p256_keypair()
        pem_text = crypto_utils.public_key_to_pem(public_key)
        self.assertIsInstance(pem_text, str)
        self.assertIn("BEGIN PUBLIC KEY", pem_text)
        loaded = crypto_utils.load_public_key(pem_text)
        self.assertEqual(loaded.public_numbers(), public_key.public_numbers())

    def test_private_key_pem_round_trips_through_load_private_key(self):
        private_key, _ = crypto_utils.generate_p256_keypair()
        pem_text = crypto_utils.private_key_to_pem(private_key)
        self.assertIn("PRIVATE KEY", pem_text)
        loaded = crypto_utils.load_private_key(pem_text)
        self.assertEqual(loaded.private_numbers().private_value,
                         private_key.private_numbers().private_value)

    def test_signature_made_with_loaded_private_key_still_verifies(self):
        private_key, public_key = crypto_utils.generate_p256_keypair()
        loaded_private = crypto_utils.load_private_key(crypto_utils.private_key_to_pem(private_key))
        signature = crypto_utils.sign_json(loaded_private, {"ok": True})
        self.assertTrue(crypto_utils.verify_json(public_key, {"ok": True}, signature))


if __name__ == "__main__":
    unittest.main()
