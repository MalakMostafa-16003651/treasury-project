"""Vault file format: encrypt_file/decrypt_file via HKDF + AES-256-GCM (Lama, M2)."""
import unittest

from cryptography.exceptions import InvalidTag

from treasury.group_params import G, P, Q
from treasury.vault import decrypt_file, encrypt_file


def _m(seed: int = 7) -> int:
    return pow(G, seed, P)


class VaultFileTests(unittest.TestCase):
    def test_round_trip(self):
        plaintext = b"club treasure: 1000 coins"
        file = encrypt_file(_m(), plaintext)
        self.assertEqual(set(file), {"nonce", "ciphertext"})
        self.assertEqual(decrypt_file(_m(), file), plaintext)

    def test_empty_plaintext_round_trips(self):
        file = encrypt_file(_m(), b"")
        self.assertEqual(decrypt_file(_m(), file), b"")

    def test_fresh_nonce_every_call(self):
        a = encrypt_file(_m(), b"same plaintext")
        b = encrypt_file(_m(), b"same plaintext")
        self.assertNotEqual(a["nonce"], b["nonce"])
        self.assertNotEqual(a["ciphertext"], b["ciphertext"])

    def test_wrong_m_fails_to_authenticate(self):
        file = encrypt_file(_m(1), b"secret")
        with self.assertRaises(InvalidTag):
            decrypt_file(_m(2), file)

    def test_tampered_ciphertext_fails_to_authenticate(self):
        file = encrypt_file(_m(), b"secret")
        tampered = bytes.fromhex(file["ciphertext"])
        tampered = bytes([tampered[0] ^ 1]) + tampered[1:]
        file = {**file, "ciphertext": tampered.hex()}
        with self.assertRaises(InvalidTag):
            decrypt_file(_m(), file)

    def test_tampered_nonce_fails_to_authenticate(self):
        file = encrypt_file(_m(), b"secret")
        nonce = bytes.fromhex(file["nonce"])
        nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
        file = {**file, "nonce": nonce.hex()}
        with self.assertRaises(InvalidTag):
            decrypt_file(_m(), file)

    def test_malformed_file_raises_value_error(self):
        bad_files = (
            {"nonce": "ab"},
            {"nonce": "ab", "ciphertext": "cd", "extra": 1},
            {"nonce": 5, "ciphertext": "cd"},
            {"nonce": "zz", "ciphertext": "cd"},
            {"nonce": "ab", "ciphertext": "cd"},  # nonce too short
            "not a dict",
            None,
        )
        for file in bad_files:
            with self.subTest(file=file):
                with self.assertRaises(ValueError):
                    decrypt_file(_m(), file)

    def test_bad_m_raises_value_error(self):
        file = encrypt_file(_m(), b"secret")
        for bad_m in (0, -1, P, True, "5"):
            with self.subTest(bad_m=bad_m):
                with self.assertRaises(ValueError):
                    decrypt_file(bad_m, file)
        for bad_m in (0, -1, P, True, "5"):
            with self.subTest(bad_m=bad_m):
                with self.assertRaises(ValueError):
                    encrypt_file(bad_m, b"secret")

    def test_non_bytes_plaintext_raises_type_error(self):
        with self.assertRaises(TypeError):
            encrypt_file(_m(), "not bytes")

    def test_group_enters_the_file_key_derivation(self):
        # The examiner checks GROUP is in every key derivation: rebuild the key
        # by hand with info "ICS505|GROUP|vault-file" and decrypt with it.
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from treasury.config import GROUP
        m = _m(11)
        package = encrypt_file(m, b"vault")
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                   info=f"ICS505|{GROUP}|vault-file".encode()).derive(m.to_bytes(256, "big"))
        self.assertEqual(AESGCM(key).decrypt(bytes.fromhex(package["nonce"]),
                                             bytes.fromhex(package["ciphertext"]), None), b"vault")
        other = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                     info=b"ICS505|10000001-10000002-10000003|vault-file").derive(m.to_bytes(256, "big"))
        with self.assertRaises(InvalidTag):
            AESGCM(other).decrypt(bytes.fromhex(package["nonce"]),
                                  bytes.fromhex(package["ciphertext"]), None)


if __name__ == "__main__":
    unittest.main()
