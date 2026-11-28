import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import sys
import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from treasury.channel import SecureChannel, derive_directional_keys
from treasury.config import GROUP
from treasury.framing import ProtocolError


MEMBER_TO_SERVER = bytes(range(32))
SERVER_TO_MEMBER = bytes(range(32, 64))


def public_point(scalar):
    return ec.derive_private_key(scalar, ec.SECP256R1()).public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint
    ).hex()


def reference_keys(shared_secret, group, member_name, x_hex, y_hex):
    """RFC 5869 extract/expand, independently of the project's HKDF helper."""
    transcript = json.dumps(
        ["hs", group, member_name, x_hex, y_hex],
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    info = (
        f"ICS505|{group}|channel|".encode("utf-8")
        + hashlib.sha256(transcript).digest()
    )
    prk = hmac.new(bytes(32), shared_secret, hashlib.sha256).digest()
    first = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    second = hmac.new(prk, first + info + b"\x02", hashlib.sha256).digest()
    return first, second


def encrypted_frame(key, counter, plaintext=b"payload"):
    nonce = counter.to_bytes(12, "big")
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


class DirectionalKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared_secret = bytes(range(64, 96))
        cls.x_hex = public_point(1)
        cls.y_hex = public_point(2)

    def test_matches_independent_hkdf_and_direction_order(self):
        actual = derive_directional_keys(
            self.shared_secret, "M1", self.x_hex, self.y_hex
        )
        expected = reference_keys(
            self.shared_secret, GROUP, "M1", self.x_hex, self.y_hex
        )
        self.assertEqual(actual, expected)
        self.assertEqual(tuple(map(len, actual)), (32, 32))
        self.assertNotEqual(actual[0], actual[1])

    def test_keys_bind_member_points_and_shared_secret(self):
        original = derive_directional_keys(
            self.shared_secret, "M1", self.x_hex, self.y_hex
        )
        cases = (
            (self.shared_secret, "M2", self.x_hex, self.y_hex),
            (self.shared_secret, "M1", public_point(3), self.y_hex),
            (self.shared_secret, "M1", self.x_hex, public_point(3)),
            (bytes(range(96, 128)), "M1", self.x_hex, self.y_hex),
        )
        for secret, name, x_hex, y_hex in cases:
            with self.subTest(member=name, x=x_hex[:12], y=y_hex[:12]):
                actual = derive_directional_keys(secret, name, x_hex, y_hex)
                self.assertEqual(
                    actual, reference_keys(secret, GROUP, name, x_hex, y_hex)
                )
                self.assertNotEqual(actual[0], original[0])
                self.assertNotEqual(actual[1], original[1])

    def test_keys_bind_configured_group(self):
        # Set configuration before module import, as a fresh role process does.
        # This works whether channel snapshots GROUP or reads it dynamically.
        other_group = "101-202-303"
        script = "\n".join((
            "import json",
            "from treasury import config",
            f"config.GROUP = {other_group!r}",
            "from treasury.channel import derive_directional_keys",
            f"keys = derive_directional_keys({self.shared_secret!r}, 'M1', "
            f"{self.x_hex!r}, {self.y_hex!r})",
            "print(json.dumps([key.hex() for key in keys]))",
        ))
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True, text=True, check=True, timeout=15,
        )
        actual = tuple(bytes.fromhex(value) for value in json.loads(result.stdout))
        self.assertEqual(actual, reference_keys(
            self.shared_secret, other_group, "M1", self.x_hex, self.y_hex
        ))
        self.assertNotEqual(actual, derive_directional_keys(
            self.shared_secret, "M1", self.x_hex, self.y_hex
        ))


class SecureChannelTests(unittest.TestCase):
    def receiver(self):
        return SecureChannel(SERVER_TO_MEMBER, MEMBER_TO_SERVER)

    def assert_unusable_without_counter_changes(self, channel, next_frame):
        before = channel.send_counter, channel.receive_counter
        with self.assertRaises(ProtocolError):
            channel.decrypt(next_frame)
        with self.assertRaises(ProtocolError):
            channel.encrypt(b"must not continue")
        self.assertEqual((channel.send_counter, channel.receive_counter), before)

    def test_requires_256_bit_keys_in_both_directions(self):
        for size in (0, 16, 24, 31, 33):
            for send_key, receive_key in (
                (bytes(size), SERVER_TO_MEMBER),
                (MEMBER_TO_SERVER, bytes(size)),
            ):
                with self.subTest(send_size=len(send_key), receive_size=len(receive_key)):
                    with self.assertRaises((ValueError, TypeError)):
                        SecureChannel(send_key, receive_key)

    def test_encrypt_matches_raw_aesgcm_frame(self):
        channel = SecureChannel(MEMBER_TO_SERVER, SERVER_TO_MEMBER)
        for counter, plaintext in enumerate((b"", b'\x00{"op":"spend"}\xff')):
            with self.subTest(counter=counter):
                actual = channel.encrypt(plaintext)
                self.assertEqual(actual, encrypted_frame(
                    MEMBER_TO_SERVER, counter, plaintext
                ))
                self.assertEqual(actual[:12], counter.to_bytes(12, "big"))
                self.assertEqual(len(actual), len(plaintext) + 28)
                self.assertEqual(channel.send_counter, counter + 1)
                self.assertEqual(channel.receive_counter, 0)

    def test_decrypt_accepts_external_aesgcm_frames(self):
        channel = self.receiver()
        for counter, plaintext in enumerate((b"", b"hello", bytes(range(256)))):
            with self.subTest(counter=counter):
                self.assertEqual(channel.decrypt(encrypted_frame(
                    MEMBER_TO_SERVER, counter, plaintext
                )), plaintext)
                self.assertEqual(channel.receive_counter, counter + 1)
                self.assertEqual(channel.send_counter, 0)

    def test_directions_use_independent_keys_and_counters(self):
        member = SecureChannel(MEMBER_TO_SERVER, SERVER_TO_MEMBER)
        server = self.receiver()
        request = member.encrypt(b"request")
        self.assertEqual(server.decrypt(request), b"request")
        self.assertEqual((member.send_counter, member.receive_counter), (1, 0))
        self.assertEqual((server.send_counter, server.receive_counter), (0, 1))

        response = server.encrypt(b"response")
        self.assertEqual(response[:12], bytes(12))
        self.assertEqual(member.decrypt(response), b"response")
        self.assertEqual((member.send_counter, member.receive_counter), (1, 1))
        self.assertEqual((server.send_counter, server.receive_counter), (1, 1))
        self.assertEqual(server.decrypt(member.encrypt(b"next")), b"next")
        self.assertEqual((member.send_counter, member.receive_counter), (2, 1))
        self.assertEqual((server.send_counter, server.receive_counter), (1, 2))

    def test_replay_fails_and_cannot_be_followed_by_a_valid_frame(self):
        channel = self.receiver()
        first = encrypted_frame(MEMBER_TO_SERVER, 0)
        channel.decrypt(first)
        with self.assertRaises(ProtocolError):
            channel.decrypt(first)
        self.assertEqual((channel.send_counter, channel.receive_counter), (0, 1))
        self.assert_unusable_without_counter_changes(
            channel, encrypted_frame(MEMBER_TO_SERVER, 1)
        )

    def test_skipped_counter_fails_without_resynchronizing(self):
        channel = self.receiver()
        with self.assertRaises(ProtocolError):
            channel.decrypt(encrypted_frame(MEMBER_TO_SERVER, 1))
        self.assertEqual((channel.send_counter, channel.receive_counter), (0, 0))
        self.assert_unusable_without_counter_changes(
            channel, encrypted_frame(MEMBER_TO_SERVER, 0)
        )

    def test_changed_ciphertext_or_tag_fails_closed(self):
        valid = encrypted_frame(MEMBER_TO_SERVER, 0, b"plaintext")
        for index in (12, len(valid) - 1):
            with self.subTest(changed_byte=index):
                channel = self.receiver()
                damaged = bytearray(valid)
                damaged[index] ^= 1
                with self.assertRaises(ProtocolError):
                    channel.decrypt(bytes(damaged))
                self.assertEqual((channel.send_counter, channel.receive_counter), (0, 0))
                self.assert_unusable_without_counter_changes(channel, valid)

    def test_wrong_key_fails_closed(self):
        channel = SecureChannel(MEMBER_TO_SERVER, SERVER_TO_MEMBER)
        with self.assertRaises(ProtocolError):
            channel.decrypt(encrypted_frame(MEMBER_TO_SERVER, 0))
        self.assertEqual((channel.send_counter, channel.receive_counter), (0, 0))
        self.assert_unusable_without_counter_changes(
            channel, encrypted_frame(SERVER_TO_MEMBER, 0)
        )

    def test_short_frames_fail_closed_without_advancing_counter(self):
        valid = encrypted_frame(MEMBER_TO_SERVER, 0)
        for size in (0, 1, 11, 12, 27):
            with self.subTest(size=size):
                channel = self.receiver()
                with self.assertRaises(ProtocolError):
                    channel.decrypt(bytes(size))
                self.assertEqual((channel.send_counter, channel.receive_counter), (0, 0))
                self.assert_unusable_without_counter_changes(channel, valid)

    def test_send_uses_last_nonce_once_then_refuses_exhaustion(self):
        channel = SecureChannel(MEMBER_TO_SERVER, SERVER_TO_MEMBER)
        channel.send_counter = 2**96 - 1
        frame = channel.encrypt(b"last")
        self.assertEqual(frame, encrypted_frame(MEMBER_TO_SERVER, 2**96 - 1, b"last"))
        self.assertEqual(channel.send_counter, 2**96)
        with self.assertRaises(ProtocolError):
            channel.encrypt(b"would reuse a nonce")
        self.assertEqual(channel.send_counter, 2**96)
        self.assertEqual(channel.receive_counter, 0)

    def test_exhausted_receive_counter_fails_closed(self):
        channel = self.receiver()
        channel.receive_counter = 2**96
        valid = encrypted_frame(MEMBER_TO_SERVER, 0)
        with self.assertRaises(ProtocolError):
            channel.decrypt(valid)
        self.assertEqual((channel.send_counter, channel.receive_counter), (0, 2**96))
        self.assert_unusable_without_counter_changes(channel, valid)


if __name__ == "__main__":
    unittest.main()
