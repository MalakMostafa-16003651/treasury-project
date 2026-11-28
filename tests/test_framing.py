import socket
import unittest
from contextlib import contextmanager

from treasury.framing import ProtocolError, recv_json, send_frame, send_json


@contextmanager
def socket_pair():
    left, right = socket.socketpair()
    try:
        left.settimeout(1)
        right.settimeout(1)
        yield left, right
    finally:
        left.close()
        right.close()


class FramingTests(unittest.TestCase):
    def test_round_trip(self):
        with socket_pair() as (left, right):
            payload = {"type": "hello", "n": 5}
            send_json(left, payload)
            self.assertEqual(recv_json(right), payload)

    def test_json_rejects_invalid_utf8_and_malformed_json(self):
        for payload in (b"\xff", b'{"unfinished":'):
            with self.subTest(payload=payload):
                with socket_pair() as (left, right):
                    send_frame(left, payload)
                    with self.assertRaises(ProtocolError):
                        recv_json(right)

    def test_json_returns_none_for_clean_eof(self):
        with socket_pair() as (left, right):
            left.shutdown(socket.SHUT_WR)
            self.assertIsNone(recv_json(right))


if __name__ == "__main__":
    unittest.main()
