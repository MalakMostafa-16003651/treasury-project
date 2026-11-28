import socket
import struct
import unittest
from unittest.mock import Mock, patch

from treasury.framing import MAX_FRAME_BYTES, ProtocolError, recv_frame, send_frame


class FragmentedSocket:
    """A deterministic TCP byte stream whose reads can be deliberately short."""

    def __init__(self, data, chunk_size):
        self.data = data
        self.chunk_size = chunk_size

    def recv(self, count):
        count = min(count, self.chunk_size)
        result, self.data = self.data[:count], self.data[count:]
        return result


class RawFramingTests(unittest.TestCase):
    def test_binary_round_trip_preserves_non_json_bytes(self):
        payload = bytes(range(256))
        left, right = socket.socketpair()
        with left, right:
            left.settimeout(1)
            right.settimeout(1)
            send_frame(left, payload)
            self.assertEqual(recv_frame(right), payload)

    def test_send_uses_four_byte_big_endian_byte_length(self):
        sock = Mock()
        payload = b"\x00\xff" * 129
        send_frame(sock, payload)
        wire = b"".join(call.args[0] for call in sock.sendall.call_args_list)
        self.assertEqual(wire, b"\x00\x00\x01\x02" + payload)

    def test_fragmented_header_and_payload(self):
        payload = b"\x00\xff\x80raw\x00bytes"
        wire = struct.pack(">I", len(payload)) + payload
        for chunk_size in (1, 2, 3):
            with self.subTest(chunk_size=chunk_size):
                sock = FragmentedSocket(wire, chunk_size)
                self.assertEqual(recv_frame(sock), payload)
                self.assertIsNone(recv_frame(sock))

    def test_consecutive_frames_remain_separate(self):
        first, second = b"first", b"\x00\xffsecond"
        wire = (struct.pack(">I", len(first)) + first
                + struct.pack(">I", len(second)) + second)
        sock = FragmentedSocket(wire, len(wire))
        self.assertEqual(recv_frame(sock), first)
        self.assertEqual(recv_frame(sock), second)
        self.assertIsNone(recv_frame(sock))

    def test_clean_eof_before_header(self):
        self.assertIsNone(recv_frame(FragmentedSocket(b"", 1)))

    def test_partial_header_is_an_error(self):
        header = struct.pack(">I", 5)
        for length in (1, 2, 3):
            with self.subTest(header_bytes=length):
                with self.assertRaises(ProtocolError):
                    recv_frame(FragmentedSocket(header[:length], 1))

    def test_missing_or_truncated_payload_is_an_error(self):
        header = struct.pack(">I", 5)
        for partial_payload in (b"", b"a", b"abcd"):
            with self.subTest(payload=partial_payload):
                with self.assertRaises(ProtocolError):
                    recv_frame(FragmentedSocket(header + partial_payload, 2))

    def test_receive_rejects_invalid_length_before_reading_body(self):
        for length in (0, MAX_FRAME_BYTES + 1):
            with self.subTest(length=length):
                sock = Mock()
                sock.recv.side_effect = [struct.pack(">I", length),
                                         AssertionError("body must not be read")]
                with self.assertRaises(ProtocolError):
                    recv_frame(sock)
                self.assertEqual(sock.recv.call_count, 1)

    def test_send_rejects_invalid_length_without_writing(self):
        with patch("treasury.framing.MAX_FRAME_BYTES", 8):
            for payload in (b"", b"x" * 9):
                with self.subTest(length=len(payload)):
                    sock = Mock()
                    with self.assertRaises(ProtocolError):
                        send_frame(sock, payload)
                    sock.sendall.assert_not_called()

    def test_exact_maximum_payload_is_allowed(self):
        with patch("treasury.framing.MAX_FRAME_BYTES", 8):
            payload = b"x" * 8
            sock = Mock()
            send_frame(sock, payload)
            wire = b"".join(call.args[0] for call in sock.sendall.call_args_list)
            self.assertEqual(wire, struct.pack(">I", 8) + payload)
            self.assertEqual(recv_frame(FragmentedSocket(wire, 3)), payload)


if __name__ == "__main__":
    unittest.main()
