"""Four-byte lengths around raw payloads, with JSON wrappers for the handshake."""
import json
import socket
import struct
from typing import Any

from .config import MAX_FRAME_BYTES


class ProtocolError(Exception):
    pass


def recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            if not chunks:
                return b""
            raise ProtocolError("Connection closed in the middle of a frame")
        chunks.extend(chunk)
    return bytes(chunks)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    """Send one payload; encrypted frames must keep their original bytes."""
    if not isinstance(payload, bytes):
        raise TypeError("Frame payload must be bytes")
    if not 0 < len(payload) <= MAX_FRAME_BYTES:
        raise ProtocolError(f"Invalid frame length: {len(payload)}")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def recv_frame(sock: socket.socket) -> bytes | None:
    """Return None only when the peer closes before the next frame starts."""
    header = recv_exact(sock, 4)
    if not header:
        return None
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ProtocolError(f"Invalid frame length: {length}")
    payload = recv_exact(sock, length)
    if not payload:
        raise ProtocolError("Connection closed before frame payload")
    return payload


def send_json(sock: socket.socket, value: Any) -> None:
    payload = json.dumps(value, separators=(",", ":")).encode("utf-8")
    send_frame(sock, payload)


def recv_json(sock: socket.socket) -> Any:
    payload = recv_frame(sock)
    if payload is None:
        return None
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("Frame does not contain valid UTF-8 JSON") from exc
