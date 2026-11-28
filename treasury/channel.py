"""M1 signed ephemeral ECDH and counter-based AES-GCM transport.

Certificate and signing helpers belong to the identity module. They are loaded
when a handshake starts, so framing/key-derivation/encryption remain testable
before that teammate's work is integrated.
"""
from dataclasses import dataclass, field
from importlib import import_module
import json
import logging
import re
import socket

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import certificates
from .config import GROUP, MAX_FRAME_BYTES, MEMBER_NAMES
from .encoding import canonical_json, sha256
from .framing import ProtocolError, recv_frame, recv_json, send_frame, send_json
from .logging_utils import get_logger

_COUNTER_LIMIT = 1 << 96
_OVERHEAD = 12 + 16  # nonce plus the authentication tag returned by AESGCM
_TRANSPORT_MODES = {None, "unsigned-handshake", "no-encryption"}


def _identity_helpers():
    try:
        return import_module(".crypto_utils", __package__)
    except ModuleNotFoundError as exc:
        if exc.name != f"{__package__}.crypto_utils":
            raise
        raise RuntimeError(
            "Lama's treasury.crypto_utils helpers must be integrated before handshaking"
        ) from exc


def _identity_call(name, *args):
    helpers = _identity_helpers()
    function = getattr(helpers, name, None)
    if not callable(function):
        raise RuntimeError(f"Lama's crypto_utils.{name} helper is not implemented")
    try:
        return function(*args)
    except NotImplementedError as exc:
        raise RuntimeError(f"Lama's crypto_utils.{name} helper is not implemented") from exc

def generate_p256_keypair():
    """Use the team's shared generator; each call must create a fresh pair."""
    return _identity_call("generate_p256_keypair")


def build_handshake_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    """Return the exact transcript list specified in the project handout."""
    return ["hs", GROUP, member_name, X_hex, Y_hex]


def derive_directional_keys(shared_secret: bytes, member_name: str,
                             X_hex: str, Y_hex: str) -> tuple[bytes, bytes]:
    """Return keys in member->server, server->member order on BOTH peers."""
    if not isinstance(shared_secret, bytes) or not shared_secret:
        raise ValueError("Shared secret must be nonempty bytes")
    transcript = canonical_json(build_handshake_transcript(member_name, X_hex, Y_hex))
    info = f"ICS505|{GROUP}|channel|".encode("utf-8") + sha256(transcript)
    material = HKDF(algorithm=hashes.SHA256(), length=64, salt=None,
                    info=info).derive(shared_secret)
    return material[:32], material[32:]


class SecureChannel:
    """Encrypt raw payloads; the TCP length prefix is added separately.

    Required frame: 12-byte nonce || ciphertext+tag. Nonce counter is a
    96-bit big-endian integer starting at zero. Reject skipped/replayed frames.
    """
    def __init__(self, send_key: bytes, receive_key: bytes):
        if any(not isinstance(key, bytes) or len(key) != 32
               for key in (send_key, receive_key)):
            raise ValueError("AES-256 channel keys must each contain 32 bytes")
        self.send_key = send_key
        self.receive_key = receive_key
        self.send_counter = 0
        self.receive_counter = 0
        self._send_cipher = AESGCM(send_key)
        self._receive_cipher = AESGCM(receive_key)
        self._closed = False

    def close(self) -> None:
        """Discard key references; Python does not guarantee memory zeroization."""
        self._closed = True
        self.send_key = self.receive_key = b""
        self._send_cipher = self._receive_cipher = None

    def _require_open(self) -> None:
        if self._closed:
            raise ProtocolError("Channel is closed")

    def _reject(self, reason: str):
        self.close()
        raise ProtocolError(reason)

    def encrypt(self, plaintext: bytes) -> bytes:
        self._require_open()
        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be bytes")
        if len(plaintext) + _OVERHEAD > MAX_FRAME_BYTES:
            raise ValueError("Encrypted payload would exceed the frame limit")
        if not 0 <= self.send_counter < _COUNTER_LIMIT:
            self._reject("Send counter exhausted")
        nonce = self.send_counter.to_bytes(12, "big")
        ciphertext_and_tag = self._send_cipher.encrypt(nonce, plaintext, None)
        self.send_counter += 1
        return nonce + ciphertext_and_tag

    def decrypt(self, frame: bytes) -> bytes:
        self._require_open()
        if not isinstance(frame, bytes):
            raise TypeError("Encrypted frame must be bytes")
        if not _OVERHEAD <= len(frame) <= MAX_FRAME_BYTES:
            self._reject("Invalid encrypted frame length")
        if not 0 <= self.receive_counter < _COUNTER_LIMIT:
            self._reject("Receive counter exhausted")
        nonce = frame[:12]
        if nonce != self.receive_counter.to_bytes(12, "big"):
            self._reject(f"Unexpected encrypted frame counter: expected {self.receive_counter}, "
                         f"received {int.from_bytes(nonce, 'big')}")
        try:
            plaintext = self._receive_cipher.decrypt(nonce, frame[12:], None)
        except InvalidTag as exc:
            self.close()
            raise ProtocolError(f"Encrypted frame authentication failed at counter "
                                f"{self.receive_counter}") from exc
        self.receive_counter += 1
        return plaintext


@dataclass
class Session:
    """One connection owner calls send/receive sequentially for this session."""
    sock: socket.socket = field(repr=False)
    member_name: str
    peer_name: str
    peer_public_key: ec.EllipticCurvePublicKey = field(repr=False)
    channel: SecureChannel = field(repr=False)
    weak_mode: str | None = None
    logged_in: bool = False
    pending_login: dict | None = field(default=None, repr=False)
    closed: bool = False
    _logger: logging.Logger | None = field(default=None, repr=False)

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self.logged_in = False
            self.pending_login = None
            self.channel.close()
            _close_socket(self.sock)


def _close_socket(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def _p256_public(key):
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ProtocolError("Expected a P-256 public key")
    return key


def _certificate_key(certificate, founder_public_key, expected_name):
    if not isinstance(certificate, dict):
        raise ProtocolError("Certificate must be a JSON object")
    try:
        accepted = certificates.verify_certificate(certificate, founder_public_key, expected_name)
    except NotImplementedError as exc:
        raise RuntimeError("Lama's certificate verification must be implemented before handshaking") from exc
    if accepted is not True:
        raise ProtocolError("Certificate verification failed")
    try:
        return _p256_public(_identity_call("load_public_key", certificate["public_key"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise ProtocolError("Invalid certified public key") from exc


def _local_identity(name, signing_key, certificate, founder_public_key):
    if (not isinstance(signing_key, ec.EllipticCurvePrivateKey)
            or not isinstance(signing_key.curve, ec.SECP256R1)):
        raise ProtocolError("Expected a P-256 signing key")
    _p256_public(founder_public_key)
    certified_key = _certificate_key(certificate, founder_public_key, name)
    if certified_key.public_numbers() != signing_key.public_key().public_numbers():
        raise ProtocolError("Local signing key does not match its certificate")


def _ephemeral_key(signing_key):
    private_key, public_key = generate_p256_keypair()
    if (not isinstance(private_key, ec.EllipticCurvePrivateKey)
            or not isinstance(private_key.curve, ec.SECP256R1)):
        raise ProtocolError("Ephemeral private key must use P-256")
    _p256_public(public_key)
    if public_key.public_numbers() != private_key.public_key().public_numbers():
        raise ProtocolError("Ephemeral key pair does not match")
    if public_key.public_numbers() == signing_key.public_key().public_numbers():
        raise ProtocolError("Ephemeral key must be separate from the signing key")
    encoded = public_key.public_bytes(serialization.Encoding.X962,
                                      serialization.PublicFormat.UncompressedPoint).hex()
    return private_key, encoded


def _parse_point(encoded):
    if (not isinstance(encoded, str) or len(encoded) != 130
            or not encoded.startswith("04") or not re.fullmatch(r"[0-9a-f]+", encoded)):
        raise ProtocolError("Expected a lowercase uncompressed P-256 point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(encoded))
    except ValueError as exc:
        raise ProtocolError("Invalid P-256 point") from exc


def _handshake_message(sock, required_fields):
    value = recv_json(sock)
    if not isinstance(value, dict) or set(value) != required_fields:
        raise ProtocolError("Missing or unexpected handshake fields")
    return value


def _verify_signature(key, transcript, signature):
    if (not isinstance(signature, str) or not signature or len(signature) % 2
            or not re.fullmatch(r"[0-9a-f]+", signature)):
        raise ProtocolError("Malformed handshake signature")
    if _identity_call("verify_json", key, transcript, signature) is not True:
        raise ProtocolError("Handshake signature verification failed")


def _mode(weak):
    if weak not in _TRANSPORT_MODES:
        raise ValueError("Channel supports only unsigned-handshake and no-encryption weak modes")


def member_handshake(sock, member_name, signing_key, certificate,
                     founder_public_key, *, weak=None) -> Session:
    """Verify the server before returning a persistent member-side session."""
    log = get_logger(member_name)
    try:
        _mode(weak)
        if member_name not in MEMBER_NAMES:
            raise ProtocolError("Unknown local member name")
        _local_identity(member_name, signing_key, certificate, founder_public_key)
        ephemeral_key, X = _ephemeral_key(signing_key)
        send_json(sock, {"cert": certificate, "X": X})
        log.info("sent handshake X=%s", X[:8])
        fields = {"cert", "Y"} if weak == "unsigned-handshake" else {"cert", "Y", "sig"}
        reply = _handshake_message(sock, fields)
        peer_key = _certificate_key(reply["cert"], founder_public_key, "server")
        Y = reply["Y"]
        server_point = _parse_point(Y)
        if weak != "unsigned-handshake":
            _verify_signature(peer_key, ["hs-server", GROUP, member_name, X, Y], reply["sig"])
            final = {"sig": _identity_call("sign_json", signing_key,
                                           ["hs-member", GROUP, member_name, X, Y])}
        else:
            final = {}
        send_json(sock, final)
        keys = derive_directional_keys(ephemeral_key.exchange(ec.ECDH(), server_point),
                                       member_name, X, Y)
        log.info("handshake accepted: GROUP=%s, server certificate OK, signature=%s, Y=%s, mode=%s",
                 GROUP, "skipped" if weak == "unsigned-handshake" else "OK", Y[:8], weak or "secure")
        return Session(sock, member_name, "server", peer_key, SecureChannel(*keys),
                       weak_mode=weak, _logger=log)
    except Exception as exc:
        log.warning("handshake rejected: %s; closing connection", exc)
        _close_socket(sock)
        raise


def server_handshake(sock, signing_key, certificate, founder_public_key,
                     *, expected_member=None, weak=None) -> Session:
    """Authenticate a roster member, optionally pinned to one expected name."""
    log = get_logger("server")
    try:
        _mode(weak)
        if expected_member is not None and expected_member not in MEMBER_NAMES:
            raise ProtocolError("Expected member is not in the local roster")
        _local_identity("server", signing_key, certificate, founder_public_key)
        hello = _handshake_message(sock, {"cert", "X"})
        candidate = hello["cert"]
        name = candidate.get("name") if isinstance(candidate, dict) else None
        if name not in MEMBER_NAMES or (expected_member is not None and name != expected_member):
            raise ProtocolError("Unexpected member identity")
        peer_key = _certificate_key(candidate, founder_public_key, name)
        X = hello["X"]
        member_point = _parse_point(X)
        ephemeral_key, Y = _ephemeral_key(signing_key)
        reply = {"cert": certificate, "Y": Y}
        if weak != "unsigned-handshake":
            reply["sig"] = _identity_call("sign_json", signing_key,
                                          ["hs-server", GROUP, name, X, Y])
        send_json(sock, reply)
        log.info("sent handshake to %s: certificate OK, X=%s, Y=%s", name, X[:8], Y[:8])
        fields = set() if weak == "unsigned-handshake" else {"sig"}
        final = _handshake_message(sock, fields)
        if weak != "unsigned-handshake":
            _verify_signature(peer_key, ["hs-member", GROUP, name, X, Y], final["sig"])
        keys = derive_directional_keys(ephemeral_key.exchange(ec.ECDH(), member_point), name, X, Y)
        log.info("handshake accepted from %s: GROUP=%s, signature=%s, mode=%s",
                 name, GROUP, "skipped" if weak == "unsigned-handshake" else "OK", weak or "secure")
        return Session(sock, name, name, peer_key, SecureChannel(keys[1], keys[0]),
                       weak_mode=weak, _logger=log)
    except Exception as exc:
        log.warning("handshake rejected: %s; closing connection", exc)
        _close_socket(sock)
        raise


def send_message(session: Session, message: dict) -> None:
    """Send one application object on the established connection."""
    if session.closed:
        raise ProtocolError("Session is closed")
    try:
        if not isinstance(message, dict):
            raise TypeError("Application message must be a dictionary")
        payload = canonical_json(message)
        counter = None
        if session.weak_mode != "no-encryption":
            payload = session.channel.encrypt(payload)
            counter = int.from_bytes(payload[:12], "big")
        send_frame(session.sock, payload)
        if session._logger:
            session._logger.info("sent application frame type=%s, counter=%s, mode=%s",
                                 message.get("type", "unknown"), counter, session.weak_mode or "secure")
    except Exception as exc:
        if session._logger:
            session._logger.warning("application send failed: %s; closing connection", exc)
        session.close()
        raise


def receive_message(session: Session) -> dict | None:
    """Read one application object; None is a cleanly closed connection."""
    if session.closed:
        raise ProtocolError("Session is closed")
    try:
        payload = recv_frame(session.sock)
        if payload is None:
            session.close()
            return None
        counter = None
        if session.weak_mode != "no-encryption":
            counter = int.from_bytes(payload[:12], "big")
            payload = session.channel.decrypt(payload)
        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError("Application frame is not valid UTF-8 JSON") from exc
        if not isinstance(message, dict):
            raise ProtocolError("Application message must be a JSON object")
        if session._logger:
            session._logger.info("received application frame type=%s, counter=%s, mode=%s",
                                 message.get("type", "unknown"), counter, session.weak_mode or "secure")
        return message
    except Exception as exc:
        if session._logger:
            session._logger.warning("application receive rejected: %s; closing connection", exc)
        session.close()
        raise
