"""Milestone 1 signed requests, server state and replay protection."""
import json
import os
import secrets
import threading
from pathlib import Path
from typing import Optional

from . import crypto_utils
from .config import GROUP

_SUPPORTED_OPS = frozenset({"spend"})
_REQUEST_FIELDS = frozenset({"op", "seq", "body", "sig"})
_NONCE_LIMIT = 1 << 128


class RequestRejected(Exception):
    """Carries the agreed application error code for a rejected request/auth step."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    """ECDSA-sign canonical_json(request_transcript(...)). Caller adds type:"request"."""
    transcript = request_transcript(group, name, seq, op, body)
    return {"op": op, "seq": seq, "body": body,
            "sig": crypto_utils.sign_json(private_key, transcript)}


def _is_positive_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def verify_request(public_key, request: dict, last_sequence: int, *, expected_name: str) -> bool:
    """Verify signature and that seq > last_sequence. Never changes state."""
    if not isinstance(request, dict):
        return False
    keys = set(request) - {"type"}
    if keys != _REQUEST_FIELDS or request.get("type", "request") != "request":
        return False
    op, seq, body, sig = request["op"], request["seq"], request["body"], request["sig"]
    if not isinstance(op, str) or not isinstance(body, dict) or not isinstance(sig, str):
        return False
    if not _is_positive_int(seq) or not isinstance(last_sequence, int) or seq <= last_sequence:
        return False
    transcript = request_transcript(GROUP, expected_name, seq, op, body)
    return crypto_utils.verify_json(public_key, transcript, sig)


def _validate_body(op: str, body) -> bool:
    if op not in _SUPPORTED_OPS or not isinstance(body, dict) or set(body) != {"amount", "reason"}:
        return False
    amount, reason = body["amount"], body["reason"]
    if not _is_positive_int(amount):
        return False
    return isinstance(reason, str) and bool(reason)


def _int_to_hex(value: int) -> str:
    return format(value, "x")


def _hex_to_int(value: str) -> int:
    return int(value, 16)


class ServerState:
    """Durable server state: registrations, login nonces and the ledger.

    Stored as JSON with large integers as lowercase hex strings, written via
    a temp file and atomic replace so last_seq and the ledger entry for one
    request can never diverge. Each public method is atomic under self._lock;
    this is required once sessions can be served concurrently, and harmless
    while they are served one at a time.
    """

    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._state = self._load()

    def _load(self) -> dict:
        if not self.path.exists():
            return {"group": GROUP, "members": {}, "issued_login_nonces": [],
                    "used_login_nonces": [], "ledger": []}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Corrupt server state at {self.path}") from exc
        if (not isinstance(raw, dict) or raw.get("group") != GROUP
                or not isinstance(raw.get("members"), dict)
                or not isinstance(raw.get("issued_login_nonces"), list)
                or not isinstance(raw.get("used_login_nonces"), list)
                or not isinstance(raw.get("ledger"), list)):
            raise RuntimeError(f"Invalid or mismatched-group server state at {self.path}")
        return raw

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_name(self.path.name + ".tmp")
        tmp_path.write_text(json.dumps(self._state, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp_path, self.path)

    def get_registration(self, name: str) -> Optional[int]:
        with self._lock:
            member = self._state["members"].get(name)
            return _hex_to_int(member["X_M"]) if member else None

    def register(self, name: str, X_M: int) -> None:
        """Persist the first X_M for `name`. A later different value is refused."""
        with self._lock:
            member = self._state["members"].get(name)
            if member is not None:
                if _hex_to_int(member["X_M"]) != X_M:
                    raise ValueError(f"{name} is already registered with a different X_M")
                return
            self._state["members"][name] = {"X_M": _int_to_hex(X_M), "last_seq": 0}
            self._save()

    def last_sequence(self, name: str) -> int:
        with self._lock:
            member = self._state["members"].get(name)
            return member["last_seq"] if member else 0

    def issue_login_nonce(self) -> int:
        """Atomically reserve a fresh N, never issued before, for this state."""
        with self._lock:
            while True:
                N = secrets.randbelow(_NONCE_LIMIT)
                hex_N = _int_to_hex(N)
                if hex_N not in self._state["issued_login_nonces"]:
                    break
            self._state["issued_login_nonces"].append(hex_N)
            self._save()
            return N

    def consume_nonce(self, N: int) -> None:
        """Mark an issued N as used. Refuses an unknown or already-used N."""
        with self._lock:
            hex_N = _int_to_hex(N)
            if hex_N not in self._state["issued_login_nonces"]:
                raise ValueError("Login nonce was never issued by this server")
            if hex_N in self._state["used_login_nonces"]:
                raise ValueError("Login nonce has already been consumed")
            self._state["used_login_nonces"].append(hex_N)
            self._save()

    def accept_request(self, name: str, public_key, request: dict) -> None:
        """Validate and, only if fully valid, atomically commit one request.

        Raises RequestRejected(code) for any problem; no state changes happen
        before every check (signature, sequence, op, body) has passed.
        """
        with self._lock:
            member = self._state["members"].get(name)
            if member is None:
                raise RequestRejected("not_registered")
            if not isinstance(request, dict):
                raise RequestRejected("bad_request")
            keys = set(request) - {"type"}
            if keys != _REQUEST_FIELDS or request.get("type", "request") != "request":
                raise RequestRejected("bad_request")
            op, seq, body, sig = request["op"], request["seq"], request["body"], request["sig"]
            if not isinstance(op, str) or not isinstance(sig, str) or not _is_positive_int(seq):
                raise RequestRejected("bad_request")
            if not _validate_body(op, body):
                raise RequestRejected("bad_request")
            last_seq = member["last_seq"]
            if seq <= last_seq:
                raise RequestRejected("stale_sequence")
            transcript = request_transcript(GROUP, name, seq, op, body)
            if not crypto_utils.verify_json(public_key, transcript, sig):
                raise RequestRejected("bad_signature")
            member["last_seq"] = seq
            self._state["ledger"].append(
                {"name": name, "seq": seq, "op": op, "body": body, "sig": sig})
            self._save()


def handle_request_message(session, message: dict, state: ServerState) -> None:
    """Handle one type="request" application message and send its reply."""
    from . import channel

    if not session.logged_in:
        channel.send_message(session, {"type": "error", "code": "login_required"})
        return
    try:
        state.accept_request(session.member_name, session.peer_public_key, message)
    except RequestRejected as exc:
        channel.send_message(session, {"type": "error", "code": exc.code})
        return
    seq = message.get("seq") if isinstance(message, dict) else None
    channel.send_message(session, {"type": "request_result", "ok": True, "seq": seq})
