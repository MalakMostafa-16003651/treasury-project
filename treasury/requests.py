"""Milestone 1 signed requests, sequence-number replay protection and the ledger.

A logged-in member signs every request with its long-term ECDSA key:

    sig = ECDSA-P256-SHA256(canonical_json(["request", GROUP, name, seq, op, body]))

The server accepts a request only if

  1. the session is logged in (identity comes from the verified handshake,
     never from a field inside the message),
  2. op/body have the agreed shape (M1 supports op="spend"),
  3. the signature verifies under the member's certified public key, and
  4. seq is strictly larger than the last accepted seq for that member.

Only then are the ledger entry and the member's new last_seq written to
state.json together, with one atomic file replacement.
"""
from copy import deepcopy
import json
import os
from pathlib import Path
import secrets
import tempfile
from threading import RLock

from . import channel, crypto_utils
from .auth_state import _hex_integer, _unique_object
from .config import GROUP, MEMBER_NAMES
from .group_params import P, valid_group_element

_REQUEST_FIELDS = {"op", "seq", "body", "sig"}
_NONCE_LIMIT = 1 << 128
_MAX_REASON_CHARS = 200
SUPPORTED_OPS = ("spend", "open_vault", "share_complaint", "close_vote")


class RequestRejected(Exception):
    """A request that must not change state. ``code`` is the agreed error code."""

    def __init__(self, code: str, reason: str = ""):
        super().__init__(reason or code)
        self.code = code
        self.reason = reason or code


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# --- Signing and verification (pure functions, no state) ---

def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    """Return {op, seq, body, sig}; the caller adds type="request" for transport."""
    if not _is_int(seq) or seq < 1:
        raise ValueError("Request sequence must be a positive integer")
    sig = crypto_utils.sign_json(private_key, request_transcript(group, name, seq, op, body))
    return {"op": op, "seq": seq, "body": body, "sig": sig}


def _request_shape_ok(request) -> bool:
    if not isinstance(request, dict):
        return False
    fields = set(request)
    if "type" in fields:
        if request["type"] != "request":
            return False
        fields.discard("type")
    return (fields == _REQUEST_FIELDS and isinstance(request["op"], str)
            and _is_int(request["seq"]) and request["seq"] >= 1
            and isinstance(request["sig"], str))


def verify_request(public_key, request: dict, last_sequence: int, *, expected_name: str) -> bool:
    """Signature and freshness only; never changes state.

    expected_name must be the authenticated Session's member name. The type
    routing field is checked for shape but is not part of the signed transcript.
    """
    if not _request_shape_ok(request) or not _is_int(last_sequence):
        return False
    transcript = request_transcript(GROUP, expected_name, request["seq"],
                                    request["op"], request["body"])
    if not crypto_utils.verify_json(public_key, transcript, request["sig"]):
        return False
    return request["seq"] > last_sequence


def validate_operation(op, body) -> None:
    """Raise RequestRejected("bad_request") unless op/body are supported."""
    if op not in SUPPORTED_OPS:
        raise RequestRejected("bad_request", f"unsupported operation {op!r}")
    if op in ("open_vault", "share_complaint"):
        # M2: body names the vault ciphertext the member consents to open, or
        # whose share it complains about (vault_opening.ciphertext_id, 64
        # lowercase hex). The server also checks it equals its own vault_id.
        vault_id = body.get("vault_id") if isinstance(body, dict) else None
        if (set(body) if isinstance(body, dict) else None) != {"vault_id"} or not (
                isinstance(vault_id, str) and len(vault_id) == 64
                and all(ch in "0123456789abcdef" for ch in vault_id)):
            raise RequestRejected("bad_request", f"{op} body must be {{vault_id: 64 hex}}")
        return
    if op == "close_vote":
        # M3: body names the vote to close (a positive integer vote number).
        number = body.get("vote_number") if isinstance(body, dict) else None
        if (set(body) if isinstance(body, dict) else None) != {"vote_number"} or not (
                _is_int(number) and number >= 1):
            raise RequestRejected("bad_request", "close_vote body must be {vote_number: int>=1}")
        return
    if not isinstance(body, dict) or set(body) != {"amount", "reason"}:
        raise RequestRejected("bad_request", "spend body must have exactly amount and reason")
    amount, reason = body["amount"], body["reason"]
    if not _is_int(amount) or amount <= 0:
        raise RequestRejected("bad_request", "amount must be a positive integer")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > _MAX_REASON_CHARS:
        raise RequestRejected("bad_request", "reason must be a nonempty short string")


# --- Persistent server state: registrations, login nonces, sequences, ledger ---

class ServerState:
    """The server's single state.json.

    Schema (all large integers are minimal lowercase hex strings):
      {"group": GROUP,
       "members": {"M1": {"X_M": "<hex>", "last_seq": 3}, ...},
       "issued_login_nonces": ["<hex>", ...],
       "used_login_nonces": ["<hex>", ...],
       "ledger": [{"name", "seq", "op", "body", "sig"}, ...]}

    Every change builds a candidate copy and replaces the file atomically, so
    a crash never leaves last_seq and the ledger disagreeing. One server
    process owns the file; the RLock serializes threads inside it.
    """

    _FIELDS = {"group", "members", "issued_login_nonces", "used_login_nonces", "ledger"}

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = RLock()
        try:
            self._state = json.loads(self.path.read_text(encoding="utf-8"),
                                     object_pairs_hook=_unique_object)
        except FileNotFoundError:
            self._state = {"group": GROUP, "members": {}, "issued_login_nonces": [],
                           "used_login_nonces": [], "ledger": []}
        except (ValueError, UnicodeError) as exc:
            raise ValueError(f"Invalid server state file {self.path}") from exc
        try:
            self._validate()
        except (KeyError, TypeError) as exc:
            raise ValueError(f"Invalid server state file {self.path}") from exc

    # -- loading checks: refuse bad state, never silently reset it --

    def _validate(self) -> None:
        state = self._state
        if not isinstance(state, dict) or set(state) != self._FIELDS:
            raise ValueError("Server state has the wrong fields")
        if state["group"] != GROUP:
            raise ValueError("Server state belongs to a different GROUP")
        if not isinstance(state["members"], dict) or not isinstance(state["ledger"], list):
            raise ValueError("Server state members/ledger have the wrong type")
        for name, member in state["members"].items():
            self._member(name)
            if not isinstance(member, dict) or set(member) != {"X_M", "last_seq"}:
                raise ValueError("Invalid member state")
            if not valid_group_element(_hex_integer(member["X_M"], P)):
                raise ValueError("Registered X_M is not a subgroup element")
            if not _is_int(member["last_seq"]) or member["last_seq"] < 0:
                raise ValueError("Invalid stored sequence")
        for key in ("issued_login_nonces", "used_login_nonces"):
            values = state[key]
            if not isinstance(values, list):
                raise ValueError("Nonce state must be a list")
            for value in values:
                _hex_integer(value, _NONCE_LIMIT)
            if len(values) != len(set(values)):
                raise ValueError("Duplicate stored nonce")
        if not set(state["used_login_nonces"]) <= set(state["issued_login_nonces"]):
            raise ValueError("Consumed nonce was never issued")
        highest = {}
        for entry in state["ledger"]:
            if not isinstance(entry, dict) or set(entry) != {"name", "seq", "op", "body", "sig"}:
                raise ValueError("Invalid ledger entry")
            self._member(entry["name"])
            if not _is_int(entry["seq"]) or entry["seq"] <= highest.get(entry["name"], 0):
                raise ValueError("Ledger sequences must increase per member")
            highest[entry["name"]] = entry["seq"]
        # Every ledger entry must belong to a registered member, and every
        # member's last_seq must equal its highest ledger seq (0 when it has no
        # ledger entry): last_seq=7 with no matching entries is invalid state.
        for name in highest:
            if name not in state["members"]:
                raise ValueError("Ledger references an unregistered member")
        for name, member in state["members"].items():
            if member["last_seq"] != highest.get(name, 0):
                raise ValueError("Ledger and stored sequence disagree")

    @staticmethod
    def _member(name) -> None:
        if not isinstance(name, str) or name not in MEMBER_NAMES:
            raise ValueError("Unknown member name")

    def _commit(self, candidate: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", dir=self.path.parent,
                    prefix=f".{self.path.name}.", suffix=".tmp", delete=False) as stream:
                temporary = Path(stream.name)
                json.dump(candidate, stream, sort_keys=True, indent=1)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            temporary = None
            self._state = candidate
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    # -- registration and login nonces (used by login.py) --

    def get_registration(self, name: str) -> int | None:
        self._member(name)
        with self._lock:
            member = self._state["members"].get(name)
            return None if member is None else int(member["X_M"], 16)

    def register(self, name: str, X_M: int) -> None:
        """First registration wins; the same value again is a harmless retry."""
        self._member(name)
        if not valid_group_element(X_M):
            raise ValueError("Invalid login public value")
        with self._lock:
            existing = self.get_registration(name)
            if existing is not None:
                if existing != X_M:
                    raise ValueError("Registration cannot be replaced")
                return
            candidate = deepcopy(self._state)
            candidate["members"][name] = {"X_M": format(X_M, "x"), "last_seq": 0}
            self._commit(candidate)

    def issue_login_nonce(self) -> int:
        """Reserve a fresh random 128-bit N that this server never issued before."""
        with self._lock:
            issued = set(self._state["issued_login_nonces"])
            while True:
                nonce = secrets.randbits(128)
                if format(nonce, "x") not in issued:
                    break
            candidate = deepcopy(self._state)
            candidate["issued_login_nonces"].append(format(nonce, "x"))
            self._commit(candidate)
            return nonce

    def consume_nonce(self, N: int) -> None:
        """Mark an issued N as used; a second use (or an unknown N) raises ValueError."""
        if not _is_int(N) or not 0 <= N < _NONCE_LIMIT:
            raise ValueError("Nonce must be a 128-bit nonnegative integer")
        encoded = format(N, "x")
        with self._lock:
            if (encoded not in self._state["issued_login_nonces"]
                    or encoded in self._state["used_login_nonces"]):
                raise ValueError("Nonce is unissued or already consumed")
            candidate = deepcopy(self._state)
            candidate["used_login_nonces"].append(encoded)
            self._commit(candidate)

    # -- sequences and ledger --

    def last_sequence(self, name: str) -> int:
        self._member(name)
        with self._lock:
            member = self._state["members"].get(name)
            return 0 if member is None else member["last_seq"]

    def ledger(self) -> list:
        with self._lock:
            return deepcopy(self._state["ledger"])

    def accept_request(self, name: str, public_key, request: dict) -> None:
        """Check everything, then save the ledger entry and last_seq together.

        Raises RequestRejected before any state changes.
        """
        self._member(name)
        if not _request_shape_ok(request):
            raise RequestRejected("bad_request", "request fields are malformed")
        validate_operation(request["op"], request["body"])
        with self._lock:
            member = self._state["members"].get(name)
            if member is None:
                raise RequestRejected("not_registered")
            last = member["last_seq"]
            transcript = request_transcript(GROUP, name, request["seq"],
                                            request["op"], request["body"])
            if not crypto_utils.verify_json(public_key, transcript, request["sig"]):
                raise RequestRejected("bad_signature", "ECDSA signature does not verify")
            if request["seq"] <= last:
                raise RequestRejected("stale_sequence",
                                      f"seq {request['seq']} is not above last {last}")
            candidate = deepcopy(self._state)
            candidate["members"][name]["last_seq"] = request["seq"]
            candidate["ledger"].append({"name": name, "seq": request["seq"], "op": request["op"],
                                        "body": deepcopy(request["body"]), "sig": request["sig"]})
            self._commit(candidate)


# --- Server-side handler, called by server.py for type="request" ---

def _log(session, message: str, *args) -> None:
    logger = getattr(session, "_logger", None)
    if logger is not None:
        logger.info(message, *args)


def handle_request_message(session, message: dict, state: ServerState) -> None:
    """Verify one request from the logged-in Session's member and reply.

    A rejected request changes nothing and the channel stays usable.
    """
    name = session.member_name
    if not session.logged_in:
        _log(session, "request from %s before login: rejected (login_required)", name)
        channel.send_message(session, {"type": "error", "code": "login_required"})
        return
    seq = message.get("seq") if isinstance(message, dict) else None
    op = message.get("op") if isinstance(message, dict) else None
    sig = message.get("sig") if isinstance(message, dict) else None
    sig_prefix = sig[:8] if isinstance(sig, str) else "-"
    previous = state.last_sequence(name)
    try:
        state.accept_request(name, session.peer_public_key, message)
    except RequestRejected as exc:
        _log(session, "request %s seq %s %s: sig=%s last_seq=%d; %s, rejected (%s)",
             name, seq, op, sig_prefix, previous, exc.reason, exc.code)
        channel.send_message(session, {"type": "error", "code": exc.code})
        return
    body = message["body"]
    _log(session, "request %s seq %d %s %d (%s): sig=%s signature OK, seq %d > %d, "
         "added to ledger (%d entries)", name, seq, op, body["amount"], body["reason"],
         sig_prefix, seq, previous, len(state.ledger()))
    channel.send_message(session, {"type": "request_result", "ok": True, "seq": seq})
