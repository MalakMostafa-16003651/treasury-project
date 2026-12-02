"""Persistent registration/nonce state for explicit ``--auth-only`` demos.

This is not the signed-request ledger. One AuthOnlyState instance in one
server process owns its file; the RLock does not coordinate other processes.
"""
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
from threading import RLock

from .config import GROUP, MEMBER_NAMES
from .group_params import P, valid_group_element


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate state field")
        result[key] = value
    return result


def _hex_integer(value, limit):
    if (not isinstance(value, str) or len(value) > len(format(limit - 1, "x"))
            or re.fullmatch(r"0|[1-9a-f][0-9a-f]*", value) is None):
        raise ValueError("State numbers must be minimal lowercase hex")
    number = int(value, 16)
    if number >= limit:
        raise ValueError("State number is out of range")
    return number


class AuthOnlyState:
    """Atomic auth-only storage; accepted request sequences are always zero."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = RLock()
        try:
            self._state = json.loads(self.path.read_text(encoding="utf-8"),
                                     object_pairs_hook=_unique_object)
        except FileNotFoundError:
            self._state = {"group": GROUP, "members": {},
                           "issued_login_nonces": [], "used_login_nonces": []}
        except (ValueError, UnicodeError) as exc:
            raise ValueError("Invalid auth-only state file") from exc
        self._validate()

    def _validate(self):
        state = self._state
        if (not isinstance(state, dict) or set(state) != {
                "group", "members", "issued_login_nonces", "used_login_nonces"}
                or state["group"] != GROUP or not isinstance(state["members"], dict)):
            raise ValueError("Invalid auth-only state schema or GROUP")
        for name, member in state["members"].items():
            self._member(name)
            if not isinstance(member, dict) or set(member) != {"X_M"}:
                raise ValueError("Invalid member state")
            if not valid_group_element(_hex_integer(member["X_M"], P)):
                raise ValueError("Invalid registered subgroup element")
        for key in ("issued_login_nonces", "used_login_nonces"):
            values = state[key]
            if not isinstance(values, list):
                raise ValueError("Nonce state must be a list")
            for value in values:
                _hex_integer(value, 1 << 128)
            if len(values) != len(set(values)):
                raise ValueError("Duplicate state nonce")
        if not set(state["used_login_nonces"]) <= set(state["issued_login_nonces"]):
            raise ValueError("Consumed nonce was never issued")

    @staticmethod
    def _member(name):
        if not isinstance(name, str) or name not in MEMBER_NAMES:
            raise ValueError("Unknown member name")

    def _commit(self, next_state):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", dir=self.path.parent,
                    prefix=f".{self.path.name}.", suffix=".tmp", delete=False) as stream:
                temporary = Path(stream.name)
                json.dump(next_state, stream, sort_keys=True, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            self._state = next_state
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def get_registration(self, name: str) -> int | None:
        self._member(name)
        with self._lock:
            member = self._state["members"].get(name)
            return None if member is None else int(member["X_M"], 16)

    def register(self, name: str, X_M: int) -> None:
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
            candidate["members"][name] = {"X_M": format(X_M, "x")}
            self._commit(candidate)

    def last_sequence(self, name: str) -> int:
        self._member(name)
        return 0

    def issue_login_nonce(self) -> int:
        with self._lock:
            while True:
                nonce = secrets.randbits(128)
                encoded = format(nonce, "x")
                if encoded not in self._state["issued_login_nonces"]:
                    break
            candidate = deepcopy(self._state)
            candidate["issued_login_nonces"].append(encoded)
            self._commit(candidate)
            return nonce

    def consume_nonce(self, N: int) -> None:
        if isinstance(N, bool) or not isinstance(N, int) or not 0 <= N < 1 << 128:
            raise ValueError("Nonce must be a 128-bit nonnegative integer")
        encoded = format(N, "x")
        with self._lock:
            if (encoded not in self._state["issued_login_nonces"]
                    or encoded in self._state["used_login_nonces"]):
                raise ValueError("Nonce is unissued or already consumed")
            candidate = deepcopy(self._state)
            candidate["used_login_nonces"].append(encoded)
            self._commit(candidate)
