"""Milestone 1 proof-of-knowledge login: interactive and non-interactive Schnorr
proofs over the RFC 3526 group-14 subgroup of order q (see group_params.py),
plus the server-side auth message handlers that drive them over a Session.

p, q, g are passed in for the pure math helpers, so the same code works for
the examiner's alternate group sizes. The handlers below are the concrete
system instance and use the fixed group_params constants directly, the same
way channel.py uses the fixed GROUP constant. All secret randomness comes
from ``secrets``, never ``random``.
"""
import re
import secrets

from . import channel
from .encoding import H
from .group_params import G, P, Q, valid_group_element

_CHALLENGE_BITS = 128
_CHALLENGE_LIMIT = 1 << _CHALLENGE_BITS
_HEX_RE = re.compile(r"[0-9a-f]+")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_group_element(u: int, p: int, q: int) -> bool:
    return _is_int(u) and 1 < u < p and pow(u, q, p) == 1


def _valid_scalar(value: int, limit: int) -> bool:
    return _is_int(value) and 0 <= value < limit


def _fresh_exponent(q: int) -> int:
    """A uniform secret exponent in [1, q-1]; never zero, so g**x is never 1."""
    return secrets.randbelow(q - 1) + 1


def register_login_secret(name: str, p: int, q: int, g: int) -> tuple[int, int]:
    """Choose a fresh login secret x_M in Z_q and return (x_M, X_M=g**x_M mod p).

    Separate from the member's ECDSA signing key; kept only in the member's
    own login.json.
    """
    x_M = _fresh_exponent(q)
    X_M = pow(g, x_M, p)
    return x_M, X_M


def make_interactive_commitment(p: int, q: int, g: int) -> tuple[int, int]:
    """Pick a fresh per-attempt k and return (k, R=g**k mod p). Never send k."""
    k = _fresh_exponent(q)
    R = pow(g, k, p)
    return k, R


def make_interactive_response(x_M: int, k: int, challenge: int, q: int) -> int:
    """z = k + challenge * x_M mod q, using the same k committed to in R."""
    return (k + challenge * x_M) % q


def verify_interactive_login(R: int, z: int, e: int, X_M: int, p: int, q: int, g: int) -> bool:
    """Accept iff R, X_M are valid group elements, z/e are in range, and
    g**z == R * X_M**e mod p."""
    if not (_valid_group_element(R, p, q) and _valid_group_element(X_M, p, q)):
        return False
    if not (_valid_scalar(z, q) and _valid_scalar(e, _CHALLENGE_LIMIT)):
        return False
    return pow(g, z, p) == (R * pow(X_M, e, p)) % p


def make_noninteractive_response(name: str, x_M: int, X_M: int, N: int,
                                 p: int, q: int, g: int) -> tuple[int, int]:
    """Fiat-Shamir the interactive proof: fresh k, R=g**k, e=H(name,X_M,R,N), z=k+e*x_M."""
    k, R = make_interactive_commitment(p, q, g)
    e = H("login", name, X_M, R, N, q=q)
    z = make_interactive_response(x_M, k, e, q)
    return R, z


def verify_noninteractive_login(name: str, R: int, z: int, X_M: int, N: int,
                                p: int, q: int, g: int) -> bool:
    """Recompute e from the server-issued N and verify the same equation as above.

    The caller is responsible for ensuring N was actually issued by the
    server and has not already been consumed (see requests.ServerState).
    """
    if not (_valid_group_element(R, p, q) and _valid_group_element(X_M, p, q)):
        return False
    if not (_valid_scalar(z, q) and _valid_scalar(N, _CHALLENGE_LIMIT)):
        return False
    e = H("login", name, X_M, R, N, q=q)
    return pow(g, z, p) == (R * pow(X_M, e, p)) % p


# --- Server-side wiring: auth_status, registration and login over a Session ---

def _decode_hex_int(value: object) -> int | None:
    """Minimal lowercase hex, no 0x/padding; zero is exactly "0". None if malformed."""
    if not isinstance(value, str) or not value or not _HEX_RE.fullmatch(value):
        return None
    if value != "0" and value.startswith("0"):
        return None
    return int(value, 16)


def _log_auth(session, message: str, *args) -> None:
    """Record public protocol values when the real Session provides a logger."""
    logger = getattr(session, "_logger", None)
    if logger is not None:
        logger.info(message, *args)


def _prefix(value: int) -> str:
    return format(value, "x")[:8]


def _log_proof(session, mode: str, R: int, e: int, z: int,
               accepted: bool, N: int | None = None) -> None:
    nonce = "" if N is None else f" N={_prefix(N)}"
    _log_auth(session,
              "login %s %s: R=%s e=%s z=%s%s; g^z = R*X^e: %s; decision=%s",
              session.member_name, mode, _prefix(R), _prefix(e), _prefix(z), nonce,
              "OK" if accepted else "FAILED", "accepted" if accepted else "rejected")


def _send_error(session, code: str) -> None:
    _log_auth(session, "auth %s: rejected (%s)", session.member_name, code)
    channel.send_message(session, {"type": "error", "code": code})


def _reject_and_close(session, code: str) -> None:
    """Registration-replacement and failed-login-proof errors close the connection."""
    try:
        _send_error(session, code)
    finally:
        session.close()


def start_auth(session, state) -> None:
    """Send auth_status right after a successful handshake."""
    registered = state.get_registration(session.member_name) is not None
    _log_auth(session, "auth %s: registered=%s", session.member_name, registered)
    channel.send_message(session, {"type": "auth_status", "registered": registered})


def _handle_register(session, message: dict, state) -> None:
    name = session.member_name
    if session.pending_login is not None or set(message) != {"type", "X_M"}:
        _send_error(session, "unexpected_message")
        return
    X_M = _decode_hex_int(message.get("X_M"))
    if X_M is None or not valid_group_element(X_M):
        _send_error(session, "bad_request")
        return
    try:
        state.register(name, X_M)
    except ValueError:
        _reject_and_close(session, "already_registered")
        return
    _log_auth(session, "registration %s: X_M=%s accepted", name, _prefix(X_M))
    channel.send_message(session, {"type": "register_result", "ok": True})


def _handle_login_start(session, message: dict, state) -> None:
    name = session.member_name
    if session.pending_login is not None:
        _send_error(session, "unexpected_message")
        return
    if state.get_registration(name) is None:
        _send_error(session, "not_registered")
        return
    mode = message.get("mode")
    if mode == "interactive" and set(message) == {"type", "mode", "R"}:
        R = _decode_hex_int(message.get("R"))
        if R is None or not valid_group_element(R):
            _send_error(session, "bad_request")
            return
        e = secrets.randbelow(_CHALLENGE_LIMIT)
        session.pending_login = {"mode": "interactive", "R": R, "e": e}
        _log_auth(session, "login %s interactive: R=%s e=%s challenge issued",
                  name, _prefix(R), _prefix(e))
        channel.send_message(session, {"type": "login_challenge", "e": format(e, "x")})
        return
    if mode == "noninteractive" and set(message) == {"type", "mode"}:
        N = state.issue_login_nonce()
        session.pending_login = {"mode": "noninteractive", "N": N}
        _log_auth(session, "login %s noninteractive: N=%s nonce issued", name, _prefix(N))
        channel.send_message(session, {"type": "login_nonce", "N": format(N, "x")})
        return
    _send_error(session, "bad_request")


def _handle_login_response(session, message: dict, state) -> None:
    name = session.member_name
    pending = session.pending_login
    # Consumed on the first response, even a failed one; a second response
    # (or one with no pending login at all) finds nothing to answer.
    session.pending_login = None
    if pending is None:
        _send_error(session, "unexpected_message")
        return
    if pending["mode"] == "noninteractive":
        # Reserve-to-consumed is the ServerState's atomic operation. Do it
        # before parsing or verifying the first response, including bad proofs.
        N = pending["N"]
        try:
            state.consume_nonce(N)
        except ValueError:
            _reject_and_close(session, "invalid_login")
            return
        _log_auth(session, "login %s noninteractive: N=%s nonce consumed", name, _prefix(N))
    X_M = state.get_registration(name)
    if X_M is None:
        _reject_and_close(session, "not_registered")
        return

    if pending["mode"] == "interactive":
        if set(message) != {"type", "z"}:
            _reject_and_close(session, "bad_request")
            return
        z = _decode_hex_int(message.get("z"))
        if z is None:
            _reject_and_close(session, "bad_request")
            return
        accepted = verify_interactive_login(pending["R"], z, pending["e"], X_M, P, Q, G)
        _log_proof(session, "interactive", pending["R"], pending["e"], z, accepted)
        if not accepted:
            _reject_and_close(session, "invalid_login")
            return
    else:
        if set(message) != {"type", "R", "z"}:
            _reject_and_close(session, "bad_request")
            return
        R = _decode_hex_int(message.get("R"))
        z = _decode_hex_int(message.get("z"))
        if R is None or z is None:
            _reject_and_close(session, "bad_request")
            return
        N = pending["N"]
        e = H("login", name, X_M, R, N, q=Q)
        accepted = verify_noninteractive_login(name, R, z, X_M, N, P, Q, G)
        _log_proof(session, "noninteractive", R, e, z, accepted, N)
        if not accepted:
            _reject_and_close(session, "invalid_login")
            return

    session.logged_in = True
    channel.send_message(session, {"type": "login_result", "ok": True,
                                   "last_seq": state.last_sequence(name)})


_AUTH_HANDLERS = {
    "register": _handle_register,
    "login_start": _handle_login_start,
    "login_response": _handle_login_response,
}


def handle_auth_message(session, message: dict, state) -> None:
    """Dispatch one register/login_start/login_response message and reply.

    No register, login_start or login_response is accepted once logged_in.
    """
    if session.logged_in or not isinstance(message, dict):
        _send_error(session, "unexpected_message")
        return
    message_type = message.get("type")
    if not isinstance(message_type, str):
        _send_error(session, "unexpected_message")
        return
    handler = _AUTH_HANDLERS.get(message_type)
    if handler is None:
        _send_error(session, "unexpected_message")
        return
    handler(session, message, state)
