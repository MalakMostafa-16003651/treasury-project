"""Milestone 1 proof-of-knowledge login: interactive and non-interactive Schnorr
proofs over the RFC 3526 group-14 subgroup of order q (see group_params.py).

p, q, g are always passed in rather than imported, so the same code works for
the examiner's alternate group sizes. All secret randomness comes from
``secrets``, never ``random``.
"""
import secrets

from .encoding import H

_CHALLENGE_BITS = 128
_CHALLENGE_LIMIT = 1 << _CHALLENGE_BITS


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
