"""Milestone 2 verifiable decryption shares and threshold combining. A5 is mandatory.

Ownership: make_decryption_share is Kiki's (member side). decryption_challenge,
verify_decryption_share, combine_decryption_shares and threshold_decrypt are
Malak's (server side). Both sides must compute the challenge with
decryption_challenge so the hash input is identical.

The ciphertext is ElGamal under the vault key h = g^s:
    c_1 = g^r,   c_2 = m * h^r = m * g^(s r)     (mod p)
Member i holds s_i = f(i) and publishes d_i = c_1^(s_i) = g^(r s_i).
Nothing here takes or returns s or any s_i: combining works on d_i values,
and the result is the group element m (M2) or g^T (M3), never a secret
exponent.
"""
import secrets

from .encoding import H
from .group_params import G, P, Q, valid_group_element
from .sharing import lagrange_coefficient, verification_key


class InsufficientShares(ValueError):
    """Fewer than t verified decryption shares were supplied."""


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def make_decryption_share(share: int, member_index: int, c1: int,
                          commitments: list, *, p: int = P, q: int = Q,
                          g: int = G, d_i: int | None = None):
    """Member i's decryption share d_i = c_1^(s_i) with a Chaum-Pedersen proof.

    This is the member (prover) side; the server checks it with
    verify_decryption_share. The proof shows, without revealing s_i, that the
    same exponent s_i satisfies both h_i = g^(s_i) and d_i = c_1^(s_i), i.e. the
    share behind the public h_i is the one used for d_i:

        w   fresh in [1, q-1] from secrets (never reused)
        T1  = g^w mod p,   T2 = c_1^w mod p
        e   = decryption_challenge(i, c_1, h_i, d_i, T1, T2, q)
        z   = (w + e * s_i) mod q

    ``share`` is s_i = f(i) and ``commitments`` are the founder's public
    C_0..C_{t-1}, from which h_i = prod C_j^(i^j) is recomputed; the member
    never trusts an h_i sent to it. Returns ``(d_i, {"T1", "T2", "z"})`` as
    Python ints (the wire format sends them as lowercase hex).

    The function is generic in (p, q, g) so M3 can reuse it to decrypt the
    aggregate ballot under the same vault key. ``d_i`` may be overridden to
    forge a wrong share while still proving knowledge of s_i; that is only for
    attack A5 (the cheating member sends d_3 * g), where equation two then
    fails. Honest callers leave it as None.
    """
    if not _is_int(share) or not 0 <= share < q:
        raise ValueError("Share s_i must be an integer in 0..q-1")
    if not _is_int(member_index) or member_index < 1:
        raise ValueError("Member index must be a positive integer")
    if not valid_group_element(c1):
        raise ValueError("c_1 must be a valid subgroup element")
    h_i = verification_key(member_index, commitments, p, q)
    honest = pow(c1, share, p)
    d_i = honest if d_i is None else d_i
    w = secrets.randbelow(q - 1) + 1  # 1..q-1, fresh every call
    T1, T2 = pow(g, w, p), pow(c1, w, p)
    e = decryption_challenge(member_index, c1, h_i, d_i, T1, T2, q)
    z = (w + e * share) % q
    return d_i, {"T1": T1, "T2": T2, "z": z}


def decryption_challenge(member_index: int, c1: int, h_i: int, d_i: int,
                         T1: int, T2: int, q: int) -> int:
    """e = H("dec", i, c_1, h_i, d_i, T_1, T_2), exactly as in the handout.

    H includes "ICS505" and GROUP and writes each integer as lowercase hex, so
    i = 3 enters as "3". Prover and verifier must call this same function.
    """
    return H("dec", member_index, c1, h_i, d_i, T1, T2, q=q)


def check_decryption_proof(member_index: int, c1: int, h_i: int, d_i: int,
                           proof: dict, p: int, q: int, g: int) -> dict | None:
    """Run both proof equations and report each one, for the server log.

    Returns None for malformed input (bad index, proof fields, ranges or a
    value outside the order-q subgroup), else {"e", "first", "second"} where
    first is g^z == T_1 * h_i^e and second is c_1^z == T_2 * d_i^e (mod p).
    """
    if not _is_int(member_index) or member_index < 1:
        return None
    if not isinstance(proof, dict) or set(proof) != {"T1", "T2", "z"}:
        return None
    T1, T2, z = proof["T1"], proof["T2"], proof["z"]
    for element in (c1, h_i, d_i, T1, T2):
        if not valid_group_element(element):
            return None
    if not _is_int(z) or not 0 <= z < q:
        return None
    e = decryption_challenge(member_index, c1, h_i, d_i, T1, T2, q)
    return {"e": e,
            "first": pow(g, z, p) == (T1 * pow(h_i, e, p)) % p,
            "second": pow(c1, z, p) == (T2 * pow(d_i, e, p)) % p}


def verify_decryption_share(member_index: int, c1: int, h_i: int, d_i: int,
                            proof: dict, p: int, q: int, g: int) -> bool:
    """Accept d_i only if the proof shows log_g(h_i) == log_{c_1}(d_i).

    Checks, in order:
      * c_1, h_i, d_i, T_1, T_2 are valid subgroup elements (1 < u < p,
        u^q = 1), and 0 <= z < q;
      * e = H("dec", i, c_1, h_i, d_i, T_1, T_2);
      * g^z   == T_1 * h_i^e  (mod p)   -- the prover knows s_i = log_g h_i
      * c_1^z == T_2 * d_i^e  (mod p)   -- and used that same s_i for d_i.
    One z satisfying both equations ties d_i to the real share behind h_i.
    Malformed input returns False rather than raising.
    """
    checks = check_decryption_proof(member_index, c1, h_i, d_i, proof, p, q, g)
    return checks is not None and checks["first"] and checks["second"]


def combine_decryption_shares(shares: dict[int, int], p: int, q: int) -> int:
    """D = prod over i in S of d_i^(lambda_i) mod p, for S = the indices given.

    With d_i = c_1^(s_i) and sum lambda_i s_i = f(0) = s (mod q), this gives
    D = c_1^s = g^(r s) = h^r without ever forming s. Call it only with
    verified shares from distinct members; the dict keys are the indices.
    """
    if not isinstance(shares, dict) or not shares:
        raise ValueError("Need a nonempty {index: d_i} mapping")
    indices = list(shares)
    for index, d_i in shares.items():
        if not _is_int(index) or not 0 < index < q:
            raise ValueError("Share indices must be integers in 1..q-1")
        if not valid_group_element(d_i):
            raise ValueError("Every d_i must be a valid subgroup element")
    D = 1
    for index, d_i in shares.items():
        D = (D * pow(d_i, lagrange_coefficient(index, indices, q), p)) % p
    return D


def threshold_decrypt(c1: int, c2: int, shares: dict[int, int], t: int,
                      p: int, q: int) -> int:
    """Return the plaintext group element m = c_2 * D^(-1) mod p.

    Generic for any ElGamal pair under h: the M2 vault (m = g^u) and the M3
    aggregate ballot (m = g^T). Uses exactly t shares: if more are given, the
    t smallest indices. Raises InsufficientShares below t. File decryption is
    a separate step for the caller.
    """
    if not _is_int(t) or t < 1:
        raise ValueError("Threshold t must be a positive integer")
    # c_2 = m * h^r is a subgroup element too; it may be 1 only by negligible
    # chance, so check membership (u^q = 1) rather than rejecting 1 outright.
    if not (valid_group_element(c1) and _is_int(c2) and 0 < c2 < p
            and pow(c2, q, p) == 1):
        raise ValueError("Invalid ciphertext pair")
    if not isinstance(shares, dict) or len(shares) < t:
        raise InsufficientShares(f"need {t} verified decryption shares, have "
                                 f"{len(shares) if isinstance(shares, dict) else 0}")
    chosen = {index: shares[index] for index in sorted(shares)[:t]}
    D = combine_decryption_shares(chosen, p, q)
    return (c2 * pow(D, -1, p)) % p
