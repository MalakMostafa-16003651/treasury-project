"""Milestone 2 Shamir sharing and public commitments.

Ownership: evaluate_polynomial, make_shares and verify_share are Lama's
(founder setup and the member share check). lagrange_coefficient and
verification_key are Malak's (server-side combining); verify_share can reuse
verification_key, since g^(s_i) must equal exactly that value.
"""
import secrets


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def evaluate_polynomial(coefficients: list[int], x: int, q: int) -> int:
    """f(x) = a_0 + a_1*x + ... + a_{t-1}*x^(t-1) mod q, by Horner's method."""
    if not isinstance(coefficients, (list, tuple)) or not coefficients:
        raise ValueError("Coefficients must be a nonempty list")
    if any(not _is_int(a) or not 0 <= a < q for a in coefficients):
        raise ValueError("Coefficients must be integers in 0..q-1")
    if not _is_int(x):
        raise ValueError("x must be an integer")
    result = 0
    for a in reversed(coefficients):
        result = (result * x + a) % q
    return result


def make_shares(secret: int, t: int, n: int, q: int) -> tuple[list[int], list[int]]:
    """Fresh random degree t-1 polynomial with a_0=secret; shares f(1)..f(n).

    Returns (coefficients, shares) with shares[i-1] = f(i). The coefficients
    are needed only to publish the commitments g^(a_j); they must not be
    kept around once that is done.
    """
    if not _is_int(t) or not _is_int(n) or not 1 <= t <= n:
        raise ValueError("Need 1 <= t <= n")
    if not _is_int(secret) or not 0 <= secret < q:
        raise ValueError("Secret must be an integer in 0..q-1")
    coefficients = [secret] + [secrets.randbelow(q) for _ in range(t - 1)]
    shares = [evaluate_polynomial(coefficients, i, q) for i in range(1, n + 1)]
    return coefficients, shares


def verify_share(share: int, member_index: int, commitments: list[int], p: int, q: int, g: int) -> bool:
    """Check g^share == h_i, the member's public verification key.

    Malformed input (out-of-range share, bad index or commitments) is
    rejected rather than raised, matching the other member-facing checks.
    """
    if not _is_int(share) or not 0 <= share < q:
        return False
    try:
        h_i = verification_key(member_index, commitments, p, q)
    except ValueError:
        return False
    return pow(g, share, p) == h_i


def verification_key(member_index: int, commitments: list[int], p: int, q: int) -> int:
    """Member i's public verification key h_i = prod_j C_j^(i^j) mod p.

    With C_j = g^(a_j) this is g^(a_0 + a_1 i + ... + a_{t-1} i^(t-1)) = g^f(i)
    = g^(s_i), computed from public values only. For t = 3 it is the handout's
    h_i = C_0 * C_1^i * C_2^(i^2). Exponents i^j are reduced mod q because every
    C_j lies in the order-q subgroup.
    """
    if not _is_int(member_index) or member_index < 1:
        raise ValueError("Member index must be a positive integer")
    if not isinstance(commitments, (list, tuple)) or not commitments:
        raise ValueError("Commitments must be a nonempty list")
    result = 1
    exponent = 1  # i^0
    for commitment in commitments:
        if not _is_int(commitment):
            raise ValueError("Commitments must be integers")
        result = (result * pow(commitment, exponent, p)) % p
        exponent = (exponent * member_index) % q
    return result


def lagrange_coefficient(i: int, selected_indices: list[int], q: int) -> int:
    """lambda_i = prod over j in S, j != i, of j * (j - i)^(-1) mod q.

    These are the weights that rebuild f(0) from the values f(j), j in S:
    f(0) = sum lambda_i f(i). The server never applies them to shares s_i (it
    never sees any); it applies them in the exponent, to d_i = c_1^(s_i).

    S must hold distinct positive indices smaller than q, and i must be in S.
    Distinct indices matter: a repeated j would make (j - i) zero.
    """
    if not _is_int(i) or not isinstance(selected_indices, (list, tuple)):
        raise ValueError("Index must be an integer and the selection a list")
    if any(not _is_int(j) or not 0 < j < q for j in selected_indices):
        raise ValueError("Selected indices must be integers in 1..q-1")
    if len(set(selected_indices)) != len(selected_indices):
        raise ValueError("Selected indices must be distinct")
    if i not in selected_indices:
        raise ValueError("Index i must be one of the selected indices")
    numerator = 1
    denominator = 1
    for j in selected_indices:
        if j == i:
            continue
        numerator = (numerator * j) % q
        denominator = (denominator * (j - i)) % q
    return (numerator * pow(denominator, -1, q)) % q
