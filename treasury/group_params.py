"""RFC 3526 group-14 (2048-bit MODP) constants for login and the treasury key.

p is the 2048-bit prime from RFC 3526, group 14. q = (p - 1) // 2 is also
prime, and g = 4 generates the subgroup of order q: 2 is the published
generator of the full order-(p-1) group, and squaring it lands in the
unique subgroup of prime order q (verified: pow(4, q, p) == 1).

Exponents (private keys, nonces, Lagrange coefficients, ...) are numbers
modulo q. Group elements (public values X_M, R, commitments, shares, ...)
are numbers modulo p.
"""

_P_HEX = (
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
    "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
    "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05"
    "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
    "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718"
    "3995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff"
)

P = int(_P_HEX, 16)
Q = (P - 1) // 2
G = 4


def valid_group_element(u: int) -> bool:
    """True only if 1 < u < P and u lies in the order-Q subgroup.

    Rejects booleans explicitly: bool is a subclass of int in Python, and a
    stray True/False must never be accepted as a numeric group element.
    """
    if isinstance(u, bool) or not isinstance(u, int):
        return False
    if not (1 < u < P):
        return False
    return pow(u, Q, P) == 1
