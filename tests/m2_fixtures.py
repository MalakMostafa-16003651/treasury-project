"""Test doubles for the M2 parts owned by Lama and Kiki.

These exist only so Malak's verifier, combiner and opening state can be
tested against the agreed formats (docs/M2_INTERFACES.md) before the other
parts are merged, the same way the M1 tests used doubles for teammates' code.
They are not those implementations and must not be imported by treasury/.

  * deal()              stands in for Lama's founder sharing and commitments
  * encrypt_file() /    stand in for Lama's vault file format and KDF
    decrypt_file()
  * prove()             stands in for Kiki's make_decryption_share
"""
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from treasury import crypto_utils
from treasury.config import GROUP
from treasury.group_params import G, P, Q
from treasury.opening import decryption_challenge
from treasury.sharing import verification_key
from treasury.vault_opening import PublicVault, ciphertext_id


def _rand():
    return secrets.randbelow(Q - 1) + 1


def deal(t, n):
    """Random degree t-1 polynomial: returns (coefficients, {i: s_i}, commitments)."""
    coefficients = [_rand() for _ in range(t)]
    shares = {}
    for i in range(1, n + 1):
        value = 0
        for a in reversed(coefficients):
            value = (value * i + a) % Q
        shares[i] = value
    commitments = [pow(G, a, P) for a in coefficients]
    return coefficients, shares, commitments


def _file_key(m):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"test-double-vault").derive(m.to_bytes(256, "big"))


def encrypt_file(m, plaintext):
    nonce = secrets.token_bytes(12)
    return {"nonce": nonce.hex(),
            "ciphertext": AESGCM(_file_key(m)).encrypt(nonce, plaintext, None).hex()}


def decrypt_file(m, file):
    return AESGCM(_file_key(m)).decrypt(bytes.fromhex(file["nonce"]),
                                        bytes.fromhex(file["ciphertext"]), None)


def elgamal(h, m):
    r = _rand()
    return pow(G, r, P), (m * pow(h, r, P)) % P


def prove(i, s_i, c1, commitments, *, d_i=None):
    """d_i = c1^s_i and the Chaum-Pedersen proof; d_i may be overridden to cheat."""
    h_i = verification_key(i, commitments, P, Q)
    honest = pow(c1, s_i, P)
    d_i = honest if d_i is None else d_i
    w = _rand()
    T1, T2 = pow(G, w, P), pow(c1, w, P)
    e = decryption_challenge(i, c1, h_i, d_i, T1, T2, Q)
    return d_i, {"T1": T1, "T2": T2, "z": (w + e * s_i) % Q}


def sign_package(founder_private, unsigned):
    return {**unsigned, "sig": crypto_utils.sign_json(founder_private, unsigned)}


def packages(founder_private, t, n, commitments, c1, c2, file):
    commitment_package = sign_package(founder_private, {
        "group": GROUP, "t": t, "n": n, "commitments": [format(c, "x") for c in commitments]})
    vault_package = sign_package(founder_private, {
        "group": GROUP, "c1": format(c1, "x"), "c2": format(c2, "x"), "file": file})
    return commitment_package, vault_package


def make_vault(t=3, n=5, plaintext=b"club treasure: 1000 coins", founder_private=None):
    """A whole verified setup: (PublicVault, {i: s_i}, plaintext)."""
    founder_private = founder_private or crypto_utils.generate_p256_keypair()[0]
    _, shares, commitments = deal(t, n)
    m = pow(G, _rand(), P)
    c1, c2 = elgamal(commitments[0], m)
    file = encrypt_file(m, plaintext)
    commitment_package, _ = packages(founder_private, t, n, commitments, c1, c2, file)
    vault = PublicVault(t, n, tuple(commitments), c1, c2, file, ciphertext_id(c1, c2),
                        commitment_package)
    return vault, shares, plaintext
