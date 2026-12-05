"""Milestone 2 vault file: AES-256-GCM under a key derived from the ElGamal
plaintext m via HKDF-SHA256.

Ownership: Lama. The founder encrypts the protected file at setup time
(``encrypt_file``) and publishes only the resulting nonce/ciphertext inside
the signed vault package (``treasury/vault_opening.py``'s ``vault.json``).
The server calls ``decrypt_file`` only after combining t decryption shares
to recover m; it never calls ``encrypt_file`` and never sees m otherwise.
"""
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import GROUP
from .group_params import P

# GROUP enters this key derivation like every other one (Overview: "GROUP
# appears in ... every key derivation"), in the same style as the M1 channel
# info "ICS505|" + GROUP + "|channel|".
_HKDF_INFO = f"ICS505|{GROUP}|vault-file".encode("utf-8")
_KEY_LENGTH = 32
_NONCE_LENGTH = 12
_M_BYTE_LENGTH = (P.bit_length() + 7) // 8


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _file_key(m: int) -> bytes:
    """HKDF-SHA256(m as 256 big-endian bytes, no salt, info = "ICS505|GROUP|vault-file")
    -> a 32-byte AES-256 key."""
    if not _is_int(m) or not 0 < m < P:
        raise ValueError("m must be an integer in 1..P-1")
    return HKDF(algorithm=hashes.SHA256(), length=_KEY_LENGTH, salt=None,
               info=_HKDF_INFO).derive(m.to_bytes(_M_BYTE_LENGTH, "big"))


def encrypt_file(m: int, plaintext: bytes) -> dict:
    """AES-256-GCM-encrypt plaintext under a key derived from m.

    A fresh nonce is drawn every call. Returns {"nonce", "ciphertext"} as
    minimal-case hex, the founder's half of vault.json's "file" field.
    """
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    nonce = secrets.token_bytes(_NONCE_LENGTH)
    ciphertext = AESGCM(_file_key(m)).encrypt(nonce, plaintext, None)
    return {"nonce": nonce.hex(), "ciphertext": ciphertext.hex()}


def decrypt_file(m: int, file: dict) -> bytes:
    """Derive the AES-256-GCM key from m with HKDF exactly as at setup and
    decrypt. Raises cryptography.exceptions.InvalidTag when the ciphertext
    does not authenticate, or ValueError for a malformed m or file."""
    if not isinstance(file, dict) or set(file) != {"nonce", "ciphertext"}:
        raise ValueError("Vault file must have exactly 'nonce' and 'ciphertext'")
    nonce, ciphertext = file["nonce"], file["ciphertext"]
    if not isinstance(nonce, str) or not isinstance(ciphertext, str):
        raise ValueError("Vault file fields must be hex strings")
    try:
        nonce_bytes, ciphertext_bytes = bytes.fromhex(nonce), bytes.fromhex(ciphertext)
    except ValueError as exc:
        raise ValueError("Vault file fields must be valid hex") from exc
    if len(nonce_bytes) != _NONCE_LENGTH:
        raise ValueError(f"Nonce must be {_NONCE_LENGTH} bytes")
    return AESGCM(_file_key(m)).decrypt(nonce_bytes, ciphertext_bytes, None)
