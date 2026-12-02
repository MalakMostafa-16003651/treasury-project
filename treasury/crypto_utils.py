"""Shared P-256 key generation, PEM encoding and canonical-JSON signing.

This is the identity layer every other module builds on: certificates,
handshake signatures and signed requests all sign/verify through
``sign_json``/``verify_json`` so there is exactly one place that fixes the
signature format (ECDSA over SHA-256 of the canonical JSON bytes, hex-encoded
DER). See channel.py's ``_identity_call`` for how the handshake loads this
module.
"""
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .encoding import canonical_json

_SIGNATURE_ALGORITHM = ec.ECDSA(hashes.SHA256())


def generate_p256_keypair() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """Generate a fresh P-256 key pair. Every call returns an independent pair."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key, private_key.public_key()


def sign_json(private_key: ec.EllipticCurvePrivateKey, value: Any) -> str:
    """ECDSA(SHA-256)-sign canonical_json(value); return the DER signature as hex."""
    signature = private_key.sign(canonical_json(value), _SIGNATURE_ALGORITHM)
    return signature.hex()


def verify_json(public_key: ec.EllipticCurvePublicKey, value: Any, signature_hex: str) -> bool:
    """Verify a sign_json signature. Malformed input is rejected, never raised."""
    if not isinstance(signature_hex, str) or not signature_hex or len(signature_hex) % 2:
        return False
    try:
        signature = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    try:
        public_key.verify(signature, canonical_json(value), _SIGNATURE_ALGORITHM)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def public_key_to_pem(public_key: ec.EllipticCurvePublicKey) -> str:
    """Encode a public key as PEM SubjectPublicKeyInfo text."""
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def load_public_key(public_key_pem: str) -> ec.EllipticCurvePublicKey:
    """Load a PEM SubjectPublicKeyInfo public key, as produced by public_key_to_pem."""
    if not isinstance(public_key_pem, str):
        raise TypeError("PEM public key must be a string")
    return serialization.load_pem_public_key(public_key_pem.encode("ascii"))


def private_key_to_pem(private_key: ec.EllipticCurvePrivateKey) -> str:
    """Encode a private key as unencrypted PKCS8 PEM text for local file storage."""
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def load_private_key(private_key_pem: str) -> ec.EllipticCurvePrivateKey:
    """Load a PKCS8 PEM private key, as produced by private_key_to_pem."""
    if not isinstance(private_key_pem, str):
        raise TypeError("PEM private key must be a string")
    return serialization.load_pem_private_key(private_key_pem.encode("ascii"), password=None)
