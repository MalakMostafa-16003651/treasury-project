"""Milestone 1 certificate structure: founder-signed identity binding."""
from dataclasses import dataclass, asdict
from datetime import date, datetime, timezone

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec

from . import crypto_utils
from .config import GROUP

_REQUIRED_FIELDS = frozenset({"group", "name", "public_key", "expires", "sig"})


@dataclass
class Certificate:
    group: str
    name: str
    public_key: str
    expires: str
    sig: str = ""

    def unsigned_fields(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k != "sig"}

    def to_dict(self) -> dict:
        return asdict(self)


def _parse_expiry(expires: object) -> date | None:
    if not isinstance(expires, str):
        return None
    try:
        parsed = date.fromisoformat(expires)
        return parsed if parsed.isoformat() == expires else None
    except ValueError:
        return None


def create_certificate(founder_private_key, name: str, public_key_pem: str,
                       expires: str) -> Certificate:
    """Sign canonical_json(unsigned_fields) with the founder's ECDSA key."""
    if not isinstance(name, str) or not name:
        raise ValueError("Certificate name must be a non-empty string")
    if not isinstance(public_key_pem, str) or not public_key_pem:
        raise ValueError("Certificate public_key must be a PEM string")
    if _parse_expiry(expires) is None:
        raise ValueError("Certificate expires must be an ISO date string (YYYY-MM-DD)")
    try:
        public_key = crypto_utils.load_public_key(public_key_pem)
    except UnsupportedAlgorithm as exc:
        raise ValueError("Certificate public_key must be a supported P-256 key") from exc
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
            public_key.curve, ec.SECP256R1):
        raise ValueError("Certificate public_key must be a P-256 key")
    certificate = Certificate(group=GROUP, name=name, public_key=public_key_pem,
                              expires=expires)
    certificate.sig = crypto_utils.sign_json(founder_private_key, certificate.unsigned_fields())
    return certificate


def verify_certificate(certificate: dict, founder_public_key, expected_name: str) -> bool:
    """Verify structure, founder signature, GROUP, expected name, expiry and key type."""
    if not isinstance(certificate, dict) or set(certificate) != _REQUIRED_FIELDS:
        return False
    group, name, public_key_pem, expires, sig = (
        certificate["group"], certificate["name"], certificate["public_key"],
        certificate["expires"], certificate["sig"],
    )
    if not all(isinstance(field, str) for field in (group, name, public_key_pem, expires, sig)):
        return False
    if group != GROUP or name != expected_name:
        return False
    expiry_date = _parse_expiry(expires)
    if expiry_date is None or datetime.now(timezone.utc).date() > expiry_date:
        return False
    try:
        public_key = crypto_utils.load_public_key(public_key_pem)
    except (UnsupportedAlgorithm, ValueError, TypeError):
        return False
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
            public_key.curve, ec.SECP256R1):
        return False
    unsigned_fields = {"group": group, "name": name, "public_key": public_key_pem,
                       "expires": expires}
    return crypto_utils.verify_json(founder_public_key, unsigned_fields, sig)
