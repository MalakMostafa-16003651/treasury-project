"""Founder setup entry point.

Milestone 1: create the founder's own signing key once (``--init-key``) and
sign certificates for the server and members from their exported public key
requests (``--issue-cert NAME``). The founder never opens another role's
private key file; it only reads the public key each role exports to
``runtime/public/key-requests/<name>.pub``.

Milestone 2 (member shares, commitments, encrypted vault) is not implemented
here yet.
"""
import argparse
import json
from pathlib import Path

from . import certificates, crypto_utils
from .config import DATA_DIR, GROUP, MEMBER_NAMES, PUBLIC_DIR, validate_group
from .logging_utils import get_logger

DEFAULT_CERT_EXPIRES = "2026-12-31"
_ISSUABLE_NAMES = ("server",) + MEMBER_NAMES


def _founder_key_path() -> Path:
    return DATA_DIR / "founder" / "signing.key.pem"


def _founder_trust_path() -> Path:
    return PUBLIC_DIR / "founder.pub"


def _key_request_path(name: str) -> Path:
    return PUBLIC_DIR / "key-requests" / f"{name}.pub"


def _certificate_path(name: str) -> Path:
    return PUBLIC_DIR / "certificates" / f"{name}.json"


def init_key(log) -> None:
    """Create the founder's signing key and publish its trust key once.

    Key initialization must not silently replace an existing identity.
    """
    key_path = _founder_key_path()
    trust_path = _founder_trust_path()
    for identity_path in (key_path, trust_path):
        if identity_path.exists():
            raise SystemExit(
                f"Founder identity already exists at {identity_path}; refusing to overwrite it")
    private_key, public_key = crypto_utils.generate_p256_keypair()
    key_path.parent.mkdir(parents=True, exist_ok=True)
    trust_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with key_path.open("x", encoding="ascii") as key_file:
            key_file.write(crypto_utils.private_key_to_pem(private_key))
        with trust_path.open("x", encoding="ascii") as trust_file:
            trust_file.write(crypto_utils.public_key_to_pem(public_key))
    except FileExistsError as exc:
        raise SystemExit("Founder identity appeared during initialization; refusing to overwrite it") from exc
    log.info("founder key created: private key %s, public trust key published to %s",
             key_path, trust_path)


def _load_founder_private_key():
    key_path = _founder_key_path()
    if not key_path.exists():
        raise SystemExit(f"No founder key at {key_path}; run 'founder --init-key' first")
    return crypto_utils.load_private_key(key_path.read_text(encoding="ascii"))


def issue_certificate(name: str, expires: str, log) -> None:
    """Sign a certificate for `name` from its already-exported public key request."""
    if name not in _ISSUABLE_NAMES:
        raise SystemExit(f"Unknown certificate name {name!r}; expected one of {_ISSUABLE_NAMES}")
    request_path = _key_request_path(name)
    if not request_path.exists():
        raise SystemExit(
            f"No public key request at {request_path}; "
            f"ask {name} to run its own --init-key first")
    public_key_pem = request_path.read_text(encoding="ascii")
    founder_private_key = _load_founder_private_key()
    try:
        certificate = certificates.create_certificate(founder_private_key, name,
                                                       public_key_pem, expires)
    except ValueError as exc:
        raise SystemExit(f"Cannot issue certificate for {name}: {exc}") from exc
    cert_path = _certificate_path(name)
    if cert_path.exists():
        log.warning("replacing existing certificate for %s at %s", name, cert_path)
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_text(json.dumps(certificate.to_dict(), indent=2, sort_keys=True),
                         encoding="utf-8")
    log.info("issued certificate for %s (group=%s, expires=%s) -> %s",
             name, GROUP, expires, cert_path)


def main():
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    parser.add_argument("--t", type=int, default=3)
    parser.add_argument("--n", type=int, default=5)
    parser.add_argument("--init-key", action="store_true",
                        help="create the founder's own signing key and trust key")
    parser.add_argument("--issue-cert", metavar="NAME",
                        help="sign a certificate for 'server' or M1-M5 from its key request")
    parser.add_argument("--expires", default=DEFAULT_CERT_EXPIRES,
                        help="certificate expiry date, YYYY-MM-DD")
    args = parser.parse_args()
    validate_group()
    log = get_logger("founder")
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")

    if args.init_key:
        init_key(log)
        return
    if args.issue_cert:
        issue_certificate(args.issue_cert, args.expires, log)
        return

    log.info("setup requested for threshold t=%d, n=%d", args.t, args.n)
    log.info("Run with --init-key to create the founder identity, or --issue-cert <name> "
             "once that role has exported its public key request.")
    log.info("TODO: create member shares, commitments and encrypted vault (Milestone 2)")


if __name__ == "__main__":
    main()
