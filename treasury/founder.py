"""Founder setup entry point.

Milestone 1: create the founder's own signing key once (``--init-key``) and
sign certificates for the server and members from their exported public key
requests (``--issue-cert NAME``). The founder never opens another role's
private key file; it only reads the public key each role exports to
``runtime/public/key-requests/<name>.pub``.

Milestone 2: deal the vault's Shamir secret, publish the signed commitments
and ElGamal ciphertext, and write each member's own share file
(``--setup-vault --file PATH``). See docs/M2_INTERFACES.md for the exact
package formats; treasury/sharing.py and treasury/vault.py are the other
half of this module's job.

Bonus attack A6 (dishonest founder): ``--cheat-share M4`` writes M4 a share
f(4) + 1 that does not match the published commitments. Only for the local
course demo; without the flag every share is f(i).
"""
import argparse
import json
import secrets
from pathlib import Path

from . import certificates, crypto_utils, sharing, vault
from .config import DATA_DIR, GROUP, MEMBER_NAMES, PUBLIC_DIR, validate_group
from .group_params import G, P, Q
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


def _vault_dir() -> Path:
    return PUBLIC_DIR / "vault"


def _commitments_path() -> Path:
    return _vault_dir() / "commitments.json"


def _vault_package_path() -> Path:
    return _vault_dir() / "vault.json"


def _share_path(name: str) -> Path:
    return DATA_DIR / name / "share.json"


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


def _sign(founder_private_key, unsigned: dict) -> dict:
    return {**unsigned, "sig": crypto_utils.sign_json(founder_private_key, unsigned)}


def setup_vault(file_path: str, t: int, n: int, log, *, cheat_share: str | None = None) -> None:
    """Deal a fresh vault secret, publish the signed commitments and
    ciphertext, and write each member's own share file.

    One-shot: refuses if any output already exists, so a vault is dealt
    exactly once. The dealer's secret, the polynomial's other coefficients,
    the ElGamal randomness and the plaintext m exist only in this function's
    locals; nothing beyond the member share files and the public commitments/
    ciphertext is ever written or logged.

    ``cheat_share`` (A6 only) names one member whose share file gets
    f(i) + 1 mod q instead of f(i), so it contradicts the commitments.
    """
    if not 1 <= t <= n <= len(MEMBER_NAMES):
        raise SystemExit(f"Need 1 <= t <= n <= {len(MEMBER_NAMES)} members")
    names = MEMBER_NAMES[:n]
    if cheat_share is not None and cheat_share not in names:
        raise SystemExit(f"--cheat-share must name one of {', '.join(names)}")
    outputs = [_commitments_path(), _vault_package_path()] + [_share_path(name) for name in names]
    existing = [path for path in outputs if path.exists()]
    if existing:
        raise SystemExit(f"Vault already set up ({existing[0]} exists); refusing to overwrite it")
    try:
        plaintext = Path(file_path).read_bytes()
    except OSError as exc:
        raise SystemExit(f"Cannot read vault file {file_path}: {exc}") from exc
    founder_private_key = _load_founder_private_key()

    secret = secrets.randbelow(Q - 1) + 1
    coefficients, shares = sharing.make_shares(secret, t, n, Q)
    commitments = [pow(G, a, P) for a in coefficients]

    u = secrets.randbelow(Q - 1) + 1
    m = pow(G, u, P)
    r = secrets.randbelow(Q - 1) + 1
    c1 = pow(G, r, P)
    c2 = (m * pow(commitments[0], r, P)) % P
    file_package = vault.encrypt_file(m, plaintext)

    commitment_package = _sign(founder_private_key, {
        "group": GROUP, "t": t, "n": n,
        "commitments": [format(c, "x") for c in commitments]})
    vault_package = _sign(founder_private_key, {
        "group": GROUP, "c1": format(c1, "x"), "c2": format(c2, "x"), "file": file_package})

    share_values = list(shares)
    if cheat_share is not None:
        bad = MEMBER_NAMES.index(cheat_share)
        share_values[bad] = (share_values[bad] + 1) % Q
        log.warning("A6 DISHONEST FOUNDER: %s's share is f(%d) + 1, which does not match "
                    "the published commitments (attack demo only)", cheat_share, bad + 1)

    # Erase the dealer's secrets now that only public values and the member
    # shares are left to write: s, a_1..a_{t-1}, u, m and r. Python cannot
    # wipe memory, but no name refers to them any more and none was written
    # to disk or logged. (vault.encrypt_file keeps the file key local.)
    del secret, coefficients, shares, u, m, r

    try:
        _commitments_path().parent.mkdir(parents=True, exist_ok=True)
        with _commitments_path().open("x", encoding="utf-8") as output:
            json.dump(commitment_package, output, indent=2, sort_keys=True)
        with _vault_package_path().open("x", encoding="utf-8") as output:
            json.dump(vault_package, output, indent=2, sort_keys=True)
        for i, name in enumerate(names, start=1):
            share_path = _share_path(name)
            share_path.parent.mkdir(parents=True, exist_ok=True)
            with share_path.open("x", encoding="ascii") as output:
                json.dump({"group": GROUP, "name": name, "index": i,
                          "share": format(share_values[i - 1], "x")}, output)
    except FileExistsError as exc:
        raise SystemExit("Vault output appeared during setup; refusing to overwrite it") from exc
    finally:
        del share_values  # each s_i now lives only in its own member's file
    log.info("vault dealt: t=%d n=%d, commitments and ciphertext published to %s, "
             "share files written for %s", t, n, _vault_dir(), ", ".join(names))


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
    parser.add_argument("--setup-vault", action="store_true",
                        help="deal Shamir shares, publish commitments.json/vault.json "
                             "and write each member's share.json")
    parser.add_argument("--file", metavar="PATH",
                        help="plaintext file to protect in the vault (required with --setup-vault)")
    parser.add_argument("--cheat-share", metavar="NAME", choices=MEMBER_NAMES,
                        help="A6 demo only: give NAME a share that does not match the commitments")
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
    if args.setup_vault:
        if not args.file:
            parser.error("--setup-vault requires --file PATH")
        setup_vault(args.file, args.t, args.n, log, cheat_share=args.cheat_share)
        return

    if args.cheat_share:
        parser.error("--cheat-share only applies to --setup-vault")
    log.info("setup requested for threshold t=%d, n=%d", args.t, args.n)
    log.info("Run with --init-key to create the founder identity, --issue-cert <name> "
             "once that role has exported its public key request, or --setup-vault "
             "--file PATH to deal the vault.")


if __name__ == "__main__":
    main()
