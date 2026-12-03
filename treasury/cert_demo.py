"""Live demonstration that bad certificates are refused (Milestone 1, show-live).

The founder-signed certificate binds a GROUP, a name and a P-256 public key.
``certificates.verify_certificate`` accepts one only if the founder's signature
verifies, the group equals our GROUP, the name is the expected one and it has
not expired. This script builds one valid certificate and three bad ones, each
wrong in exactly one way, and shows every bad one refused:

  * wrong issuer  -- signed by an impostor key, not the founder
  * wrong group   -- a different group value (founder signature still valid,
                     so only the group check rejects it)
  * wrong name    -- names a different member than the one expected

By default it checks them offline against the real founder trust key. With
``--live --port 5050`` it also opens a connection to a running secure server and
presents each bad certificate in the first handshake message, so the examiner
sees the server close the connection. For the wrong-name step the server must be
pinned to the expected member (start it with ``--expect-member M1``).

This is a founder-side lab utility: it reads the founder's own signing key to
forge the wrong-group and wrong-name certificates with a genuine founder
signature, so that only the single intended field is at fault.
"""
import argparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import certificates, crypto_utils
from .certificates import Certificate, verify_certificate
from .config import GROUP, HOST, PUBLIC_DIR, SERVER_PORT, DATA_DIR, validate_group
from .founder import DEFAULT_CERT_EXPIRES
from .framing import ProtocolError, recv_json, send_json
from .logging_utils import get_logger

_OTHER_GROUP = "10000001-10000002-10000003"


def build_demo_certificates(founder_private_key, member_public_key_pem, *,
                            expected_name="M1", other_name="M2",
                            expires=DEFAULT_CERT_EXPIRES) -> dict:
    """Return {"valid", "wrong_issuer", "wrong_group", "wrong_name"} as dicts.

    Each bad certificate differs from the valid one in exactly one field.
    """
    valid = certificates.create_certificate(
        founder_private_key, expected_name, member_public_key_pem, expires)

    # Wrong issuer: an impostor signs the otherwise-correct fields.
    impostor_private, _ = crypto_utils.generate_p256_keypair()
    wrong_issuer = Certificate(group=GROUP, name=expected_name,
                               public_key=member_public_key_pem, expires=expires)
    wrong_issuer.sig = crypto_utils.sign_json(impostor_private, wrong_issuer.unsigned_fields())

    # Wrong group: a genuine founder signature over a different group value.
    wrong_group = Certificate(group=_OTHER_GROUP, name=expected_name,
                              public_key=member_public_key_pem, expires=expires)
    wrong_group.sig = crypto_utils.sign_json(founder_private_key, wrong_group.unsigned_fields())

    # Wrong name: a valid founder certificate, but for a different member.
    wrong_name = certificates.create_certificate(
        founder_private_key, other_name, member_public_key_pem, expires)

    return {"valid": valid.to_dict(), "wrong_issuer": wrong_issuer.to_dict(),
            "wrong_group": wrong_group.to_dict(), "wrong_name": wrong_name.to_dict()}


_REASON = {
    "valid": "genuine founder signature, our group, expected name",
    "wrong_issuer": "founder signature does not verify",
    "wrong_group": f"group is {_OTHER_GROUP}, not our {GROUP}",
    "wrong_name": "certificate names a different member",
}


def _ephemeral_point_hex() -> str:
    _, public = crypto_utils.generate_p256_keypair()
    return public.public_bytes(serialization.Encoding.X962,
                               serialization.PublicFormat.UncompressedPoint).hex()


def _present_to_server(host, port, certificate, log) -> bool:
    """Send one handshake-1 with this certificate. True if the server refused."""
    import socket
    from .config import SOCKET_TIMEOUT_SECONDS
    sock = socket.create_connection((host, port), timeout=SOCKET_TIMEOUT_SECONDS)
    try:
        send_json(sock, {"cert": certificate, "X": _ephemeral_point_hex()})
        try:
            reply = recv_json(sock)
        except (ProtocolError, OSError):
            reply = None
        if reply is None:
            log.info("server refused and closed the connection")
            return True
        log.warning("server did NOT refuse; it replied %s", reply)
        return False
    finally:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()


def _load_inputs():
    founder_key_path = DATA_DIR / "founder" / "signing.key.pem"
    founder_trust_path = PUBLIC_DIR / "founder.pub"
    member_request_path = PUBLIC_DIR / "key-requests" / "M1.pub"
    for path in (founder_key_path, founder_trust_path, member_request_path):
        if not path.exists():
            raise SystemExit(
                f"Missing {path}; run the founder and M1 --init-key / --issue-cert setup first")
    founder_private = crypto_utils.load_private_key(founder_key_path.read_text(encoding="ascii"))
    founder_public = crypto_utils.load_public_key(founder_trust_path.read_text(encoding="ascii"))
    member_pem = member_request_path.read_text(encoding="ascii")
    return founder_private, founder_public, member_pem


def main():
    parser = argparse.ArgumentParser(description="Show that bad certificates are refused")
    parser.add_argument("--live", action="store_true",
                        help="also present each bad certificate to a running server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--expect-member", default="M1",
                        help="the member name the valid certificate is for")
    args = parser.parse_args()
    validate_group()
    log = get_logger("cert-demo")

    founder_private, founder_public, member_pem = _load_inputs()
    certs = build_demo_certificates(founder_private, member_pem,
                                    expected_name=args.expect_member)
    log.info("built one valid certificate and three bad ones for %s (group %s)",
             args.expect_member, GROUP)

    ok = True
    for label in ("valid", "wrong_issuer", "wrong_group", "wrong_name"):
        accepted = verify_certificate(certs[label], founder_public, args.expect_member)
        expected = (label == "valid")
        mark = "OK" if accepted == expected else "UNEXPECTED"
        verdict = "accepted" if accepted else "REFUSED"
        log.info("offline  %-12s -> %-8s (%s) [%s]", label, verdict, _REASON[label], mark)
        ok = ok and (accepted == expected)

    if args.live:
        log.info("live: presenting each bad certificate to the server at %s:%d "
                 "(pin it with --expect-member %s for the wrong-name step)",
                 args.host, args.port, args.expect_member)
        for label in ("wrong_issuer", "wrong_group", "wrong_name"):
            refused = _present_to_server(args.host, args.port, certs[label], log)
            log.info("live     %-12s -> %s", label, "REFUSED" if refused else "ACCEPTED (!)")
            ok = ok and refused

    if not ok:
        parser.exit(1, "A certificate check did not behave as expected\n")
    log.info("all three bad certificates were refused; the valid one was accepted")


if __name__ == "__main__":
    main()
