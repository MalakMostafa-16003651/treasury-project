"""Milestone 1 secure treasury member: handshake, registration/login once,
then submit exactly one signed request per invocation.

Run ``member --name M1 --init-key`` once, have the founder issue its
certificate, then run with no flags (or --op/--amount/--reason/--seq) to
register/login and submit a request.
"""
import argparse
import json
from pathlib import Path

from . import crypto_utils
from . import login as login_module
from .channel import receive_message, send_message
from .config import (DATA_DIR, GROUP, HOST, MEMBER_NAMES, PUBLIC_DIR,
                     SERVER_PORT, WEAKNESS_NAMES, validate_group)
from .group_params import G, P, Q
from .logging_utils import get_logger
from .network import open_member_session
from .requests import request_transcript


def _key_path(name: str) -> Path:
    return DATA_DIR / name / "signing.key.pem"


def _request_path(name: str) -> Path:
    return PUBLIC_DIR / "key-requests" / f"{name}.pub"


def _certificate_path(name: str) -> Path:
    return PUBLIC_DIR / "certificates" / f"{name}.json"


def _founder_trust_path() -> Path:
    return PUBLIC_DIR / "founder.pub"


def _login_path(name: str) -> Path:
    return DATA_DIR / name / "login.json"


def _request_state_path(name: str) -> Path:
    return DATA_DIR / name / "request_state.json"


def init_key(name: str, log) -> None:
    """Create this member's signing key and export its public key request."""
    key_path = _key_path(name)
    if key_path.exists():
        raise SystemExit(f"{name} identity already exists at {key_path}; refusing to overwrite it")
    private_key, public_key = crypto_utils.generate_p256_keypair()
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(crypto_utils.private_key_to_pem(private_key), encoding="ascii")
    request_path = _request_path(name)
    request_path.parent.mkdir(parents=True, exist_ok=True)
    request_path.write_text(crypto_utils.public_key_to_pem(public_key), encoding="ascii")
    log.info("%s key created: private key %s, public key request exported to %s",
             name, key_path, request_path)
    log.info("ask the founder to run: founder --issue-cert %s", name)


def _load_identity(name: str):
    key_path = _key_path(name)
    cert_path = _certificate_path(name)
    trust_path = _founder_trust_path()
    if not key_path.exists():
        raise SystemExit(f"No {name} key at {key_path}; run 'member --name {name} --init-key' first")
    if not cert_path.exists():
        raise SystemExit(f"No {name} certificate at {cert_path}; "
                         f"ask the founder to run 'founder --issue-cert {name}' first")
    if not trust_path.exists():
        raise SystemExit(f"No founder trust key at {trust_path}; copy founder.pub here first")
    signing_key = crypto_utils.load_private_key(key_path.read_text(encoding="ascii"))
    certificate = json.loads(cert_path.read_text(encoding="utf-8"))
    founder_public_key = crypto_utils.load_public_key(trust_path.read_text(encoding="ascii"))
    return signing_key, certificate, founder_public_key


def _load_login_secret(name: str):
    path = _login_path(name)
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("group") != GROUP:
        raise SystemExit(f"{path} is for a different GROUP; refusing to use it")
    return int(data["x_M"], 16), int(data["X_M"], 16)


def _save_login_secret(name: str, x_M: int, X_M: int) -> None:
    path = _login_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"group": GROUP, "x_M": format(x_M, "x"),
                                "X_M": format(X_M, "x")}, indent=2), encoding="utf-8")


def _load_next_sequence(name: str) -> int:
    path = _request_state_path(name)
    if not path.exists():
        return 1
    data = json.loads(path.read_text(encoding="utf-8"))
    return int(data.get("next_seq", 1))


def _save_next_sequence(name: str, next_seq: int) -> None:
    path = _request_state_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"next_seq": next_seq}, indent=2), encoding="utf-8")


def authenticate(session, name: str, login_mode: str, log) -> int:
    """Register (if needed) and log in. Returns the server's reported last_seq."""
    status = receive_message(session)
    if not isinstance(status, dict) or status.get("type") != "auth_status":
        raise RuntimeError(f"Expected auth_status, got {status!r}")

    secret = _load_login_secret(name)
    if not status.get("registered"):
        if secret is None:
            x_M, X_M = login_module.register_login_secret(name, P, Q, G)
            _save_login_secret(name, x_M, X_M)
            secret = (x_M, X_M)
        send_message(session, {"type": "register", "X_M": format(secret[1], "x")})
        result = receive_message(session)
        if not isinstance(result, dict) or not result.get("ok"):
            raise RuntimeError(f"Registration failed: {result!r}")
        log.info("registered with the server")
    elif secret is None:
        raise RuntimeError(
            f"Server says {name} is already registered, but no local login secret "
            f"was found at {_login_path(name)}")

    x_M, X_M = secret
    if login_mode == "interactive":
        k, R = login_module.make_interactive_commitment(P, Q, G)
        send_message(session, {"type": "login_start", "mode": "interactive", "R": format(R, "x")})
        challenge = receive_message(session)
        if not isinstance(challenge, dict) or challenge.get("type") != "login_challenge":
            raise RuntimeError(f"Expected login_challenge, got {challenge!r}")
        e = int(challenge["e"], 16)
        z = login_module.make_interactive_response(x_M, k, e, Q)
        send_message(session, {"type": "login_response", "z": format(z, "x")})
    else:
        send_message(session, {"type": "login_start", "mode": "noninteractive"})
        nonce_message = receive_message(session)
        if not isinstance(nonce_message, dict) or nonce_message.get("type") != "login_nonce":
            raise RuntimeError(f"Expected login_nonce, got {nonce_message!r}")
        N = int(nonce_message["N"], 16)
        R, z = login_module.make_noninteractive_response(name, x_M, X_M, N, P, Q, G)
        send_message(session, {"type": "login_response", "R": format(R, "x"), "z": format(z, "x")})

    result = receive_message(session)
    if not isinstance(result, dict) or not result.get("ok"):
        raise RuntimeError(f"Login failed: {result!r}")
    log.info("login accepted (%s), server last_seq=%s", login_mode, result.get("last_seq"))
    return result.get("last_seq", 0)


def send_request(session, name: str, signing_key, seq: int, op: str, body: dict, log) -> dict:
    transcript = request_transcript(GROUP, name, seq, op, body)
    sig = crypto_utils.sign_json(signing_key, transcript)
    send_message(session, {"type": "request", "op": op, "seq": seq, "body": body, "sig": sig})
    result = receive_message(session)
    log.info("request seq=%d op=%s: %s", seq, op, result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury M1 secure member")
    parser.add_argument("--name", default="M1", choices=MEMBER_NAMES)
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", choices=sorted(WEAKNESS_NAMES))
    parser.add_argument("--init-key", action="store_true",
                        help="create this member's own signing key and key request")
    parser.add_argument("--login", choices=["interactive", "noninteractive"], default="interactive")
    parser.add_argument("--op", default="spend")
    parser.add_argument("--amount", type=int, default=50)
    parser.add_argument("--reason", default="pizza")
    parser.add_argument("--seq", type=int, default=None,
                        help="override the normal next sequence for explicit testing")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)

    if args.init_key:
        init_key(args.name, log)
        return

    signing_key, certificate, founder_public_key = _load_identity(args.name)
    session = open_member_session(args.host, args.port, args.name, signing_key, certificate,
                                  founder_public_key, weak=args.weak)
    try:
        last_seq = authenticate(session, args.name, args.login, log)
        if args.seq is not None:
            seq = args.seq
        else:
            seq = max(_load_next_sequence(args.name), last_seq + 1)
        body = {"amount": args.amount, "reason": args.reason}
        send_request(session, args.name, signing_key, seq, args.op, body, log)
        if args.seq is None:
            _save_next_sequence(args.name, seq + 1)
    finally:
        session.close()


if __name__ == "__main__":
    main()
