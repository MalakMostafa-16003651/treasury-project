"""Milestone 1 secure treasury server: handshake, registration, login and
signed requests.

Run ``server --init-key`` once, have the founder issue its certificate, then
run with no flags to serve. See founder.py for certificate issuance.
"""
import argparse
import json
from pathlib import Path

from . import crypto_utils
from . import login as login_module
from . import requests as requests_module
from .channel import receive_message, send_message
from .config import (DATA_DIR, HOST, MEMBER_NAMES, PUBLIC_DIR, SERVER_PORT,
                     WEAKNESS_NAMES, validate_group)
from .logging_utils import get_logger
from .network import serve_sessions
from .requests import ServerState

_AUTH_TYPES = frozenset({"register", "login_start", "login_response"})


def _key_path() -> Path:
    return DATA_DIR / "server" / "signing.key.pem"


def _request_path() -> Path:
    return PUBLIC_DIR / "key-requests" / "server.pub"


def _certificate_path() -> Path:
    return PUBLIC_DIR / "certificates" / "server.json"


def _founder_trust_path() -> Path:
    return PUBLIC_DIR / "founder.pub"


def _state_path() -> Path:
    return DATA_DIR / "server" / "state.json"


def init_key(log) -> None:
    """Create the server's signing key and export its public key request."""
    key_path = _key_path()
    if key_path.exists():
        raise SystemExit(f"Server identity already exists at {key_path}; refusing to overwrite it")
    private_key, public_key = crypto_utils.generate_p256_keypair()
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(crypto_utils.private_key_to_pem(private_key), encoding="ascii")
    request_path = _request_path()
    request_path.parent.mkdir(parents=True, exist_ok=True)
    request_path.write_text(crypto_utils.public_key_to_pem(public_key), encoding="ascii")
    log.info("server key created: private key %s, public key request exported to %s",
             key_path, request_path)
    log.info("ask the founder to run: founder --issue-cert server")


def _load_identity():
    key_path = _key_path()
    cert_path = _certificate_path()
    trust_path = _founder_trust_path()
    if not key_path.exists():
        raise SystemExit(f"No server key at {key_path}; run 'server --init-key' first")
    if not cert_path.exists():
        raise SystemExit(f"No server certificate at {cert_path}; "
                         f"ask the founder to run 'founder --issue-cert server' first")
    if not trust_path.exists():
        raise SystemExit(f"No founder trust key at {trust_path}; copy founder.pub here first")
    signing_key = crypto_utils.load_private_key(key_path.read_text(encoding="ascii"))
    certificate = json.loads(cert_path.read_text(encoding="utf-8"))
    founder_public_key = crypto_utils.load_public_key(trust_path.read_text(encoding="ascii"))
    return signing_key, certificate, founder_public_key


def dispatch(session, state: ServerState) -> None:
    """One session's whole message loop: auth_status, then auth/request routing."""
    login_module.start_auth(session, state)
    while not session.closed:
        message = receive_message(session)
        if message is None:
            return
        msg_type = message.get("type") if isinstance(message, dict) else None
        if msg_type in _AUTH_TYPES:
            login_module.handle_auth_message(session, message, state)
        elif msg_type == "request":
            requests_module.handle_request_message(session, message, state)
        else:
            send_message(session, {"type": "error", "code": "unexpected_message"})


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury M1 secure server")
    parser.add_argument("--name", default="server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", choices=sorted(WEAKNESS_NAMES))
    parser.add_argument("--expect-member", choices=MEMBER_NAMES, default=None)
    parser.add_argument("--init-key", action="store_true",
                        help="create the server's own signing key and key request")
    args = parser.parse_args()
    validate_group()
    logger = get_logger(args.name)

    if args.init_key:
        init_key(logger)
        return

    signing_key, certificate, founder_public_key = _load_identity()
    state = ServerState(_state_path())

    def handler(session) -> None:
        dispatch(session, state)

    serve_sessions(handler, signing_key, certificate, founder_public_key,
                   host=args.host, port=args.port,
                   expected_member=args.expect_member, weak=args.weak, logger=logger)


if __name__ == "__main__":
    main()
