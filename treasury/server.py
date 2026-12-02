"""Secure M1 server entry point; explicit auth-only mode while requests are pending."""
import argparse

from . import channel, login, requests, role_files
from .auth_state import AuthOnlyState
from .config import DATA_DIR, HOST, MEMBER_NAMES, SERVER_PORT, validate_group
from .framing import ProtocolError
from .logging_utils import get_logger
from .network import serve_forever, serve_sessions

_AUTH_TYPES = {"register", "login_start", "login_response"}
_TRANSPORT_MODES = ("unsigned-handshake", "no-encryption")


def handle(message):
    """Retain the original hello only behind the explicit --baseline option."""
    if message.get("type") != "hello":
        return {"ok": False, "error": "unsupported baseline message"}
    return {"ok": True, "type": "hello-ack", "group": message.get("group"),
            "name": message.get("name", "unknown"), "message": "Cleartext TCP/JSON baseline only"}


def session_handler(state, *, auth_only=False):
    def dispatch(session):
        login.start_auth(session, state)
        while not session.closed:
            message = channel.receive_message(session)
            if message is None:
                return
            kind = message.get("type")
            if not isinstance(kind, str):
                raise ProtocolError("Application message type must be text")
            if kind in _AUTH_TYPES:
                login.handle_auth_message(session, message, state)
            elif kind == "request":
                if not session.logged_in:
                    channel.send_message(session, {"type": "error", "code": "login_required"})
                elif auth_only:
                    channel.send_message(session, {"type": "error", "code": "requests_unavailable"})
                else:
                    requests.handle_request_message(session, message, state)
            else:
                channel.send_message(session, {"type": "error", "code": "unexpected_message"})
    return dispatch


def main():
    parser = argparse.ArgumentParser(description="Treasury M1 server")
    parser.add_argument("--name", choices=["server"], default="server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--expect-member", choices=MEMBER_NAMES)
    parser.add_argument("--weak", choices=_TRANSPORT_MODES)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--init-key", action="store_true")
    mode.add_argument("--baseline", action="store_true", help="original cleartext hello only")
    mode.add_argument("--auth-only", action="store_true", help="persistent secure login; no request ledger")
    args = parser.parse_args()
    validate_group()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if args.baseline and args.weak:
        parser.error("--baseline cannot be combined with a protocol weakness")
    log = get_logger("server")
    try:
        if args.init_key:
            role_files.init_identity("server", log)
            return
        if args.baseline:
            log.warning("cleartext baseline selected; no M1 security")
            serve_forever(handle, args.host, args.port, log)
            return
        if args.auth_only:
            state = AuthOnlyState(DATA_DIR / "server" / "auth_only.json")
            log.info("authentication-only mode: spending requests are unavailable")
        else:
            if not callable(getattr(requests, "ServerState", None)) or not callable(
                    getattr(requests, "handle_request_message", None)):
                parser.error("Kenzy's request state/handler is not integrated yet; use --auth-only for login")
            state = requests.ServerState(DATA_DIR / "server" / "state.json")
        private, certificate, founder = role_files.load_identity("server")
        if args.weak:
            log.warning("explicit transport weakness selected: %s", args.weak)
        serve_sessions(session_handler(state, auth_only=args.auth_only), private, certificate,
                       founder, host=args.host, port=args.port,
                       expected_member=args.expect_member, weak=args.weak, logger=log)
    except KeyboardInterrupt:
        log.info("server stopped")
    except (OSError, ValueError, ProtocolError) as exc:
        parser.exit(1, f"Server error: {exc}\n")


if __name__ == "__main__":
    main()
