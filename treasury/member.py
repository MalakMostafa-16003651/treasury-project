"""Member-owned setup, signed channel and both M1 login methods."""
import argparse

from . import channel, login, requests, role_files
from .config import GROUP, HOST, MEMBER_NAMES, SERVER_PORT, validate_group
from .framing import ProtocolError
from .group_params import G, P, Q
from .logging_utils import get_logger
from .network import open_member_session, send_and_receive


def _reply(session, kind):
    message = channel.receive_message(session)
    if message is None:
        raise ProtocolError("Server closed before its reply")
    if message.get("type") == "error":
        raise ProtocolError(f"Server rejected the operation: {message.get('code', 'unknown')}")
    if message.get("type") != kind:
        raise ProtocolError(f"Expected server message {kind}")
    return message


def _challenge(message, key):
    encoded = message.get(key)
    if not isinstance(encoded, str) or not 0 < len(encoded) <= 32:
        raise ProtocolError("Server challenge/nonce has an invalid encoding or range")
    try:
        value = int(encoded, 16)
    except ValueError as exc:
        raise ProtocolError("Server challenge/nonce has an invalid encoding or range") from exc
    if format(value, "x") != encoded or not 0 <= value < (1 << 128):
        raise ProtocolError("Server challenge/nonce has an invalid encoding or range")
    return value


def authenticate(session, name, mode, log):
    status = _reply(session, "auth_status")
    if set(status) != {"type", "registered"} or type(status["registered"]) is not bool:
        raise ProtocolError("Malformed registration status")
    x_M, X_M = role_files.login_secret(name, registered=status["registered"])
    if not status["registered"]:
        channel.send_message(session, {"type": "register", "X_M": format(X_M, "x")})
        if _reply(session, "register_result").get("ok") is not True:
            raise ProtocolError("Registration was not accepted")
    if mode == "interactive":
        k, R = login.make_interactive_commitment(P, Q, G)
        channel.send_message(session, {"type": "login_start", "mode": mode, "R": format(R, "x")})
        e = _challenge(_reply(session, "login_challenge"), "e")
        z = login.make_interactive_response(x_M, k, e, Q)
        channel.send_message(session, {"type": "login_response", "z": format(z, "x")})
        del k
    else:
        channel.send_message(session, {"type": "login_start", "mode": mode})
        N = _challenge(_reply(session, "login_nonce"), "N")
        R, z = login.make_noninteractive_response(name, x_M, X_M, N, P, Q, G)
        channel.send_message(session, {"type": "login_response", "R": format(R, "x"), "z": format(z, "x")})
    result = _reply(session, "login_result")
    if result.get("ok") is not True or type(result.get("last_seq")) is not int or result["last_seq"] < 0:
        raise ProtocolError("Malformed successful login result")
    session.logged_in = True
    log.info("login %s OK using %s; last accepted sequence=%d", name, mode, result["last_seq"])
    return result["last_seq"]


def main():
    parser = argparse.ArgumentParser(description="Treasury M1 member")
    parser.add_argument("--name", choices=MEMBER_NAMES, default="M1")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", choices=["unsigned-handshake", "no-encryption"])
    parser.add_argument("--login", choices=["interactive", "noninteractive"], default="interactive")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--init-key", action="store_true")
    mode.add_argument("--baseline", action="store_true")
    mode.add_argument("--login-only", action="store_true", help="stop after login; no spending request")
    parser.add_argument("--op", default="spend")
    parser.add_argument("--amount", type=int, default=50)
    parser.add_argument("--reason", default="pizza")
    parser.add_argument("--seq", type=int)
    args = parser.parse_args()
    validate_group()
    if not 1 <= args.port <= 65535 or args.amount <= 0 or not args.reason.strip():
        parser.error("require a valid port, positive amount and nonempty reason")
    if args.seq is not None and args.seq < 1:
        parser.error("sequence must be positive")
    if args.baseline and args.weak:
        parser.error("--baseline cannot be combined with a protocol weakness")
    log = get_logger(args.name)
    session = None
    try:
        if args.init_key:
            role_files.init_identity(args.name, log)
            return
        if args.baseline:
            log.warning("cleartext baseline selected; no M1 security")
            log.info("server response: %s", send_and_receive(args.host, args.port,
                     {"type": "hello", "group": GROUP, "name": args.name}))
            return
        private, certificate, founder = role_files.load_identity(args.name)
        session = open_member_session(args.host, args.port, args.name, private, certificate,
                                      founder, weak=args.weak)
        last_seq = authenticate(session, args.name, args.login, log)
        if args.login_only:
            log.info("login-only check complete; no request submitted")
            return
        seq = args.seq if args.seq is not None else max(role_files.next_sequence(args.name), last_seq + 1)
        try:
            request = requests.sign_request(private, GROUP, args.name, seq, args.op,
                                            {"amount": args.amount, "reason": args.reason})
        except NotImplementedError as exc:
            raise ValueError("Kenzy's signed requests are not integrated; use --login-only for now") from exc
        channel.send_message(session, {"type": "request", **request})
        result = _reply(session, "request_result")
        if result.get("ok") is not True or type(result.get("seq")) is not int or result["seq"] != seq:
            raise ProtocolError("Malformed request acceptance")
        role_files.save_next_sequence(args.name, seq + 1)
        log.info("request seq=%d accepted", seq)
    except (OSError, ValueError, ProtocolError) as exc:
        parser.exit(1, f"Member error: {exc}\n")
    finally:
        if session is not None:
            session.close()


if __name__ == "__main__":
    main()
