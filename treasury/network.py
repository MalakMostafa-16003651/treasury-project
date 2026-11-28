"""Baseline TCP helpers and persistent connections for the M1 channel."""
import socket
from contextlib import closing
from typing import Callable

from .config import HOST, SERVER_PORT, SOCKET_TIMEOUT_SECONDS
from .framing import ProtocolError, recv_json, send_json


def send_and_receive(host: str, port: int, message: dict) -> dict:
    with closing(socket.create_connection((host, port), timeout=SOCKET_TIMEOUT_SECONDS)) as sock:
        send_json(sock, message)
        reply = recv_json(sock)
        if not isinstance(reply, dict):
            raise ConnectionError("Server closed without a JSON response")
        return reply


def serve_forever(handler: Callable[[dict], dict], host: str = HOST,
                  port: int = SERVER_PORT, logger=None) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen()
        if logger:
            logger.info("listening on %s:%d", host, port)
        while True:
            conn, address = listener.accept()
            with conn:
                conn.settimeout(SOCKET_TIMEOUT_SECONDS)
                try:
                    message = recv_json(conn)
                    if message is None:
                        continue
                    if logger:
                        logger.info("received baseline message from %s: %s", address, message)
                    response = handler(message)
                    send_json(conn, response)
                except Exception as exc:
                    if logger:
                        logger.exception("connection from %s failed: %s", address, exc)


def open_member_session(host: str, port: int, member_name: str, signing_key,
                        certificate: dict, founder_public_key, *, weak=None):
    """Connect and handshake once. The caller owns the returned Session.close()."""
    from .channel import member_handshake

    sock = socket.create_connection((host, port), timeout=SOCKET_TIMEOUT_SECONDS)
    try:
        return member_handshake(sock, member_name, signing_key, certificate,
                                founder_public_key, weak=weak)
    except Exception:
        sock.close()
        raise


def handle_session(sock: socket.socket, handler, signing_key, certificate: dict,
                   founder_public_key, *, expected_member=None, weak=None) -> None:
    """Give the application one persistent, verified connection; always close it."""
    from .channel import server_handshake

    session = None
    try:
        sock.settimeout(SOCKET_TIMEOUT_SECONDS)
        session = server_handshake(sock, signing_key, certificate, founder_public_key,
                                   expected_member=expected_member, weak=weak)
        handler(session)
    finally:
        if session is not None:
            session.close()
        else:
            sock.close()


def serve_sessions(handler, signing_key, certificate: dict, founder_public_key,
                   *, host: str = HOST, port: int = SERVER_PORT,
                   expected_member=None, weak=None, logger=None) -> None:
    """Handle a member's whole session before accepting the next connection.

    Application handlers call start_auth and dispatch auth/request messages.
    They must return when receive_message returns None. This sequential loop
    keeps one owner per channel; concurrent sessions can be added separately.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen()
        if logger:
            logger.info("listening for M1 sessions on %s:%d", host, port)
        while True:
            conn, address = listener.accept()
            try:
                handle_session(conn, handler, signing_key, certificate,
                               founder_public_key, expected_member=expected_member, weak=weak)
            except (OSError, ProtocolError) as exc:
                if logger:
                    logger.warning("connection from %s rejected: %s", address, exc)
