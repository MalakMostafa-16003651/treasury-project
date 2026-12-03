"""Mallory: the attacker used only in the Milestone 1 attack demonstrations.

This program exists to prove, in the local course lab, why the handshake must
be signed. Everything runs on 127.0.0.1. Mallory owns no certificate and reads
no other program's private files; she uses only what crosses the wire and the
fresh ephemeral keys she generates herself.

Mandatory attack A1 (unsigned handshake). The member is pointed at Mallory's
port 6000 instead of the server, and Mallory opens her own connection onward to
the real server on port 5050:

    member  --->  Mallory (:6000)  --->  server (:5050)

* Weak run (--weak unsigned-handshake): nobody signs the handshake, so Mallory
  completes a separate handshake with each side. She then holds one channel key
  with the member and another with the server and relays every frame through
  herself in clear text, logging the member's login and requests. With
  --tamper-request she changes the first spend amount but keeps the member's
  original signature, and the server rejects it: she still cannot forge a
  signed request.

* Secure run (no --weak): to read the traffic Mallory must send her own X' to
  the server, so the server's signature covers X', not the X the member sent.
  When Mallory relays the server's reply the member's signature check fails and
  the member closes the connection, so Mallory learns nothing.
"""
import argparse
import json
import socket
import threading

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import crypto_utils
from .channel import SecureChannel, derive_directional_keys
from .config import (HOST, MALLORY_PORT, MEMBER_NAMES, SERVER_PORT,
                     SOCKET_TIMEOUT_SECONDS, validate_group)
from .framing import ProtocolError, recv_frame, recv_json, send_frame, send_json
from .logging_utils import get_logger


def _short(value, keep=8):
    """Shorten long hex values so a whole relayed message fits on one log line."""
    if isinstance(value, dict):
        return {key: _short(item, keep) for key, item in value.items()}
    if isinstance(value, list):
        return [_short(item, keep) for item in value]
    if isinstance(value, str) and len(value) > 2 * keep:
        return value[:keep] + "..."
    return value


def _point_hex(public_key) -> str:
    return public_key.public_bytes(serialization.Encoding.X962,
                                   serialization.PublicFormat.UncompressedPoint).hex()


def _point(encoded: str):
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(encoded))


def _close(*socks) -> None:
    for sock in socks:
        if sock is None:
            continue
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()


# --- A1: separate handshake with each side, then relay frames ---

def _a1_handshake(member_sock, server_sock, log, weak):
    """Run Mallory's two handshakes. Returns (member_channel, server_channel) in
    the weak run, or None when the secure handshake shuts her out."""
    hello = recv_json(member_sock)
    if not isinstance(hello, dict) or set(hello) != {"cert", "X"}:
        raise ProtocolError("member did not start a handshake")
    cert = hello["cert"]
    name = cert.get("name") if isinstance(cert, dict) else None
    if name not in MEMBER_NAMES:
        raise ProtocolError(f"member certificate names {name!r}, not a known member")
    X_member = hello["X"]
    log.info("saw handshake 1 from %s: cert group=%s, X=%s",
             name, cert.get("group"), X_member[:8])

    # Toward the server, Mallory poses as the member with her own X'.
    to_server_priv, to_server_pub = crypto_utils.generate_p256_keypair()
    X_mallory = _point_hex(to_server_pub)
    send_json(server_sock, {"cert": cert, "X": X_mallory})
    log.info("sent handshake 1 to server with %s's cert but HER X'=%s (member's X was %s)",
             name, X_mallory[:8], X_member[:8])

    reply = recv_json(server_sock)
    if not isinstance(reply, dict) or "cert" not in reply or "Y" not in reply:
        raise ProtocolError(f"server refused handshake: {_short(reply)}")
    Y_server = reply["Y"]
    log.info("saw handshake 2 from server: Y=%s, signature=%s",
             Y_server[:8], reply["sig"][:8] if "sig" in reply else "absent")

    if not weak:
        # Secure run: the server signed (X', Y). Relay that reply unchanged;
        # the member verifies the signature over its own X and rejects.
        send_json(member_sock, reply)
        log.info("relayed the server's signed reply to %s; its signature covers X'=%s, "
                 "not the member's X=%s", name, X_mallory[:8], X_member[:8])
        tail = None
        try:
            tail = recv_json(member_sock)
        except (ProtocolError, OSError):
            tail = None
        log.info("member rejected the handshake and sent nothing usable (%s); "
                 "Mallory read no login and no request", _short(tail))
        return None

    # Weak run: no signatures, so Mallory forges her own Y' toward the member.
    to_member_priv, to_member_pub = crypto_utils.generate_p256_keypair()
    Y_mallory = _point_hex(to_member_pub)
    server_cert = reply["cert"]
    send_json(member_sock, {"cert": server_cert, "Y": Y_mallory})
    log.info("sent handshake 2 to %s with the server's cert but HER Y'=%s (server's Y was %s)",
             name, Y_mallory[:8], Y_server[:8])

    final = recv_json(member_sock)
    if not isinstance(final, dict) or final != {}:
        raise ProtocolError(f"unexpected third handshake message from member: {_short(final)}")
    send_json(server_sock, {})
    log.info("relayed the empty third handshake message to the server")

    # Two shared secrets, two key sets. On the member side Mallory is the
    # "server" peer (transcript uses member X and her Y'); on the server side
    # she is the "member" peer (transcript uses her X' and the server Y).
    shared_member = to_member_priv.exchange(ec.ECDH(), _point(X_member))
    m2s_member, s2m_member = derive_directional_keys(shared_member, name, X_member, Y_mallory)
    shared_server = to_server_priv.exchange(ec.ECDH(), _point(Y_server))
    m2s_server, s2m_server = derive_directional_keys(shared_server, name, X_mallory, Y_server)

    # SecureChannel(send_key, receive_key) from Mallory's point of view.
    member_channel = SecureChannel(send_key=s2m_member, receive_key=m2s_member)
    server_channel = SecureChannel(send_key=m2s_server, receive_key=s2m_server)
    log.info("derived both channel key sets; now relaying frames in clear for %s", name)
    return name, member_channel, server_channel


def _relay_member_to_server(name, member_sock, server_sock, member_channel, server_channel,
                            log, tamper, state):
    """member -> server: decrypt, log, optionally tamper the first spend, re-encrypt."""
    try:
        while True:
            frame = recv_frame(member_sock)
            if frame is None:
                break
            message = json.loads(member_channel.decrypt(frame).decode("utf-8"))
            log.info("read %s -> server: %s", name, json.dumps(_short(message), sort_keys=True))
            if (tamper and not state["tampered"] and message.get("type") == "request"
                    and message.get("op") == "spend"
                    and isinstance(message.get("body"), dict)
                    and isinstance(message["body"].get("amount"), int)):
                original = message["body"]["amount"]
                message["body"]["amount"] = original + 1
                state["tampered"] = True
                log.info("TAMPER: changed spend amount %d -> %d but kept the original signature "
                         "%s; the server should reject this", original,
                         message["body"]["amount"], str(message.get("sig"))[:8])
            payload = json.dumps(message, sort_keys=True, separators=(",", ":")).encode("utf-8")
            send_frame(server_sock, server_channel.encrypt(payload))
    except (ProtocolError, OSError, ValueError) as exc:
        log.info("member -> server relay ended: %s", exc)
    finally:
        _close(server_sock)


def _relay_server_to_member(name, member_sock, server_sock, member_channel, server_channel, log):
    """server -> member: decrypt, log, re-encrypt."""
    try:
        while True:
            frame = recv_frame(server_sock)
            if frame is None:
                break
            message = json.loads(server_channel.decrypt(frame).decode("utf-8"))
            log.info("read server -> %s: %s", name, json.dumps(_short(message), sort_keys=True))
            payload = json.dumps(message, sort_keys=True, separators=(",", ":")).encode("utf-8")
            send_frame(member_sock, member_channel.encrypt(payload))
    except (ProtocolError, OSError, ValueError) as exc:
        log.info("server -> %s relay ended: %s", name, exc)
    finally:
        _close(member_sock)


def run_a1(host, listen_port, server_port, log, weak, tamper):
    """Accept one member connection, open one to the server, and run A1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, listen_port))
        listener.listen()
        log.info("A1 proxy listening on %s:%d, forwarding to the server on %s:%d (mode=%s%s)",
                 host, listen_port, host, server_port, "weak unsigned-handshake" if weak
                 else "secure", ", tamper-request" if tamper else "")
        member_sock, address = listener.accept()
    member_sock.settimeout(SOCKET_TIMEOUT_SECONDS)
    log.info("member connected from %s", address)
    server_sock = socket.create_connection((host, server_port), timeout=SOCKET_TIMEOUT_SECONDS)
    try:
        result = _a1_handshake(member_sock, server_sock, log, weak)
        if result is None:
            return
        name, member_channel, server_channel = result
        state = {"tampered": False}
        up = threading.Thread(target=_relay_member_to_server, args=(
            name, member_sock, server_sock, member_channel, server_channel, log, tamper, state))
        down = threading.Thread(target=_relay_server_to_member, args=(
            name, member_sock, server_sock, member_channel, server_channel, log))
        up.start()
        down.start()
        up.join()
        down.join()
        log.info("A1 relay finished for %s", name)
    finally:
        _close(member_sock, server_sock)


def main():
    parser = argparse.ArgumentParser(description="Treasury attack harness (local lab only)")
    parser.add_argument("--attack", required=True, choices=["A1"])
    parser.add_argument("--weak", choices=["unsigned-handshake"],
                        help="omit for the secure comparison run")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--listen-port", type=int, default=MALLORY_PORT)
    parser.add_argument("--server-port", type=int, default=SERVER_PORT)
    parser.add_argument("--member", choices=MEMBER_NAMES, default="M1",
                        help="the member Mallory expects to connect (labelling only)")
    parser.add_argument("--tamper-request", action="store_true",
                        help="change the first spend amount by +1, keeping its signature")
    args = parser.parse_args()
    validate_group()
    log = get_logger("mallory")
    weak = args.weak == "unsigned-handshake"
    log.info("selected %s, weakness=%s, expecting member %s",
             args.attack, args.weak or "none (secure comparison)", args.member)
    try:
        run_a1(args.host, args.listen_port, args.server_port, log, weak, args.tamper_request)
    except KeyboardInterrupt:
        log.info("mallory stopped")
    except (OSError, ProtocolError) as exc:
        parser.exit(1, f"Mallory error: {exc}\n")


if __name__ == "__main__":
    main()
