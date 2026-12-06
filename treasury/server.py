"""Secure server entry point: M1 login and signed requests, M2 vault opening.

An explicit --auth-only mode serves logins without the ledger or the vault.
"""
import argparse

from . import channel, login, requests, role_files, tally, vault_opening, vote
from .auth_state import AuthOnlyState
from .config import DATA_DIR, HOST, MEMBER_NAMES, SERVER_PORT, validate_group
from .framing import ProtocolError
from .logging_utils import get_logger
from .network import serve_forever, serve_sessions

_AUTH_TYPES = {"register", "login_start", "login_response"}
_TRANSPORT_MODES = ("unsigned-handshake", "no-encryption")
_VAULT_MODES = ("no-proof",)


def handle(message):
    """Retain the original hello only behind the explicit --baseline option."""
    if message.get("type") != "hello":
        return {"ok": False, "error": "unsupported baseline message"}
    return {"ok": True, "type": "hello-ack", "group": message.get("group"),
            "name": message.get("name", "unknown"), "message": "Cleartext TCP/JSON baseline only"}


class VaultSlot:
    """Holds the server's VaultOpener, loading the founder's package on first use.

    The founder may run setup after the server starts, so a missing package
    is retried on the next vault message instead of failing at startup.
    """

    def __init__(self, founder_public_key, *, weak=None, logger=None, loader=None):
        self.founder_public_key = founder_public_key
        self.weak = weak
        self.log = logger
        self.loader = loader or vault_opening.load_public_vault
        self.opener = None

    def get(self):
        if self.opener is None:
            try:
                vault = self.loader(self.founder_public_key)
            except vault_opening.VaultSetupError as exc:
                if self.log:
                    self.log.info("vault not available: %s", exc)
                return None
            self.opener = vault_opening.VaultOpener(vault, weak=self.weak, logger=self.log)
            if self.log:
                self.log.info("vault package verified: founder signatures OK, GROUP OK, "
                              "t=%d n=%d, vault_id=%s, h_1..h_%d computed from commitments",
                              vault.t, vault.n, vault.vault_id[:8], vault.n)
        return self.opener


class VoteSlot:
    """Holds the M3 VoteBox, built from the loaded vault on first use (Kiki).

    The vote lifecycle needs the vault key h and the member complaint record, so
    it is created from the same VaultOpener the VaultSlot loads lazily.
    """

    def __init__(self, vault_slot, *, logger=None):
        self.vault_slot = vault_slot
        self.log = logger
        self.box = None

    def get(self):
        if self.box is None:
            opener = self.vault_slot.get()
            if opener is None:
                return None
            self.box = vote.VoteBox(opener.vault, logger=self.log,
                                    complaints=opener.complaints)
        return self.box


def session_handler(state, *, auth_only=False, vault=None, votes=None):
    def dispatch(session):
        login.start_auth(session, state)
        while not session.closed:
            message = channel.receive_message(session)
            if message is None:
                return
            kind = message.get("type")
            if not isinstance(kind, str):
                raise ProtocolError("Application message type must be text")
            op = message.get("op") if kind == "request" else None
            if kind in _AUTH_TYPES:
                login.handle_auth_message(session, message, state)
            elif kind in vault_opening.VAULT_MESSAGE_TYPES or op in vault_opening.VAULT_OPS:
                if auth_only or vault is None:
                    channel.send_message(session, {"type": "error", "code": "requests_unavailable"})
                else:
                    vault_opening.handle_vault_message(session, message, state, vault.get())
            elif kind in vote.VOTE_MESSAGE_TYPES or kind in tally.TALLY_MESSAGE_TYPES \
                    or op in vote.VOTE_OPS:
                box = None if (auth_only or votes is None) else votes.get()
                if box is not None:
                    vote.handle_vote_message(session, message, state, box, box.tally)
                elif op == vote.OPEN_OP and not auth_only:
                    # No vault is set up yet, so there is nothing to vote on: a
                    # spending request is just recorded, the Milestone 1 way.
                    requests.handle_request_message(session, message, state)
                else:
                    channel.send_message(session, {"type": "error", "code": "requests_unavailable"})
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
    parser.add_argument("--weak", choices=_TRANSPORT_MODES + _VAULT_MODES)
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
        transport_weak = args.weak if args.weak in _TRANSPORT_MODES else None
        vault_weak = args.weak if args.weak in _VAULT_MODES else None
        if transport_weak:
            log.warning("explicit transport weakness selected: %s", transport_weak)
        if vault_weak:
            log.warning("explicit vault weakness selected: %s (decryption proofs are NOT checked)",
                        vault_weak)
        vault = None if args.auth_only else VaultSlot(founder, weak=vault_weak, logger=log)
        votes = None if args.auth_only else VoteSlot(vault, logger=log)
        if vault is not None:
            vault.get()
        serve_sessions(session_handler(state, auth_only=args.auth_only, vault=vault, votes=votes),
                       private, certificate, founder, host=args.host, port=args.port,
                       expected_member=args.expect_member, weak=transport_weak, logger=log)
    except KeyboardInterrupt:
        log.info("server stopped")
    except (OSError, ValueError, ProtocolError) as exc:
        parser.exit(1, f"Server error: {exc}\n")


if __name__ == "__main__":
    main()
