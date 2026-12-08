"""Member-owned setup, signed channel, M1 login, M2 opening and M3 tally.

Milestone 2 adds the member (consent) side of opening the vault: ``--open-vault``
starts an opening with an M1 signed request and contributes this member's own
decryption share; ``--contribute`` adds this member's share to an opening that
is already in progress. Both read only this member's private share file and
produce a verifiable decryption share (treasury.opening.make_decryption_share).
``--check-share`` runs only the share check g^(s_i) == h_i (right after the
founder's setup); when it fails the member sends a signed complaint and refuses
to take part. ``--weak no-share-check`` skips that check (bonus attack A6).

Milestone 3 adds the vote side: ``--vote yes/no`` casts this member's one
signed, encrypted ballot (treasury.voting) for the open vote; ``--close-vote``
closes the open vote with a signed close_vote request, and ``--tally``
contributes this member's decryption share of the *aggregate* ballot
(C_1, C_2), reusing the M2 proof flow, so three members open only the total
and never a single ballot.
"""
import argparse
import re

from . import (channel, crypto_utils, login, opening, requests, role_files, sharing, tally,
              vault_opening, voting)
from .config import GROUP, HOST, MEMBER_NAMES, SERVER_PORT, validate_group
from .framing import ProtocolError
from .group_params import G, P, Q, valid_group_element
from .logging_utils import get_logger
from .network import open_member_session, send_and_receive

_TRANSPORT_WEAK = ("unsigned-handshake", "no-encryption")
_VAULT_WEAK = ("no-proof", "no-share-check")
_HEX = re.compile(r"0|[1-9a-f][0-9a-f]*")
_ID = re.compile(r"[0-9a-f]{64}")
_OPENING_ID = re.compile(r"[0-9a-f]{16}")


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


def _group_element(encoded):
    """Parse a minimal-hex integer from the wire and require a subgroup element."""
    if not isinstance(encoded, str) or not _HEX.fullmatch(encoded):
        raise ProtocolError("Malformed group element on the wire")
    value = int(encoded, 16)
    if not valid_group_element(value):
        raise ProtocolError("Server sent a value outside the order-q subgroup")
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


# --- Milestone 2: the member (consent) side of opening the vault ---

def fetch_vault(session, founder_public_key, log):
    """Ask the server for the vault; verify the founder's commitments locally.

    Returns a dict with t, n, the public commitments, c_1, c_2, the vault_id and
    the active opening (or None). The member never trusts an h_i sent to it: it
    verifies the founder signature on the commitments and recomputes each h_i.
    It also checks vault_id == ciphertext_id(c_1, c_2), so the id it later signs
    names exactly these ciphertext values.
    """
    channel.send_message(session, {"type": "vault_info"})
    info = _reply(session, "vault_info")
    try:
        t, n, commitments = vault_opening.verify_commitment_package(
            info.get("commitments"), founder_public_key)
    except vault_opening.VaultSetupError as exc:
        raise ProtocolError(f"Founder commitments did not verify: {exc}") from exc
    vault = info.get("vault")
    if not isinstance(vault, dict) or set(vault) != {"vault_id", "c1", "c2"}:
        raise ProtocolError("Malformed vault block in vault_info")
    c1, c2 = _group_element(vault["c1"]), _group_element(vault["c2"])
    vault_id = vault["vault_id"]
    if not (isinstance(vault_id, str) and _ID.fullmatch(vault_id)):
        raise ProtocolError("Malformed vault_id")
    if vault_opening.ciphertext_id(c1, c2) != vault_id:
        raise ProtocolError("vault_id does not match (c1, c2); refusing to consent to it")
    opening_summary = info.get("opening")
    log.info("vault info: founder commitments verified (t=%d, n=%d), vault_id=%s, c1=%s; "
             "opening in progress: %s", t, n, vault_id[:8], format(c1, "x")[:8],
             "none" if opening_summary is None
             else opening_summary.get("opening_id", "?")[:8])
    return {"t": t, "n": n, "commitments": commitments, "c1": c1, "c2": c2,
            "vault_id": vault_id, "opening": opening_summary}


def _check_own_share(name, index, share, commitments, log):
    """The handout's share check g^(s_i) == h_i, run by the member itself.

    h_i comes from the founder's public commitments (sharing.verification_key).
    A mismatch means the share this member holds does not fit the commitments:
    the member refuses to take part (check_share_or_complain also sends the
    signed complaint to the server).
    """
    h_i = sharing.verification_key(index, commitments, P, Q)
    if pow(G, share, P) != h_i:
        log.warning("share check FAILED for %s (index %d): g^s_i != h_i; refusing to "
                    "contribute a decryption share", name, index)
        raise ValueError("local share does not match the founder's commitments")
    log.info("share check OK for %s (index %d): g^s_i == h_i = %s", name, index,
             format(h_i, "x")[:8])
    return h_i


def _sequence(args, name, last_seq):
    return args.seq if args.seq is not None else max(role_files.next_sequence(name),
                                                     last_seq + 1)


def send_complaint(session, name, private, vault, seq, log):
    """M1 signed request op=share_complaint naming this vault (A6, secure side).

    The signature and fresh seq make the complaint attributable to this member
    and impossible to replay; the server records it in its ledger.
    """
    body = {"vault_id": vault["vault_id"]}
    request = requests.sign_request(private, GROUP, name, seq, vault_opening.COMPLAINT_OP, body)
    channel.send_message(session, {"type": "request", **request})
    recorded = _reply(session, "complaint_recorded")
    if recorded.get("seq") != seq or recorded.get("vault_id") != vault["vault_id"]:
        raise ProtocolError("Malformed complaint_recorded reply")
    log.warning("signed COMPLAINT sent by %s (seq %d) for vault_id=%s: the founder's share "
                "does not match the commitments; server recorded it", name, seq,
                vault["vault_id"][:8])


def check_share_or_complain(session, args, private, name, index, share, vault, last_seq, log):
    """Share check, or skip it under --weak no-share-check (A6).

    On a mismatch the member sends a signed complaint and refuses (ValueError).
    """
    if args.vault_weak == "no-share-check":
        log.warning("--weak no-share-check: %s SKIPS the check g^s_i == h_i (attack A6); "
                    "a bad share from the founder goes unnoticed", name)
        return
    try:
        _check_own_share(name, index, share, vault["commitments"], log)
    except ValueError:
        seq = _sequence(args, name, last_seq)
        send_complaint(session, name, private, vault, seq, log)
        role_files.save_next_sequence(name, seq + 1)
        raise ValueError(f"{name}'s share does not match the founder's commitments; "
                         "complaint sent, refusing to take part") from None


def start_opening(session, name, private, vault, seq, log):
    """Send the M1 signed open_vault request; return the opening_id."""
    body = {"vault_id": vault["vault_id"]}
    request = requests.sign_request(private, GROUP, name, seq, "open_vault", body)
    channel.send_message(session, {"type": "request", **request})
    started = _reply(session, "open_started")
    opening_id = started.get("opening_id")
    if not (isinstance(opening_id, str) and _OPENING_ID.fullmatch(opening_id)) \
            or started.get("seq") != seq or started.get("vault_id") != vault["vault_id"]:
        raise ProtocolError("Malformed open_started reply")
    log.info("opening %s started by %s (seq %d) over vault_id=%s", opening_id[:8], name,
             seq, vault["vault_id"][:8])
    return opening_id


def contribute_share(session, name, index, share, vault, opening_id, *, vault_weak,
                     cheat, log):
    """Send this member's decryption share (with its proof unless --weak no-proof)."""
    c1, commitments = vault["c1"], vault["commitments"]
    forged = (pow(c1, share, P) * G) % P if cheat else None
    d_i, proof = opening.make_decryption_share(share, index, c1, commitments, d_i=forged)
    message = {"type": "decryption_share", "opening_id": opening_id, "d": format(d_i, "x")}
    if vault_weak == "no-proof":
        log.warning("--weak no-proof: sending d_%d with NO proof (attack A5 setup)", index)
    else:
        message["proof"] = {key: format(value, "x") for key, value in proof.items()}
    if cheat:
        log.warning("A5 cheat: %s sends d_%d * g instead of the honest d_%d", name, index, index)
    channel.send_message(session, message)
    result = _reply(session, "share_result")
    status = result.get("status")
    extra = ", ".join(f"{k}={v}" for k, v in result.items()
                      if k not in ("type", "opening_id", "status"))
    log.info("decryption share from %s: server status=%s%s", name, status,
             f" ({extra})" if extra else "")
    return result


def run_vault(session, args, private, founder, name, last_seq, log):
    """Check-share, open-vault or contribute flow after a successful login."""
    vault = fetch_vault(session, founder, log)
    index, share = role_files.load_share(name)
    if index > vault["n"]:
        raise ValueError(f"{name} holds no share for this vault (n={vault['n']})")
    check_share_or_complain(session, args, private, name, index, share, vault, last_seq, log)
    if getattr(args, "check_share", False):
        if args.vault_weak != "no-share-check":
            log.info("%s's share fits the founder's commitments; ready to take part", name)
        return
    if args.open_vault:
        seq = _sequence(args, name, last_seq)
        opening_id = start_opening(session, name, private, vault, seq, log)
        role_files.save_next_sequence(name, seq + 1)
    else:  # --contribute to an opening already in progress
        active = vault["opening"]
        if not isinstance(active, dict) or "opening_id" not in active:
            raise ValueError("no opening is in progress; a member must run --open-vault first")
        opening_id = active["opening_id"]
    result = contribute_share(session, name, index, share, vault, opening_id,
                              vault_weak=args.vault_weak, cheat=args.cheat, log=log)
    status = result.get("status")
    if status == "opened":
        log.info("vault OPENED: %d members, sha256=%s", len(result.get("members", [])),
                 str(result.get("sha256"))[:16])
    elif status == "failed":
        log.info("vault did NOT open with this set of shares")
    else:
        log.info("share accepted (%s of %s collected); more members must contribute",
                 result.get("accepted"), result.get("t"))


# --- Milestone 3: cast a ballot, close a vote, contribute a tally share ---

def run_ballot(session, args, private, founder, name, log):
    """Cast this member's one signed, encrypted ballot for the open vote.

    Not an M1 signed request (no sequence number): the ballot has its own
    message type and its own signature over
    ["ballot", GROUP, name, vote_number, c1_hex, c2_hex]
    (treasury.voting.ballot_transcript), per docs/M3_INTERFACES.md section 2.
    v and the fresh ElGamal randomness r never leave this function.
    """
    channel.send_message(session, {"type": "vote_info"})
    info = _reply(session, "vote_info")
    number = info.get("vote_number")
    if info.get("status") != "open" or not isinstance(number, int) or isinstance(number, bool):
        raise ValueError("no open vote to cast a ballot for")
    vault = fetch_vault(session, founder, log)
    h = vault["commitments"][0]
    v = 1 if args.vote == "yes" else 0
    c1, c2 = voting.encrypt_vote(v, h, P, Q, G)
    c1_hex, c2_hex = format(c1, "x"), format(c2, "x")
    sig = crypto_utils.sign_json(private, voting.ballot_transcript(
        GROUP, name, number, c1_hex, c2_hex))
    del v, c1, c2
    channel.send_message(session, {"type": "ballot", "vote_number": number,
                                   "c1": c1_hex, "c2": c2_hex, "sig": sig})
    result = _reply(session, "ballot_result")
    if result.get("ok") is not True or result.get("vote_number") != number:
        raise ProtocolError("Malformed ballot_result reply")
    log.info("ballot cast by %s for vote %d (c1=%s c2=%s); the vote itself is never logged",
             name, number, c1_hex[:8], c2_hex[:8])
    return result


def run_close_vote(session, args, private, name, last_seq, log):
    """Close the open vote with an M1 signed close_vote request."""
    channel.send_message(session, {"type": "vote_info"})
    info = _reply(session, "vote_info")
    number = info.get("vote_number")
    if info.get("status") != "open" or not isinstance(number, int) or isinstance(number, bool):
        raise ValueError("no open vote to close")
    seq = _sequence(args, name, last_seq)
    request = requests.sign_request(private, GROUP, name, seq, "close_vote",
                                    {"vote_number": number})
    channel.send_message(session, {"type": "request", **request})
    closed = _reply(session, "vote_closed")
    if closed.get("vote_number") != number:
        raise ProtocolError("Malformed vote_closed reply")
    role_files.save_next_sequence(name, seq + 1)
    log.info("vote %d closed by %s (seq %d): %s ballot(s), tally %s", number, name, seq,
             closed.get("ballots"), "frozen" if closed.get("tallied") else "empty")
    return closed


def run_tally(session, args, private, founder, name, log):
    """Contribute this member's decryption share of the aggregate (C_1, C_2).

    The member recomputes C_1, C_2 and tally_id from the ballots the server
    lists (tally.verify_tally_info), so its share can only ever open this
    aggregate, never a single ballot. It reuses the M2 proof on C_1.
    """
    vault = fetch_vault(session, founder, log)      # founder-verified commitments
    index, share = role_files.load_share(name)
    if index > vault["n"]:
        raise ValueError(f"{name} holds no share for this vault (n={vault['n']})")
    channel.send_message(session, {"type": "tally_info"})
    try:
        info = tally.verify_tally_info(_reply(session, "tally_info"))
    except tally.TallyError as exc:
        raise ProtocolError(f"tally_info did not verify: {exc}") from exc
    if name not in info["ballots"]:
        log.warning("%s's own ballot is not in the frozen set for vote %s", name,
                    info["vote_number"])
    d_i, proof = opening.make_decryption_share(share, index, info["C1"], vault["commitments"])
    channel.send_message(session, {"type": "tally_share", "tally_id": info["tally_id"],
                                   "d": format(d_i, "x"),
                                   "proof": {key: format(value, "x") for key, value in proof.items()}})
    result = _reply(session, "tally_result")
    status = result.get("status")
    if status == "tallied":
        log.info("TALLY for vote %s: %s yes, %s no of %s ballots; request %s (needs T >= %s)",
                 info["vote_number"], result.get("yes"), result.get("no"),
                 result.get("ballots"), "PASSES" if result.get("passed") else "REJECTED",
                 result.get("pass_threshold"))
    elif status == "failed":
        log.info("tally for vote %s FAILED: a ballot was outside {0,1}; no result given",
                 info["vote_number"])
    else:
        log.info("tally share from %s accepted (%s of %s collected); more members must help",
                 name, result.get("accepted"), result.get("t"))
    return result


def main():
    parser = argparse.ArgumentParser(
        description="Treasury member (M1 login/requests, M2 opening, M3 vote)")
    parser.add_argument("--name", choices=MEMBER_NAMES, default="M1")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", choices=_TRANSPORT_WEAK + _VAULT_WEAK)
    parser.add_argument("--login", choices=["interactive", "noninteractive"], default="interactive")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--init-key", action="store_true")
    mode.add_argument("--baseline", action="store_true")
    mode.add_argument("--login-only", action="store_true", help="stop after login; no request")
    mode.add_argument("--open-vault", action="store_true",
                      help="M2: start an opening (signed request) and contribute this member's share")
    mode.add_argument("--contribute", action="store_true",
                      help="M2: contribute this member's share to the opening in progress")
    mode.add_argument("--check-share", action="store_true",
                      help="M2: check g^s_i == h_i after setup; send a signed complaint if not")
    mode.add_argument("--vote", choices=["yes", "no"],
                      help="M3: cast this member's one signed, encrypted ballot for the open vote")
    mode.add_argument("--close-vote", action="store_true", dest="close_vote",
                      help="M3: close the open vote with a signed close_vote request")
    mode.add_argument("--tally", action="store_true",
                      help="M3: contribute this member's decryption share of the vote total")
    parser.add_argument("--cheat", action="store_true",
                        help="A5: send d_i * g instead of the honest share (cheating member)")
    parser.add_argument("--op", default="spend")
    parser.add_argument("--amount", type=int, default=50)
    parser.add_argument("--reason", default="pizza")
    parser.add_argument("--seq", type=int)
    args = parser.parse_args()
    validate_group()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    vault_mode = args.open_vault or args.contribute or args.check_share
    if args.op == "spend" and not vault_mode and (
            args.amount <= 0 or not args.reason.strip()):
        parser.error("a spend request needs a positive amount and a nonempty reason")
    if args.seq is not None and args.seq < 1:
        parser.error("sequence must be positive")
    if args.baseline and args.weak:
        parser.error("--baseline cannot be combined with a protocol weakness")
    if args.cheat and not (args.open_vault or args.contribute):
        parser.error("--cheat only applies to --open-vault or --contribute")
    # The no-proof weakness is a vault weakness: it changes the decryption-share
    # message, not the handshake. Keep the transport secure in that case.
    args.vault_weak = args.weak if args.weak in _VAULT_WEAK else None
    transport_weak = args.weak if args.weak in _TRANSPORT_WEAK else None
    if args.vault_weak == "no-proof" and not (args.open_vault or args.contribute):
        parser.error("--weak no-proof only applies to --open-vault or --contribute")
    if args.vault_weak == "no-share-check" and not vault_mode:
        parser.error("--weak no-share-check only applies to --check-share, --open-vault "
                     "or --contribute")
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
                                      founder, weak=transport_weak)
        last_seq = authenticate(session, args.name, args.login, log)
        if args.login_only:
            log.info("login-only check complete; no request submitted")
            return
        if vault_mode:
            run_vault(session, args, private, founder, args.name, last_seq, log)
            return
        if args.vote is not None:
            run_ballot(session, args, private, founder, args.name, log)
            return
        if args.close_vote:
            run_close_vote(session, args, private, args.name, last_seq, log)
            return
        if args.tally:
            run_tally(session, args, private, founder, args.name, log)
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
        opened = result.get("vote_number")
        log.info("request seq=%d accepted%s", seq,
                 f"; vote {opened} opened for this spending request" if opened else "")
    except (OSError, ValueError, ProtocolError) as exc:
        parser.exit(1, f"Member error: {exc}\n")
    finally:
        if session is not None:
            session.close()


if __name__ == "__main__":
    main()
