"""Milestone 3 vote lifecycle (Kiki): spending request -> vote -> ballots -> close.

Owner: Kiki. This is the server-side workflow that sits between Lama's ballots
(treasury.voting) and Malak's tally (treasury.tally), per docs/M3_INTERFACES.md.

One vote is open at a time. A member's M1 signed ``spend`` request opens a vote
with a fresh number; each member then sends one signed ballot; the vote closes
when every member has voted or a member sends a signed ``close_vote`` request,
and the closed ballot set is frozen into a tally (treasury.tally.Tally). The
tally itself (shares, combining, the total) is Malak's module; this file only
owns the lifecycle and routing.

The server takes the member's name from the authenticated session, never from a
message, and never logs a vote: a ballot's `v` and `r` stay with the member, and
the server log shows only the public `c1`/`c2` prefixes and the voter's name.
"""
from . import channel, crypto_utils, tally, voting
from .config import GROUP, MEMBER_NAMES
from .group_params import valid_group_element
from .requests import RequestRejected
from .vault_opening import OpeningRejected, PublicVault, _hex_int, _short, member_index

OPEN_OP = "spend"
CLOSE_OP = "close_vote"
VOTE_OPS = (OPEN_OP, CLOSE_OP)
VOTE_MESSAGE_TYPES = {"vote_info", "ballot"}


class VoteBox:
    """The server's vote state: the current open vote and the last frozen tally.

    One vote is open at a time. Vote numbers are fresh and never reused within a
    server run (a monotone counter); state is in memory, so a restart abandons
    an open vote, like the M2 opening.
    """

    def __init__(self, vault: PublicVault, *, logger=None, complaints=None):
        self.vault = vault
        self.log = logger
        # Live reference to the opener's complaint record (A6): members whose
        # signed complaint is on file are refused as tally share providers.
        self.complaints = {} if complaints is None else complaints
        self._next_number = 1
        self.vote = None     # the current / most recent vote, or None
        self.tally = None    # the frozen tally.Tally of the closed vote, or None

    def _info(self, message, *args):
        if self.log is not None:
            self.log.info(message, *args)

    # -- lifecycle --

    def check_can_open(self) -> None:
        if self.vote is not None and self.vote["status"] == "open":
            raise OpeningRejected("vote_in_progress",
                                  f"vote {self.vote['number']} is still open")

    def open_vote(self, requester: str, body: dict, seq: int) -> int:
        """Open a vote for an accepted spending request; return its number."""
        self.check_can_open()
        number = self._next_number
        self._next_number += 1
        self.vote = {"number": number,
                     "request": {"name": requester, "amount": body["amount"],
                                 "reason": body["reason"]},
                     "ballots": {}, "voted": [], "status": "open"}
        self.tally = None  # a new vote clears the previous tally
        self._info("vote %d opened for %s's request (spend %d, %s): one signed ballot per "
                   "member, closes when all %d vote or on a signed close_vote",
                   number, requester, body["amount"], body["reason"], self.vault.n)
        return number

    def summary(self) -> dict | None:
        if self.vote is None:
            return None
        return {"vote_number": self.vote["number"], "request": self.vote["request"],
                "status": self.vote["status"], "voted": list(self.vote["voted"])}

    def submit_ballot(self, name: str, public_key, vote_number, c1: int, c2: int,
                      c1_hex: str, c2_hex: str, sig: str) -> dict:
        """Accept one signed ballot: check the vote, signature and no duplicate."""
        if self.vote is None:
            raise OpeningRejected("no_vote", "no vote is open")
        if self.vote["status"] != "open":
            raise OpeningRejected("vote_closed", f"vote {self.vote['number']} is closed")
        if vote_number != self.vote["number"]:
            raise OpeningRejected("wrong_vote", f"ballot is for vote {vote_number!r}")
        # Only members 1..n of this vault vote: with a 2-of-4 vault M5 is not a
        # member, so its ballot must not count (raises not_member).
        member_index(name, self.vault.n)
        if not (valid_group_element(c1) and valid_group_element(c2)):
            raise OpeningRejected("bad_request", "ballot c1/c2 is not a subgroup element")
        transcript = voting.ballot_transcript(GROUP, name, vote_number, c1_hex, c2_hex)
        if not isinstance(sig, str) or not crypto_utils.verify_json(public_key, transcript, sig):
            raise OpeningRejected("bad_signature", "ballot signature does not verify")
        if name in self.vote["voted"]:
            raise OpeningRejected("duplicate_ballot", f"{name} has already voted in vote "
                                  f"{self.vote['number']}")
        self.vote["ballots"][name] = (c1, c2)
        self.vote["voted"].append(name)
        self._info("ballot from %s for vote %d accepted: c1=%s c2=%s sig=%s OK (%d/%d voted); "
                   "the vote itself is never logged", name, self.vote["number"], _short(c1),
                   _short(c2), sig[:8], len(self.vote["voted"]), self.vault.n)
        if len(self.vote["voted"]) >= self.vault.n:
            self._info("all %d members have voted in vote %d; closing automatically",
                       self.vault.n, self.vote["number"])
            self._freeze()
        return {"vote_number": self.vote["number"], "ok": True,
                "voted": len(self.vote["ballots"]), "closed": self.vote["status"] == "closed"}

    def close(self, closer: str) -> dict:
        """Close the open vote (on a signed close_vote request) and freeze it."""
        if self.vote is None or self.vote["status"] != "open":
            raise OpeningRejected("no_vote", "no vote is open to close")
        number = self.vote["number"]
        count = len(self.vote["ballots"])
        self._info("vote %d closed by %s with %d ballot(s)", number, closer, count)
        self._freeze()
        return {"vote_number": number, "ballots": count,
                "tallied": self.tally is not None}

    def _freeze(self) -> None:
        """Freeze the closed ballot set into a tally (Malak's module)."""
        self.vote["status"] = "closed"
        ballots = self.vote["ballots"]
        if not ballots:
            self._info("vote %d closed with no ballots; nothing to tally", self.vote["number"])
            self.tally = None
            return
        self.tally = tally.Tally(self.vote["number"], ballots, self.vault,
                                 logger=self.log, complained=self.complaints)


# --- Message handlers, called by server.py for logged-in sessions ---

def _send_error(session, code: str, reason: str = "") -> None:
    logger = getattr(session, "_logger", None)
    if logger is not None:
        logger.info("vote message from %s: rejected (%s)%s", session.member_name,
                    code, f": {reason}" if reason and reason != code else "")
    channel.send_message(session, {"type": "error", "code": code})


def handle_vote_info(session, message: dict, box: VoteBox) -> None:
    if set(message) != {"type"}:
        _send_error(session, "bad_request")
        return
    summary = box.summary()
    if summary is None:
        channel.send_message(session, {"type": "vote_info", "vote_number": None,
                                       "status": "none", "voted": []})
    else:
        channel.send_message(session, {"type": "vote_info", **summary})


def handle_ballot(session, message: dict, box: VoteBox) -> None:
    """{"type": "ballot", "vote_number", "c1", "c2", "sig"} (Lama's ballot)."""
    if set(message) != {"type", "vote_number", "c1", "c2", "sig"} \
            or not isinstance(message.get("vote_number"), int) \
            or isinstance(message["vote_number"], bool):
        _send_error(session, "bad_request", "malformed ballot fields")
        return
    c1, c2 = _hex_int(message["c1"]), _hex_int(message["c2"])
    if c1 is None or c2 is None:
        _send_error(session, "bad_request", "malformed c1/c2")
        return
    try:
        result = box.submit_ballot(session.member_name, session.peer_public_key,
                                   message["vote_number"], c1, c2, message["c1"],
                                   message["c2"], message.get("sig"))
    except OpeningRejected as exc:
        _send_error(session, exc.code, exc.reason)
        return
    channel.send_message(session, {"type": "ballot_result", **result})


def handle_spend_request(session, message: dict, state, box: VoteBox) -> None:
    """An M1 signed spend request: ledger it, then open a vote on it."""
    name = session.member_name
    logger = getattr(session, "_logger", None)
    seq, sig = message.get("seq"), message.get("sig")
    sig_prefix = sig[:8] if isinstance(sig, str) else "-"
    previous = state.last_sequence(name)
    try:
        box.check_can_open()                       # refuse before touching the ledger
        state.accept_request(name, session.peer_public_key, message)
    except (OpeningRejected, RequestRejected) as exc:
        # Same values as the M1 request log, so a changed or replayed request
        # shows its seq and signature next to the decision.
        if logger is not None:
            logger.info("request %s seq %s spend: sig=%s last_seq=%d; %s, rejected (%s)",
                        name, seq, sig_prefix, previous, exc.reason or exc.code, exc.code)
        channel.send_message(session, {"type": "error", "code": exc.code})
        return
    body = message["body"]
    if logger is not None:
        logger.info("request %s seq %d spend %d (%s): sig=%s signature OK, seq %d > %d, "
                    "added to ledger (%d entries)", name, seq, body["amount"], body["reason"],
                    sig_prefix, seq, previous, len(state.ledger()))
    number = box.open_vote(name, body, seq)
    channel.send_message(session, {"type": "request_result", "ok": True,
                                   "seq": message["seq"], "vote_number": number})


def handle_close_request(session, message: dict, state, box: VoteBox) -> None:
    """An M1 signed close_vote request with body {"vote_number": k}."""
    name = session.member_name
    body = message.get("body")
    number = body.get("vote_number") if isinstance(body, dict) else None
    if box.vote is None or box.vote["status"] != "open":
        _send_error(session, "no_vote", "no vote is open to close")
        return
    if number != box.vote["number"]:
        _send_error(session, "wrong_vote", "close_vote must name the open vote's number")
        return
    try:
        state.accept_request(name, session.peer_public_key, message)
    except RequestRejected as exc:
        _send_error(session, exc.code, exc.reason)
        return
    result = box.close(name)
    channel.send_message(session, {"type": "vote_closed", **result})


def handle_vote_message(session, message: dict, state, box: VoteBox | None,
                        tally_obj) -> None:
    """Route vote_info, ballot, request(op=spend/close_vote) and the tally messages.

    ``tally_obj`` is the frozen tally of the closed vote (box.tally), handled by
    Malak's treasury.tally module.
    """
    if not session.logged_in:
        _send_error(session, "login_required")
        return
    if box is None:
        _send_error(session, "no_vault", "no verified vault is loaded for voting")
        return
    kind = message.get("type")
    if kind in tally.TALLY_MESSAGE_TYPES:
        tally.handle_tally_message(session, message, tally_obj)
    elif kind == "vote_info":
        handle_vote_info(session, message, box)
    elif kind == "ballot":
        handle_ballot(session, message, box)
    elif kind == "request" and message.get("op") == OPEN_OP:
        handle_spend_request(session, message, state, box)
    elif kind == "request" and message.get("op") == CLOSE_OP:
        handle_close_request(session, message, state, box)
    else:
        _send_error(session, "unexpected_message")
