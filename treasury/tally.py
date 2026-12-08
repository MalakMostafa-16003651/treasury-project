"""Milestone 3 server side: aggregate the accepted ballots and tally them.

Owner: Malak. Lama's ballots and Kiki's vote workflow talk to this module only
through the formats in docs/M3_INTERFACES.md.

A ballot for vote k is an ElGamal encryption of g^v under the vault key h:
    c_1 = g^r,   c_2 = g^v * h^r      (mod p),  v in {0, 1}
Multiplying the accepted ballots adds the votes in the exponent:
    C_1 = prod c_1 = g^(sum r),   C_2 = prod c_2 = g^(sum v) * h^(sum r)
so (C_1, C_2) encrypts g^T with T = sum v, the number of yes votes.

Flow on the server, after Kiki's workflow has accepted the signed ballots:

  1. freeze        Tally(vote_number, {name: (c_1, c_2)}, vault) multiplies the
                   accepted ballots into (C_1, C_2) once. No ballot can be added
                   afterwards. tally_id = SHA-256(["tally", GROUP, k, C_1, C_2])
                   names exactly this aggregate.
  2. tally_info    members read the aggregate and the ballots it was made from,
                   so each can recompute C_1, C_2 and tally_id itself.
  3. tally_share   each agreeing member sends d_i = C_1^(s_i) with the M2
                   Chaum-Pedersen proof. The server checks it with the same
                   code as the vault opening (vault_opening.judge_share) and
                   counts only shares that pass, once per member.
  4. at t shares   the M2 combiner gives g^T = C_2 / C_1^s without forming s.
                   The server finds T by trying 0, 1, ..., k (k = number of
                   ballots) and the request passes iff T >= 3.

Only the aggregate is ever decrypted: a share is checked against C_1, so a
share for one member's own c_1 fails the proof. Nothing here sees v or r, and
nothing logs a vote; the log shows public values and the final total only.
"""
import hashlib

from . import channel
from .config import GROUP, MEMBER_NAMES
from .encoding import canonical_json
from .group_params import G, P, Q, valid_group_element
from .opening import threshold_decrypt
from .sharing import lagrange_coefficient, verification_key
from .vault_opening import (OpeningRejected, PublicVault, _hex_int, _short, judge_share,
                            member_index, parse_proof)

# The handout's rule: the spending request passes if T is at least 3. This is
# deliberately NOT the threshold t: with other values of t and n the team
# keeps 3 yes votes as the rule unless the TA says otherwise.
PASS_THRESHOLD = 3
TALLY_MESSAGE_TYPES = {"tally_info", "tally_share"}
_ID_HEX = set("0123456789abcdef")


class TallyError(ValueError):
    """The ballots cannot be tallied (none, or a value outside the group)."""


def aggregate_ballots(ballots) -> tuple[int, int]:
    """C_1 = prod c_1 and C_2 = prod c_2 (mod p) over the accepted ballots.

    Every c_1 and c_2 must be a subgroup element (1 < u < p, u^q = 1). The
    product of subgroup elements is again one; C_1 = 1 would need sum r = 0
    (mod q), which happens with negligible probability and is refused, since
    a tally under it could not be decrypted with proofs.
    """
    pairs = list(ballots)
    if not pairs:
        raise TallyError("no accepted ballots to tally")
    C1 = C2 = 1
    for pair in pairs:
        if not (isinstance(pair, (tuple, list)) and len(pair) == 2):
            raise TallyError("a ballot must be a (c1, c2) pair")
        c1, c2 = pair
        if not (valid_group_element(c1) and valid_group_element(c2)):
            raise TallyError("ballot value outside the order-q subgroup")
        C1, C2 = (C1 * c1) % P, (C2 * c2) % P
    if C1 == 1 or C2 == 1:
        raise TallyError("aggregate is the identity; cannot tally it")
    return C1, C2


def tally_id(vote_number: int, C1: int, C2: int) -> str:
    """SHA-256 of canonical ["tally", GROUP, vote_number, C_1, C_2], in hex.

    It binds every decryption share to this vote and this exact aggregate.
    """
    if not (isinstance(vote_number, int) and not isinstance(vote_number, bool)
            and vote_number >= 1):
        raise TallyError("vote number must be a positive integer")
    item = ["tally", GROUP, vote_number, format(C1, "x"), format(C2, "x")]
    return hashlib.sha256(canonical_json(item)).hexdigest()


def find_total(gT: int, max_total: int) -> int | None:
    """Return T in 0..max_total with g^T == gT (mod p), or None.

    T is at most the number of ballots, so trying every value is instant.
    None means no honest tally gives this value (for example a member
    encrypted a v outside {0, 1}); the caller must fail safely.
    """
    value = 1
    for T in range(max_total + 1):
        if value == gT:
            return T
        value = (value * G) % P
    return None


def passes(T: int) -> bool:
    return T >= PASS_THRESHOLD


def verify_tally_info(info: dict) -> dict:
    """Member side: recompute the aggregate and tally_id from tally_info.

    Returns {"vote_number", "tally_id", "C1", "C2", "ballots"} with integers,
    or raises TallyError if the server's aggregate or id does not match the
    ballots it lists. A member uses this before sending its decryption share,
    so its share can only ever open this aggregate.
    """
    if not isinstance(info, dict):
        raise TallyError("tally_info must be an object")
    ballots = info.get("ballots")
    if not isinstance(ballots, dict) or not ballots:
        raise TallyError("tally_info lists no ballots")
    pairs = {}
    for name, ballot in ballots.items():
        if name not in MEMBER_NAMES or not isinstance(ballot, dict) or set(ballot) != {"c1", "c2"}:
            raise TallyError("malformed ballot in tally_info")
        c1, c2 = _hex_int(ballot["c1"]), _hex_int(ballot["c2"])
        if c1 is None or c2 is None:
            raise TallyError("malformed ballot in tally_info")
        pairs[name] = (c1, c2)
    C1, C2 = aggregate_ballots(pairs.values())
    if _hex_int(info.get("C1")) != C1 or _hex_int(info.get("C2")) != C2:
        raise TallyError("C1/C2 is not the product of the listed ballots")
    vote_number = info.get("vote_number")
    expected = tally_id(vote_number, C1, C2)
    if info.get("tally_id") != expected:
        raise TallyError("tally_id does not match this vote and aggregate")
    return {"vote_number": vote_number, "tally_id": expected, "C1": C1, "C2": C2,
            "ballots": pairs}


class Tally:
    """One frozen tally: the aggregate of a vote's accepted ballots.

    Created once by the vote workflow when it closes the vote. ``ballots`` maps
    member name to its accepted (c_1, c_2); they are copied, so the set cannot
    change afterwards. ``complained`` are members whose signed share complaint
    (A6) is on record; their shares are refused as in the vault opening.
    """

    def __init__(self, vote_number: int, ballots: dict, vault: PublicVault, *,
                 logger=None, complained=()):
        if not isinstance(ballots, dict):
            raise TallyError("ballots must map member name to (c1, c2)")
        for name in ballots:
            member_index(name, vault.n)   # only members 1..n of this vault vote
        self.vote_number = vote_number
        self.ballots = {name: tuple(ballots[name]) for name in sorted(ballots)}
        self.C1, self.C2 = aggregate_ballots(self.ballots.values())
        self.id = tally_id(vote_number, self.C1, self.C2)
        self.vault = vault
        self.t = vault.t
        self.h = {i: verification_key(i, list(vault.commitments), P, Q)
                  for i in range(1, vault.n + 1)}
        self.complained = set(complained)
        self.log = logger
        self.shares = {}
        self.rejected = []
        self.result = None
        self._info("tally for vote %d frozen: %d ballots from %s; C1=%s C2=%s "
                   "(products of the ballots, no ballot is decrypted), tally_id=%s; "
                   "need t=%d verified shares", vote_number, len(self.ballots),
                   ",".join(self.ballots), _short(self.C1), _short(self.C2), self.id[:8], self.t)

    def _info(self, message, *args):
        if self.log is not None:
            self.log.info(message, *args)

    def summary(self) -> dict:
        """The public view sent as tally_info (all integers as hex)."""
        return {"vote_number": self.vote_number, "tally_id": self.id,
                "C1": format(self.C1, "x"), "C2": format(self.C2, "x"),
                "ballots": {name: {"c1": format(c1, "x"), "c2": format(c2, "x")}
                            for name, (c1, c2) in self.ballots.items()},
                "t": self.t, "accepted": sorted(self.shares), "result": self.result}

    def submit_share(self, name: str, tally_ref, d_i: int, proof: dict | None) -> dict:
        """Check one member's d_i = C_1^(s_i); count it only if its proof holds."""
        if self.result is not None:
            raise OpeningRejected("tally_closed", "this tally already has its result")
        if tally_ref != self.id:
            raise OpeningRejected("wrong_tally", f"share is for tally {tally_ref!r}")
        i = member_index(name, self.vault.n)
        if name in self.complained:
            raise OpeningRejected("complained", f"{name} complained that its share is bad")
        if i in self.shares:
            raise OpeningRejected("duplicate_share", f"{name} already gave a share")
        if name in self.rejected:
            raise OpeningRejected("excluded", f"{name}'s proof already failed in this tally")
        if not valid_group_element(d_i):
            raise OpeningRejected("bad_request", "d_i is not a subgroup element")
        reason = judge_share(self._info, name, i, self.C1, self.h[i], d_i, proof,
                             len(self.shares), self.t)
        if reason is not None:
            self.rejected.append(name)
            raise OpeningRejected("invalid_proof", reason)
        self.shares[i] = d_i
        if len(self.shares) < self.t:
            return {"status": "accepted", "accepted": len(self.shares), "t": self.t}
        return self._finish()

    def _finish(self) -> dict:
        S = sorted(self.shares)[:self.t]
        lambdas = ", ".join(f"lambda_{i}={_short(lagrange_coefficient(i, S, Q))}" for i in S)
        members = ",".join(MEMBER_NAMES[i - 1] for i in S)
        self._info("combining %d tally shares from S={%s}: %s; D = prod d_i^lambda_i, "
                   "g^T = C2 * D^-1 (s is never computed)", self.t, members, lambdas)
        gT = threshold_decrypt(self.C1, self.C2, {i: self.shares[i] for i in S}, self.t, P, Q)
        count = len(self.ballots)
        T = find_total(gT, count)
        if T is None:
            self._info("TALLY for vote %d FAILED: g^T=%s is not g^0..g^%d. Every share had a "
                       "valid proof, so some ballot encrypted a v outside {0, 1}; no result "
                       "is given", self.vote_number, _short(gT), count)
            self.result = {"status": "failed", "members": S, "ballots": count}
            return dict(self.result)
        passed = passes(T)
        self._info("TALLY for vote %d: g^T=%s matched by trying 0..%d -> T=%d yes, %d no of "
                   "%d ballots; spending request %s (needs T >= %d)", self.vote_number,
                   _short(gT), count, T, count - T, count,
                   "PASSES" if passed else "is REJECTED", PASS_THRESHOLD)
        self.result = {"status": "tallied", "members": S, "ballots": count, "yes": T,
                       "no": count - T, "passed": passed, "pass_threshold": PASS_THRESHOLD}
        return dict(self.result)


# --- Message handlers, called by the vote workflow for logged-in sessions ---

def _send_error(session, code: str, reason: str = "") -> None:
    logger = getattr(session, "_logger", None)
    if logger is not None:
        logger.info("tally message from %s: rejected (%s)%s", session.member_name,
                    code, f": {reason}" if reason and reason != code else "")
    channel.send_message(session, {"type": "error", "code": code})


def handle_tally_info(session, message: dict, tally: Tally) -> None:
    if set(message) != {"type"}:
        _send_error(session, "bad_request")
        return
    channel.send_message(session, {"type": "tally_info", **tally.summary()})


def handle_tally_share(session, message: dict, tally: Tally) -> None:
    """{"type": "tally_share", "tally_id", "d", "proof": {"T1", "T2", "z"}}.

    The proof is always required: M3 has no weak mode for decryption shares.
    """
    tally_ref = message.get("tally_id")
    if set(message) != {"type", "tally_id", "d", "proof"} or not (
            isinstance(tally_ref, str) and len(tally_ref) == 64 and set(tally_ref) <= _ID_HEX):
        _send_error(session, "bad_request")
        return
    d_i, proof = _hex_int(message["d"]), parse_proof(message["proof"])
    if d_i is None or proof is None:
        _send_error(session, "bad_request", "malformed d or proof")
        return
    try:
        result = tally.submit_share(session.member_name, tally_ref, d_i, proof)
    except OpeningRejected as exc:
        _send_error(session, exc.code, exc.reason)
        return
    channel.send_message(session, {"type": "tally_result", "tally_id": tally.id, **result})


def handle_tally_message(session, message: dict, tally: Tally | None) -> None:
    """Route tally_info and tally_share. ``tally`` is the frozen tally of the
    current vote, or None while no vote has been closed."""
    if not session.logged_in:
        _send_error(session, "login_required")
        return
    if tally is None:
        _send_error(session, "no_tally", "no vote has been closed for tallying")
        return
    kind = message.get("type")
    if kind == "tally_info":
        handle_tally_info(session, message, tally)
    elif kind == "tally_share":
        handle_tally_share(session, message, tally)
    else:
        _send_error(session, "unexpected_message")
