"""Milestone 3 encrypted yes/no ballots.

Ownership: Lama (docs/M3_INTERFACES.md section 2). ballot_transcript is
shared infrastructure Kiki's treasury/vote.py already calls directly for the
server-side signature check; encrypt_vote and verify_ballot are the member
side and a reusable equivalent of that same check.
"""
import secrets

from . import crypto_utils
from .config import GROUP
from .group_params import valid_group_element


def _valid_group_element(u: int, p: int, q: int) -> bool:
    return isinstance(u, int) and not isinstance(u, bool) and 1 < u < p and pow(u, q, p) == 1


def encrypt_vote(vote: int, public_key: int, p: int, q: int, g: int) -> tuple[int, int]:
    """ElGamal-style encryption of v in {0,1} under h=public_key: (g^r, g^v*h^r).

    r is fresh from secrets every call; v and r stay with the caller, only
    (c1, c2) are sent. public_key is the vault key h = C_0 from the founder's
    signed commitments, never a per-member key. p, q, g are passed in (not
    the fixed group_params constants) so this also works for the examiner's
    alternate group sizes, like the M1/M2 pure math helpers.
    """
    if isinstance(vote, bool) or vote not in (0, 1):
        raise ValueError("vote must be 0 (no) or 1 (yes)")
    if not _valid_group_element(public_key, p, q):
        raise ValueError("public_key must be a subgroup element")
    r = secrets.randbelow(q - 1) + 1
    c1 = pow(g, r, p)
    c2 = (pow(g, vote, p) * pow(public_key, r, p)) % p
    return c1, c2


def ballot_transcript(group: str, member_name: str, vote_number: int,
                      c1: int, c2: int) -> list:
    return ["ballot", group, member_name, vote_number, c1, c2]


def verify_ballot(public_key, member_name: str, vote_number: int, c1: int, c2: int,
                  sig: str) -> bool:
    """Verify one ballot's subgroup membership and its member signature.

    This is the same check treasury.vote.VoteBox.submit_ballot makes
    server-side, exposed here for reuse (e.g. a member re-checking its own
    ballot before sending, or a test/demo script). It does not enforce the
    vote being open or one ballot per member: VoteBox owns that bookkeeping.
    Malformed input is rejected rather than raised.
    """
    if not (valid_group_element(c1) and valid_group_element(c2)):
        return False
    if not isinstance(vote_number, int) or isinstance(vote_number, bool):
        return False
    transcript = ballot_transcript(GROUP, member_name, vote_number,
                                   format(c1, "x"), format(c2, "x"))
    return isinstance(sig, str) and crypto_utils.verify_json(public_key, transcript, sig)
