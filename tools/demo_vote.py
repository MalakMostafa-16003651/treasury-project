"""Guided M3 integrated demo (Kiki): a private spending vote, end to end.

Runs the whole Milestone 3 workflow in one process on Lama's real founder setup
(tools.m2_setup.real_vault): a member's signed spending request opens a vote,
five members cast signed ballots, the vote closes, and three members open only
the total with the M2 proof. It drives the real server lifecycle
(treasury.vote.VoteBox), the real tally (treasury.tally) and Kiki's real
decryption shares (treasury.opening.make_decryption_share); only the ballot
encryptor stands in for Lama's voting client. The server log is printed, so you
can show the correct total and that no individual vote ever appears in it.

    python -m tools.demo_vote                      # votes 1 0 1 0 1 (3 yes: passes)
    python -m tools.demo_vote --votes 0 1 0 0 0    # 1 yes: rejected
    python -m tools.demo_vote --close-after 3      # close early, tally 3 ballots

The live multi-terminal version (server + members in separate terminals) is in
docs/M3_VOTE_SCRIPT.md and the README; it needs Lama's member voting client.
"""
import argparse
import logging
from pathlib import Path
import secrets
import sys
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from tools.m2_setup import real_vault  # noqa: E402

from treasury import crypto_utils, vote, voting  # noqa: E402
from treasury.config import GROUP, MEMBER_NAMES  # noqa: E402
from treasury.group_params import G, P, Q  # noqa: E402
from treasury.opening import make_decryption_share  # noqa: E402
from treasury.tally import verify_tally_info  # noqa: E402


def server_logger():
    log = logging.getLogger("demo-vote-server")
    log.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("   [server] %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log.propagate = False
    return log


def encrypt_vote(h, v):
    """Stand-in for Lama's ballot: fresh r, (g^r, g^v * h^r). v and r stay local."""
    r = secrets.randbelow(Q - 1) + 1
    return pow(G, r, P), (pow(G, v, P) * pow(h, r, P)) % P


def main():
    parser = argparse.ArgumentParser(description="Guided M3 integrated vote demo")
    parser.add_argument("--votes", type=int, nargs=5, default=[1, 0, 1, 0, 1], metavar="V")
    parser.add_argument("--decrypt-with", nargs="+", default=["M1", "M3", "M5"],
                        choices=MEMBER_NAMES, metavar="NAME")
    parser.add_argument("--close-after", type=int, metavar="K",
                        help="close the vote after K ballots instead of all five")
    args = parser.parse_args()
    if any(v not in (0, 1) for v in args.votes):
        parser.error("each vote must be 0 or 1")

    keys = {name: crypto_utils.generate_p256_keypair() for name in MEMBER_NAMES}
    with real_vault(3, 5, log=logging.getLogger("demo-vote-founder")) as (vault, shares, _, _):
        h = vault.commitments[0]
        box = vote.VoteBox(vault, logger=server_logger())

        print("\nStep 1 - M1 sends a signed spending request; the server opens a vote:")
        number = box.open_vote("M1", {"amount": 500, "reason": "new speakers"}, seq=1)

        print("\nStep 2 - each member encrypts its vote under h and sends a signed ballot:")
        to_cast = list(zip(MEMBER_NAMES, args.votes))
        if args.close_after is not None:
            to_cast = to_cast[:args.close_after]
        for name, v in to_cast:
            c1, c2 = encrypt_vote(h, v)
            c1_hex, c2_hex = format(c1, "x"), format(c2, "x")
            sig = crypto_utils.sign_json(keys[name][0], voting.ballot_transcript(
                GROUP, name, number, c1_hex, c2_hex))
            box.submit_ballot(name, keys[name][1], number, c1, c2, c1_hex, c2_hex, sig)

        if box.vote["status"] != "closed":
            print("\nStep 3 - a member closes the vote with a signed close_vote request:")
            box.close(to_cast[-1][0])

        print("\nStep 4 - three members open ONLY the total (M2 proof on the aggregate):")
        info = verify_tally_info(box.tally.summary())   # members recompute C1, C2, tally_id
        result = None
        for name in args.decrypt_with:
            i = MEMBER_NAMES.index(name) + 1
            d_i, proof = make_decryption_share(shares[i], i, info["C1"], list(vault.commitments))
            result = box.tally.submit_share(name, box.tally.id, d_i, proof)

    cast = len(to_cast)
    print(f"\nresult: {result}")
    print(f"expected yes votes among the {cast} cast: {sum(v for _, v in to_cast)}")
    print("Note: the server log above shows ballots and the final total, never a vote.")


if __name__ == "__main__":
    main()
