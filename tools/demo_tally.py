"""Guided M3 tally check (Malak): five members vote, three open only the total.

Runs Lama's real founder setup in a temporary directory (tools.m2_setup),
encrypts five ballots with a local stand-in for Lama's ballot function (the
handout formula c1 = g^r, c2 = g^v * h^r), and tallies them with the real
server side (treasury.tally) and Kiki's real decryption shares. It prints the
server log, so you can show the correct total and that no vote appears in the
clear. Until the vote workflow is merged, this is how to check the tally.

    python -m tools.demo_tally                 # votes 1 0 1 0 1 (3 yes: passes)
    python -m tools.demo_tally --votes 0 1 0 1 0
    python -m tools.demo_tally --decrypt-with M2 M4 M5
"""
import argparse
import logging
from pathlib import Path
import secrets
import sys

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from tools.m2_setup import real_vault  # noqa: E402

from treasury.config import MEMBER_NAMES  # noqa: E402
from treasury.group_params import G, P, Q  # noqa: E402
from treasury.opening import make_decryption_share  # noqa: E402
from treasury.tally import Tally, verify_tally_info  # noqa: E402


def server_logger():
    log = logging.getLogger("demo-tally-server")
    log.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("   [server] %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log.propagate = False
    return log


def encrypt_vote(h, v):
    """Stand-in for Lama's ballot: fresh r, (g^r, g^v * h^r). v and r stay here."""
    r = secrets.randbelow(Q - 1) + 1
    return pow(G, r, P), (pow(G, v, P) * pow(h, r, P)) % P


def main():
    parser = argparse.ArgumentParser(description="Guided M3 tally check")
    parser.add_argument("--votes", type=int, nargs=5, default=[1, 0, 1, 0, 1],
                        metavar="V", help="votes of M1..M5, each 0 or 1")
    parser.add_argument("--decrypt-with", nargs="+", default=["M1", "M3", "M5"],
                        choices=MEMBER_NAMES, metavar="NAME")
    args = parser.parse_args()
    if any(v not in (0, 1) for v in args.votes):
        parser.error("each vote must be 0 or 1")
    with real_vault(3, 5, log=logging.getLogger("demo-tally-founder")) as (vault, shares, _, _):
        h = vault.commitments[0]
        print("Each member encrypts its vote under h and sends only (c1, c2):")
        ballots = {}
        for name, v in zip(MEMBER_NAMES, args.votes):
            ballots[name] = encrypt_vote(h, v)
            c1, c2 = ballots[name]
            print(f"   [{name}] ballot c1={format(c1, 'x')[:8]} c2={format(c2, 'x')[:8]}")
        tally = Tally(1, ballots, vault, logger=server_logger())
        print("Members check the aggregate, then decrypt only the total:")
        verify_tally_info(tally.summary())
        result = None
        for name in args.decrypt_with:
            i = MEMBER_NAMES.index(name) + 1
            d_i, proof = make_decryption_share(shares[i], i, tally.C1, list(vault.commitments))
            result = tally.submit_share(name, tally.id, d_i, proof)
    print(f"\nresult: {result}")
    print(f"expected yes votes: {sum(args.votes)}")


if __name__ == "__main__":
    main()
