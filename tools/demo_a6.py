"""Guided A6 demo: the dishonest founder (--weak no-share-check), four steps.

A6 is the team's one bonus attack. This runner follows the four steps of the
Overview with the real program logic and the real server decision logs:

  1. goal and weakness: the founder gives M4 a share f(4) + 1 that does not
     match the published commitments; with --weak no-share-check members skip
     the check g^(s_i) == h_i, so M4 does not notice;
  2. run with the weakness: two openings that use M4;
  3. the damage: every opening that uses M4 fails (its decryption proof cannot
     match h_4), and the server blames M4 although the founder cheated;
  4. secure version: M4's share check fails right after setup, M4 sends a
     signed complaint, the server logs it in the ledger and excludes M4, and
     the vault opens without M4.

It runs Lama's real founder.setup_vault (with --cheat-share M4) in a temporary
directory, Kiki's real member share check and decryption share, and Malak's
real server handlers and opening state. Nothing under runtime/ is touched.

    python -m tools.demo_a6            # interactive, pauses between steps
    python -m tools.demo_a6 --auto     # no pauses (self-check)

The live, separate-terminal version is in the README (M2, attack A6).
"""
import argparse
import logging
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from tools.m2_setup import real_vault  # noqa: E402

from treasury import crypto_utils, requests, vault_opening  # noqa: E402
from treasury.config import GROUP  # noqa: E402
from treasury.group_params import G, P, Q  # noqa: E402
from treasury.opening import make_decryption_share  # noqa: E402
from treasury.sharing import verification_key  # noqa: E402


def banner(title):
    line = "=" * 70
    print(f"\n{line}\n  {title}\n{line}", flush=True)


def pause(auto, prompt="Press Enter to continue..."):
    if not auto:
        input(f"\n>>> {prompt}")


def logger(name, prefix):
    log = logging.getLogger(f"demo-a6-{name}")
    log.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter(f"   [{prefix}] %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log.propagate = False
    return log


def share_check(vault, shares, i):
    """The member's own check: g^(s_i) == h_i, with h_i from the commitments."""
    h_i = verification_key(i, list(vault.commitments), P, Q)
    ok = pow(G, shares[i], P) == h_i
    print(f"   [M{i}] share check g^s_{i} == h_{i} (h_{i}={format(h_i, 'x')[:8]}): "
          f"{'OK' if ok else 'FAILED'}", flush=True)
    return ok


def submit(opener, vault, shares, i):
    d_i, proof = make_decryption_share(shares[i], i, vault.c1, list(vault.commitments))
    print(f"   [M{i}] sends d_{i} with its proof", flush=True)
    try:
        return opener.submit_share(f"M{i}", opener.opening["id"], d_i, proof)
    except vault_opening.OpeningRejected as exc:
        print(f"   [M{i}] REJECTED by the server: {exc.code}", flush=True)
        return {"status": "rejected", "code": exc.code}


def weak_run(auto):
    banner("STEP 1 - Goal and weakness (A6, dishonest founder)")
    print("The founder deals the shares. A dishonest founder gives M4 the share")
    print("f(4) + 1, which does not match the commitments it publishes. With")
    print("--weak no-share-check the members skip g^(s_i) == h_i, so M4 does not")
    print("notice. Every opening that needs M4 will then fail.")
    pause(auto, "Press Enter to run the WEAK version (members skip the share check)")

    banner("STEP 2 - Weak run: founder --cheat-share M4, members --weak no-share-check")
    with real_vault(3, 5, cheat_share="M4", log=logger("founder", "founder")) as \
            (vault, shares, _, out):
        print("   [M4] --weak no-share-check: share check SKIPPED, M4 notices nothing")
        opener = vault_opening.VaultOpener(vault, logger=logger("server", "server"),
                                           output_path=out)
        results = []
        for requester, members in (("M1", (1, 4, 5)), ("M2", (2, 4, 5))):
            print(f"\n   Opening with M{', M'.join(map(str, members))}:")
            opener.start(requester, len(results) + 1)
            for i in members:
                result = submit(opener, vault, shares, i)
            results.append(opener.summary())
            print(f"   -> still waiting: accepted {opener.summary()['accepted']} of t=3; "
                  "M4's share never counts")
            opener.opening = None   # the members give up on this opening

    banner("STEP 3 - The damage")
    print("   Neither opening that used M4 could finish: M4's honest-looking proof")
    print("   fails g^z = T1*h_4^e, because its share does not match h_4. The server")
    print("   names M4 as the cheater, but M4 did nothing wrong: the founder did,")
    print("   and nobody checked the share when it was dealt.")
    pause(auto, "Press Enter to run the SECURE version (share check on)")


def secure_run(auto):
    banner("STEP 4 - Secure version: M4's check fails at setup, its complaint is logged")
    with real_vault(3, 5, cheat_share="M4", log=logger("founder", "founder")) as \
            (vault, shares, plaintext, out), tempfile.TemporaryDirectory() as tmp:
        server_log = logger("server", "server")
        opener = vault_opening.VaultOpener(vault, logger=server_log, output_path=out)
        state = requests.ServerState(Path(tmp) / "state.json")
        private, public = crypto_utils.generate_p256_keypair()
        state.register("M4", pow(G, 1004, P))
        if not share_check(vault, shares, 4):
            print("   [M4] sends a SIGNED complaint (M1 signed request, op share_complaint)")
            complaint = {"type": "request", **requests.sign_request(
                private, GROUP, "M4", 1, vault_opening.COMPLAINT_OP,
                {"vault_id": vault.vault_id})}
            session = SimpleNamespace(member_name="M4", peer_public_key=public,
                                      logged_in=True, _logger=server_log)
            with patch.object(vault_opening.channel, "send_message",
                              lambda _s, reply: print(f"   [M4] server reply: {reply['type']}")):
                vault_opening.handle_vault_message(session, complaint, state, opener)
            entry = state.ledger()[-1]
            print(f"   ledger: {entry['name']} op={entry['op']} seq={entry['seq']} "
                  f"vault_id={entry['body']['vault_id'][:8]}")
            print("   [M4] refuses to take part in openings of this vault")

        print("\n   Opening with M1, M2, M5 (M4 is out):")
        opener.start("M1", 1)
        for i in (1, 2):
            submit(opener, vault, shares, i)
        print("   (if M4 still tried, the server would answer:)")
        submit(opener, vault, shares, 4)
        result = submit(opener, vault, shares, 5)
        print(f"\n   result: {result['status']} with members {result.get('members')}")
        opened = out.read_bytes() if out.exists() else b""
    print(f"   file recovered == original: {opened == plaintext}")
    banner("DONE - weak: openings with M4 fail; secure: M4 complains at setup")
    print("What stops it: each member checks g^(s_i) == h_i = prod C_j^(i^j) as soon")
    print("as it gets its share. A share off by anything fails the check, so a bad")
    print("dealing is caught at setup, and the signed complaint (in the ledger)")
    print("shows the founder dealt a bad share instead of blaming M4 later.")


def main():
    parser = argparse.ArgumentParser(description="Guided A6 demo (dishonest founder)")
    parser.add_argument("--auto", action="store_true", help="skip the pauses (self-check)")
    parser.add_argument("--weak-only", action="store_true")
    parser.add_argument("--secure-only", action="store_true")
    args = parser.parse_args()
    try:
        if not args.secure_only:
            weak_run(args.auto)
        if not args.weak_only:
            secure_run(args.auto)
    except KeyboardInterrupt:
        print("\ninterrupted")


if __name__ == "__main__":
    main()
