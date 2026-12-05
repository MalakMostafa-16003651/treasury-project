"""Guided A5 demo: the cheating member (--weak no-proof), four steps (local lab).

A5 is the mandatory Milestone 2 attack. This runner shows the four steps the
Overview asks for, with the real program logic and real server decision logs:

  1. goal and weakness;
  2. run with the weakness (--weak no-proof): members send d_i with no proof,
     M3 sends d_3 * g, the vault does not open and nobody can tell who cheated;
  3. the damage (the opening fails, no attribution);
  4. secure version: M3's proof fails, the server rejects M3 and opens the vault
     with a replacement member.

It drives Kiki's real member side (treasury.opening.make_decryption_share) and
Malak's real server side (treasury.vault_opening.VaultOpener), so the proof
checks, combining and logs are the production ones. Only Lama's founder setup
and file format are stood in for locally (tests/m2_fixtures.py), because the
founder's on-disk vault package and treasury.vault are not merged yet; the
server's opening decisions you see here are exactly the real ones.

    python -m tools.demo_a5            # interactive, pauses between steps
    python -m tools.demo_a5 --auto     # no pauses (self-check)

The live, separate-terminal version (once Lama's founder M2 setup and
treasury.vault are merged) is in docs/M2_A5_SCRIPT.md and the README.
"""
import argparse
import logging
from pathlib import Path
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests"))

from m2_fixtures import decrypt_file, make_vault  # noqa: E402  (local demo double for Lama)

from treasury import vault_opening  # noqa: E402
from treasury.group_params import G, P  # noqa: E402
from treasury.opening import make_decryption_share  # noqa: E402


def banner(title):
    line = "=" * 70
    print(f"\n{line}\n  {title}\n{line}", flush=True)


def pause(auto, prompt="Press Enter to continue..."):
    if not auto:
        input(f"\n>>> {prompt}")


def server_logger():
    """A logger that prints the server's real opening decisions to the screen."""
    log = logging.getLogger("server")
    log.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("   [server] %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log.propagate = False
    return log


def member_share(vault, shares, i, *, cheat):
    """What member Mi puts on the wire: its decryption share and (secure) proof."""
    forged = (pow(vault.c1, shares[i], P) * G) % P if cheat else None
    return make_decryption_share(shares[i], i, vault.c1,
                                 list(vault.commitments), d_i=forged)


def submit(opener, vault, shares, i, *, cheat=False, with_proof=True):
    d_i, proof = member_share(vault, shares, i, cheat=cheat)
    note = " (cheating: d_3 * g)" if cheat else ""
    note += "" if with_proof else " [no proof]"
    print(f"   [M{i}] sends d_{i}{note}", flush=True)
    opening_id = opener.opening["id"]
    try:
        result = opener.submit_share(f"M{i}", opening_id, d_i, proof if with_proof else None)
        return result
    except vault_opening.OpeningRejected as exc:
        print(f"   [M{i}] REJECTED by the server: {exc.code}", flush=True)
        return {"status": "rejected", "code": exc.code}


def weak_run(auto):
    banner("STEP 1 - Goal and weakness (A5, cheating member)")
    print("Any 3 of the 5 members open the vault together. With --weak no-proof a")
    print("member may send its decryption share d_i with NO proof. The cheater M3")
    print("sends d_3 * g instead of d_3. We will see the vault fail to open with")
    print("nobody able to say who cheated, then see the proof catch M3.")
    pause(auto, "Press Enter to run the WEAK version (no proofs)")

    banner("STEP 2 - Weak run: M1, M3 (cheating), M5, no proofs")
    vault, shares, _ = make_vault(3, 5)
    opener = vault_opening.VaultOpener(vault, weak="no-proof", decrypt_file=decrypt_file,
                                       logger=server_logger(), output_path=None)
    opener.start("M1", 1)
    submit(opener, vault, shares, 1, with_proof=False)
    submit(opener, vault, shares, 3, cheat=True, with_proof=False)
    result = submit(opener, vault, shares, 5, with_proof=False)

    banner("STEP 3 - The damage")
    print(f"   result: {result['status']}  (the vault did NOT open)")
    print("   The server combined three shares but one was wrong, so m is wrong and")
    print("   the file does not authenticate. With no proofs the server cannot tell")
    print("   which of M1, M3, M5 cheated: no attribution.")
    pause(auto, "Press Enter to run the SECURE version (proofs required)")


def secure_run(auto):
    banner("STEP 4 - Secure version: the proof catches M3, the vault opens with M4")
    vault, shares, plaintext = make_vault(3, 5)
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "opened.bin"
        opener = vault_opening.VaultOpener(vault, decrypt_file=decrypt_file,
                                           logger=server_logger(), output_path=out)
        opener.start("M1", 1)
        submit(opener, vault, shares, 1)
        print("   M3 tries the same cheat, but now it must prove it:")
        submit(opener, vault, shares, 3, cheat=True)        # proof's 2nd equation fails
        print("   The server excluded M3. Another member steps in:")
        submit(opener, vault, shares, 5)
        result = submit(opener, vault, shares, 4)
        print(f"\n   result: {result['status']} with members {result.get('members')}")
        opened = out.read_bytes() if out.exists() else b""
    print(f"   file recovered == original: {opened == plaintext}")
    banner("DONE - weak: fails with no attribution; secure: M3's proof fails, opens with M4")
    print("What stops the cheat: the share d_i carries a Chaum-Pedersen proof that")
    print("the SAME secret s_i satisfies h_i = g^(s_i) and d_i = c_1^(s_i). M3's")
    print("d_3 * g passes equation one (g^z = T1 * h_i^e) but fails equation two")
    print("(c_1^z = T2 * d_i^e), so the server names M3 and never counts the share.")


def main():
    parser = argparse.ArgumentParser(description="Guided A5 demo (cheating member)")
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
