# Implementation checklist

## First session — everyone
- [x] Set the same `GROUP` value in `treasury/config.py`.
- [x] Create and activate a virtual environment; install requirements.
- [x] Run the baseline server and member in two terminals.
- [x] Confirm `runtime/logs/server.log` and `runtime/logs/M1.log` are created.
- [ ] Initialize a private GitHub repository and ensure every student commits their own work.

## Milestone 1 — secure channel and login
- [x] Founder and program P-256 key generation and private-key storage.
- [x] Founder-signed certificates; verify signature, group, expected name and expiry.
- [x] Signed ephemeral ECDH handshake; reject invalid/missing signatures.
- [x] HKDF-SHA256 directional keys and AES-256-GCM framing with monotonic counters.
- [x] Login-secret registration and interactive proof-of-knowledge login.
- [x] Signed requests with strictly increasing sequence numbers.
- [x] Mandatory A1: implement `--weak unsigned-handshake`; demonstrate the MITM proxy and secure rejection.
- [x] Both interactive and non-interactive login are required, regardless of bonus choice.
- [x] Optional: the team plans select A6 in M2; do not add other bonus attacks by default.

## Milestone 2 — treasury key
- [x] General Shamir sharing for configurable `t` and `n`.
- [x] Signed public commitments and member-side share verification (`member --check-share`; a failed check sends a signed `share_complaint`).
- [x] Encrypted vault file (HKDF info `ICS505|GROUP|vault-file`) and erasure of founder's temporary secret values.
- [x] Decryption shares with equality-of-discrete-logs proofs.
- [x] Lagrange combination using any valid threshold-sized subset.
- [x] Mandatory A5: implement `--weak no-proof`; show invalid share damage and proof-based rejection.
- [x] Optional bonus A6: implement `--weak no-share-check` (with `founder --cheat-share M4`).
- [x] M2 design sheet part: `docs/DESIGN_SHEET_M2.md`.
- [ ] Screen-record A5 and A6 (each at most three minutes).

## Milestone 3 — private spending vote
- [x] Signed spending request and unique vote number (`treasury/vote.py`).
- [x] Encrypted yes/no ballot and ballot signature.
- [x] Aggregate ciphertext without exposing individual votes (`treasury/tally.py`, routed by `treasury/vote.py`).
- [x] Threshold decryption of the aggregate and recovery of total yes votes (pass iff T >= 3; `python -m tools.demo_tally`).
- [x] Optional bonus A7: not selected (A6 is the team's one bonus); ballot tampering is still rejected by the signature.
- [x] M3 design sheet part: `docs/DESIGN_SHEET_M3.md`.

## Evaluation and submission
- [ ] Write test cases for normal behavior, invalid inputs and replay attempts.
- [ ] For every test, record expected result, actual result, and a short explanation.
- [x] Capture the Milestone 1 Wireshark traces listed in the handout.
- [x] Keep the logs from each matching run with its capture.
- [ ] README contains exact run commands; design sheet is no more than four pages.
- [ ] Screen-record each required attack; keep each recording at or below three minutes.
