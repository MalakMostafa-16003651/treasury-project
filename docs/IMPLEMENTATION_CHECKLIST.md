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
- [ ] Optional: the team plans select A6 in M2; do not add other bonus attacks by default.

## Milestone 2 — treasury key
- [ ] General Shamir sharing for configurable `t` and `n`.
- [ ] Signed public commitments and member-side share verification.
- [ ] Encrypted vault file and erasure of founder's temporary secret values.
- [ ] Decryption shares with equality-of-discrete-logs proofs.
- [ ] Lagrange combination using any valid threshold-sized subset.
- [ ] Mandatory A5: implement `--weak no-proof`; show invalid share damage and proof-based rejection.
- [ ] Optional bonus A6: implement `--weak no-share-check`.

## Milestone 3 — private spending vote
- [ ] Signed spending request and unique vote number.
- [ ] Encrypted yes/no ballot and ballot signature.
- [ ] Aggregate ciphertext without exposing individual votes.
- [ ] Threshold decryption of the aggregate and recovery of total yes votes.
- [ ] Optional bonus A7: implement `--weak unsigned-ballots`.

## Evaluation and submission
- [ ] Write test cases for normal behavior, invalid inputs and replay attempts.
- [ ] For every test, record expected result, actual result, and a short explanation.
- [x] Capture the Milestone 1 Wireshark traces listed in the handout.
- [x] Keep the logs from each matching run with its capture.
- [ ] README contains exact run commands; design sheet is no more than four pages.
- [ ] Screen-record each required attack; keep each recording at or below three minutes.
