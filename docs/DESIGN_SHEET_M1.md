# Design sheet — Milestone 1

The M1 part of the submission design sheet. The official sheet is at most four
pages for all three milestones together, so the M2 and M3 parts are added later
in the same structure: group, values table, message flow, one line per attack.

## Group and members

**GROUP = `16001313-16002622-16003651`** (student IDs sorted numerically, joined
with `-`). GROUP appears in every certificate, every hash `H`, the channel key
derivation and every signed message.

| Member | Student ID |
|---|---|
| Kenzy Mohamed | 16001313 |
| Lama El Gendy | 16002622 |
| Malak Mostafa | 16003651 |

## Table of values (Milestone 1)

Who chooses it, who knows it, when it is created, and whether it is public or
secret.

| Value | Chosen by | Known to | Created | Public / secret |
|---|---|---|---|---|
| Founder signing key (P-256) | founder | founder | once, `founder --init-key` | secret |
| Founder trust key `founder.pub` | founder | everyone | once, at founder init | public |
| Server signing key (P-256) | server | server | once, `server --init-key` | secret |
| Member signing key (P-256) | each member | that member | once, `member --init-key` | secret |
| Certificate (server, M1–M5) | founder signs | everyone | `founder --issue-cert` | public |
| Member ephemeral `x`, `X = xP` | member | `x` member only; `X` on the wire | every connection | `x` secret, `X` public |
| Server ephemeral `y`, `Y = yP` | server | `y` server only; `Y` on the wire | every connection | `y` secret, `Y` public |
| ECDH shared secret | both ends compute | member and server | per connection | secret |
| Directional AES-256 keys (2×32 B) | HKDF output | member and server | per connection | secret |
| Nonce counters (per direction) | each sender | both ends | per connection, from 0 | public (on the wire) |
| Login secret `x_M ∈ Z_q` | each member | that member | once, first login | secret |
| Login public `X_M = g^{x_M} mod p` | member computes | member and server | once; server stores first | public |
| Commitment `k`, `R = g^k` | member | `k` member only; `R` sent | every login attempt | `k` secret, `R` public |
| Interactive challenge `e` (128-bit) | server | both | every interactive login | public |
| Non-interactive nonce `N` (128-bit) | server | both | every non-interactive login; one use | public |
| Response `z = k + e·x_M mod q` | member computes | both | every login attempt | public (reveals nothing about `x_M`) |
| Request sequence `seq` | member | member and server | per request; strictly increasing | public |
| Request signature (ECDSA) | member signs | both | per request | public |
| Ledger (name, seq, op, body, sig) | server | server | per accepted request | server-side record |

## Message flow (Milestone 1)

One persistent TCP connection carries everything. Frames are a 4-byte
big-endian length then the payload.

```
Handshake (ephemeral, signed)
  M -> S : {"cert": memberCert, "X": X}
  S -> M : {"cert": serverCert, "Y": Y,
            "sig": sign_S(["hs-server", GROUP, name, X, Y])}
  M -> S : {"sig": sign_M(["hs-member", GROUP, name, X, Y])}
  each side verifies the other's certificate (founder signature, GROUP,
  expected name, expiry) and handshake signature, or closes.

Session keys
  shared = ECDH(x, Y) = ECDH(y, X)
  info   = "ICS505|" + GROUP + "|channel|" + SHA256(canonical(["hs",GROUP,name,X,Y]))
  HKDF-SHA256(shared, salt=None, info, 64) -> k_m2s || k_s2m
  every later frame: nonce(12-byte counter) || AES-256-GCM ciphertext+tag

Registration (first time only)
  S -> M : {"type":"auth_status","registered":false}
  M -> S : {"type":"register","X_M":...}        (member saves x_M first)
  S -> M : {"type":"register_result","ok":true} (server keeps the first X_M)

Interactive login
  M -> S : {"type":"login_start","mode":"interactive","R":...}
  S -> M : {"type":"login_challenge","e":...}
  M -> S : {"type":"login_response","z":...}
  S -> M : {"type":"login_result","ok":true,"last_seq":L}
  server accepts iff g^z == R * X_M^e mod p

Non-interactive login
  M -> S : {"type":"login_start","mode":"noninteractive"}
  S -> M : {"type":"login_nonce","N":...}
  M -> S : {"type":"login_response","R":...,"z":...}
           e = H("login", name, X_M, R, N)
  S -> M : {"type":"login_result","ok":true,"last_seq":L}
  server recomputes e, checks g^z == R * X_M^e mod p, accepts each N once

Signed request (after login)
  M -> S : {"type":"request","op":"spend","seq":s,
            "body":{"amount":50,"reason":"pizza"},
            "sig": sign_M(["request", GROUP, name, s, op, body])}
  S -> M : {"type":"request_result","ok":true,"seq":s}
  server requires: logged-in session, valid signature, seq > last_seq;
  only then writes the ledger entry and last_seq together.

L is the member's last accepted seq, so a restarted member continues from L+1.
```

## Attacks: what we demonstrate

The Overview makes two attacks mandatory, A1 (M1) and A5 (M2), and allows one
optional bonus attack for the whole project. Our one bonus is **A6** (dishonest
founder, M2). M1 therefore demonstrates A1 only; the M1 bonus attacks A2, A3 and
A4 are not selected, and neither is A7 (M3).


| Attack | Mallory's goal | Weakness | What stops her (secure) |
|---|---|---|---|
| A1 (mandatory) | Man-in-the-middle M1 and the server: read M1's login and requests, and change a signed request | `--weak unsigned-handshake`: the handshake carries no signatures, so Mallory completes a separate handshake with each side and relays frames | The server signs `["hs-server", GROUP, name, X, Y]`; Mallory must send the server her own `X'`, so the signature covers `X'`, not M1's `X`. M1's check in `channel.member_handshake` fails and it closes. Her tampered request keeps M1's signature over the original body, so the server rejects it (`bad_signature`). |

## Wireshark captures (M1)

Each capture is in its own folder under `captures/`, with the logs of every
program from the same run. Filter: `tcp.port == 5050 || tcp.port == 6000`.

| Capture | Run | What it shows |
|---|---|---|
| `1_plain.pcapng` | `--weak no-encryption` | login `R`, `z` and the spend request readable |
| `2_secure.pcapng` | secure | three clear handshake messages (GROUP in both certificates, `X`, `Y`), then only ciphertext with nonce counters 0, 1, 2, ... |
| `3_A1_mitm.pcapng` | A1, `--weak unsigned-handshake` | two TCP connections (M1→Mallory on 6000, Mallory→server on 5050); M1's `X` differs from the `X'` the server receives |
| `6_replayed_frame.pcapng` | secure, Mallory resends one frame | nonce counter 0 sent twice; the server closes the connection |

`4_A3_short_challenge` and `5_A4_replay` belong to the unselected bonus attacks
A3 and A4, so they are not made (to be confirmed with the TA).

## Things to be ready to explain

- **Forward secrecy:** `x` and `y` are fresh per connection and erased when it
  ends, and the session keys come only from them via ECDH. A long-term signing
  key stolen later signs new handshakes but cannot reconstruct a past `shared`,
  so old recorded sessions stay unreadable.
- **Login reveals nothing:** anyone who knows only the public `X_M` can make a
  valid-looking transcript without `x_M`: pick `e` and `z` at random, then set
  `R = g^z · X_M^(-e) mod p`. These fake transcripts have exactly the same
  distribution as real ones (`z` is uniform because the fresh `k` is), so a
  real `R, e, z` gives the server nothing it could not have produced itself.
  It learns only that the member knows `x_M`. This is also why the challenge
  must come *after* `R`: with a guessable `e` (attack A3) that same trick
  logs in without the secret.
- **Reused ECDSA nonce (A2 theory):** two signatures `(r, s1), (r, s2)` on
  messages `m1, m2` with the same `k` give `k = (m1−m2)(s1−s2)^{-1} mod n` and
  then `a = (s1·k − m1)·r^{-1} mod n`, recovering the private key. That is why
  every signature uses a fresh random nonce.
