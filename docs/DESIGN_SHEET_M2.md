# Design sheet — Milestone 2

The M2 part of the submission design sheet, in the same structure as
`DESIGN_SHEET_M1.md`: values table, message flow, one line per attack. Group:
**GROUP = `16001313-16002622-16003651`**. GROUP is in the signed commitment and
vault packages, in every proof hash `H`, in the vault file key derivation, in
`vault_id` and in every signed open request or complaint.

## Table of values (Milestone 2)

`p, q, g` are RFC 3526 group 14 (`q = (p−1)/2`, `g = 4`). Exponents are mod `q`
and elements mod `p`. `t` and `n` are parameters (project: `t = 3`, `n = 5`).

| Value | Chosen by | Known to | Created | Public / secret |
|---|---|---|---|---|
| Master secret `s = a_0` | founder (`secrets`) | nobody after setup | once, `founder --setup-vault` | secret; erased at the end of setup |
| Coefficients `a_1 … a_{t−1}` | founder | nobody after setup | at setup | secret; erased |
| Commitments `C_j = g^{a_j}`, signed with GROUP, `t`, `n` | founder | everyone (`commitments.json`) | at setup | public |
| Vault key `h = C_0 = g^s` | founder | everyone | at setup | public |
| Verification key `h_i = ∏ C_j^{i^j} = g^{s_i}` | anyone computes | everyone | from the commitments | public |
| Share `s_i = f(i)` | founder | member `i` only (`runtime/data/Mi/share.json`) | at setup | secret |
| `u`, vault element `m = g^u` | founder | nobody after setup; server rebuilds `m` at an opening | at setup | secret; erased |
| ElGamal randomness `r` | founder | nobody after setup | at setup | secret; erased |
| `c_1 = g^r`, `c_2 = m·h^r` (signed, with the file) | founder | everyone (`vault.json`) | at setup | public |
| File key = HKDF-SHA256(`m`, info `ICS505\|GROUP\|vault-file`) | derived | founder at setup, server at an opening | at setup and at each opening | secret; never stored or logged |
| AES-GCM nonce, file ciphertext | founder | everyone | at setup | public |
| `vault_id = SHA-256(["vault", GROUP, c_1, c_2])` | anyone computes | everyone | from `c_1, c_2` | public |
| Signed open request / complaint (`seq`, ECDSA) | member | member and server; in the ledger | per request | public |
| `opening_id` (8 random bytes) | server | everyone | per opening | public |
| Decryption share `d_i = c_1^{s_i}` | member `i` | member and server | per opening | public |
| Proof nonce `w` | member `i` (`secrets`) | that member only | fresh per share | secret |
| `T_1 = g^w`, `T_2 = c_1^w` | member `i` | member and server | per share | public |
| `e = H("dec", i, c_1, h_i, d_i, T_1, T_2)` | both compute | both | per share | public |
| `z = w + e·s_i mod q` | member `i` | member and server | per share | public (reveals nothing about `s_i`) |
| `λ_i = ∏_{j∈S, j≠i} j·(j−i)^{−1} mod q` | server | everyone can compute | per opening | public |
| `D = ∏ d_i^{λ_i} = h^r`, then `m = c_2·D^{−1}` | server | server only | per opening | secret; never logged |

## Message flow (Milestone 2)

Everything runs on the M1 channel (signed handshake, AES-GCM frames) after an
M1 login. The server takes the member's name and index `i` from the
authenticated session, never from a message.

```
Founder setup (offline, once)
  f(x) = s + a_1 x + ... + a_{t-1} x^{t-1} mod q
  write runtime/public/vault/commitments.json = sign_F({group, t, n, [C_0..C_{t-1}]})
  write runtime/public/vault/vault.json       = sign_F({group, c1, c2, file:{nonce, ciphertext}})
  write runtime/data/Mi/share.json            = {group, name, index i, share s_i}   (one per member)
  erase s, a_j, u, m, r

Vault info (any logged-in member)
  M -> S : {"type":"vault_info"}
  S -> M : {"type":"vault_info", "commitments": <signed package>,
            "vault": {"vault_id", "c1", "c2"}, "opening": null | {opening_id, requester, accepted, t}}
  member verifies the founder signature and GROUP, recomputes h_i and vault_id,
  then checks g^{s_i} == h_i                     (skipped only with --weak no-share-check)

Share complaint (only if g^{s_i} != h_i)
  M -> S : {"type":"request","op":"share_complaint","seq":s,"body":{"vault_id"},
            "sig": sign_M(["request", GROUP, name, s, op, body])}
  S -> M : {"type":"complaint_recorded","seq":s,"vault_id"}
  server: signature + seq > last_seq, ledger entry, log "COMPLAINT from Mi",
  no decryption share from Mi is accepted for this vault; the member refuses to take part

Open request
  M -> S : {"type":"request","op":"open_vault","seq":s,"body":{"vault_id"},"sig":...}
  S -> M : {"type":"open_started","opening_id","seq":s,"vault_id","c1","t"}
  server: same M1 request checks, ledger entry, one opening at a time

Decryption share (each agreeing member, the requester too)
  M -> S : {"type":"decryption_share","opening_id","d":d_i,"proof":{"T1","T2","z"}}
                                                 (no "proof" with --weak no-proof)
  S -> M : {"type":"share_result","opening_id","status":"accepted","accepted":k,"t"}
  server accepts d_i only if d_i is a group element and
      g^z   == T_1 · h_i^e   (mod p)
      c_1^z == T_2 · d_i^e   (mod p)
  failed proof -> {"type":"error","code":"invalid_proof"}, member excluded from this opening

At the t-th accepted share
  D = ∏ d_i^{λ_i},  m = c_2 · D^{-1},  key = HKDF(m),  AES-GCM decrypt the file
  S -> M : {"status":"opened","members":S,"sha256","size"}  or  {"status":"failed"}
  server writes runtime/data/server/opened_vault.bin and logs its SHA-256
```

## Attacks: what we demonstrate

A5 is mandatory. A6 is the team's single bonus attack for the whole project.
Both follow the four steps (goal, run with the flag, damage, secure rejection).
Guided versions: `python -m tools.demo_a5` and `python -m tools.demo_a6`. The
live commands are in the README.

| Attack | Mallory's goal | Weakness | What stops her (secure) |
|---|---|---|---|
| A5 (mandatory), cheating member M3 | Stop the vault opening without being caught: M3 sends `d_3·g` | `--weak no-proof` on server and members: shares carry no proof. The vault does not open (`file authentication failed`) and nobody can say whose share was wrong | M3 must prove `log_g h_3 = log_{c_1} d_3`. Equation 1 still holds, equation 2 `c_1^z = T_2·d_3^e` fails. The server logs the failed equation, rejects and excludes M3, and opens the vault with M4 instead |
| A6 (bonus), dishonest founder | Give M4 a share that does not match the commitments (`founder --cheat-share M4`, share `f(4)+1`), so the vault cannot be opened with M4 and M4 takes the blame | `--weak no-share-check` on the members: M4 never checks `g^{s_4} = h_4`. Every opening that uses M4 fails: its proof fails `g^z = T_1·h_4^e` and the server names M4 as the cheater | Right after setup M4 runs `--check-share`. `g^{s_4} ≠ h_4`, so M4 sends a signed `share_complaint` (in the ledger) and refuses to take part. The server logs `COMPLAINT from M4 … The founder dealt a bad share` and accepts no share from M4. The vault opens with M1, M2, M5 |

M2 needs no new Wireshark captures. Its evidence is the matching program logs.
All M2 traffic still runs on the encrypted M1 channel.

## Things to be ready to explain

- **t shares determine s, t−1 reveal nothing.** A degree `t−1` polynomial is
  fixed by `t` points, so `s = f(0) = Σ λ_i s_i`. With `t−1` points, for every
  guess of `s` exactly one polynomial passes through `(0, guess)` and the known
  points. Every `s` is equally likely.
- **m without s.** `D = ∏ d_i^{λ_i} = c_1^{Σ λ_i s_i} = c_1^s = g^{rs} = h^r`. The
  weights go into the exponent of public values. Nobody adds up `λ_i s_i`, so
  `s` is never formed. Then `m = c_2 / D`.
- **The proof.** `g^z = g^{w+e s_i} = T_1·h_i^e` shows the member knows
  `s_i = log_g h_i`. The same `z` with base `c_1` gives `c_1^z = T_2·d_i^e` only if
  `d_i = c_1^{s_i}`. `e` comes from the hash after `T_1, T_2` are fixed.
- **The share check.** `g^{s_i} = g^{f(i)} = ∏ g^{a_j i^j} = ∏ C_j^{i^j} = h_i`. A
  share that is off by anything fails it, so a member can verify its share
  against public values without learning anything about the others.
- **Founder trust.** A founder that kept `s` could decrypt the vault alone
  (`m = c_2 / c_1^s`) and, in M3, every ballot. The commitments and the share
  check stop a founder from dealing inconsistent shares (A6). They do not stop
  it from keeping `s`. Distributed key generation removes the dealer: each
  member deals its own random polynomial, `h` is the product of their `C_0`s and
  `s` is the sum of secrets that nobody ever holds together.
