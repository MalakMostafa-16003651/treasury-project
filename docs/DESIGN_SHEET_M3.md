# Design sheet — Milestone 3

The M3 part of the submission design sheet, in the same structure as
`DESIGN_SHEET_M1.md` and `DESIGN_SHEET_M2.md`: values table, message flow, one
line per attack. Group: **GROUP = `16001313-16002622-16003651`**. GROUP is in
every ballot signature, in the signed spend and close requests, in every
proof hash `H` and in `tally_id`.

## Table of values (Milestone 3)

`p, q, g` and the vault key `h = C_0` come from M2. The shares `s_i` and the
commitments are the M2 values; nothing new is dealt for voting.

| Value | Chosen by | Known to | Created | Public / secret |
|---|---|---|---|---|
| Spending request (amount, reason, `seq`, signature) | requesting member | member and server; in the ledger | per request | public |
| Vote number `k` | server (counter, never reused) | everyone | when a spend request is accepted | public |
| Vote `v ∈ {0, 1}` | each member | that member only | per vote | secret; never sent or logged |
| Ballot randomness `r` | each member (`secrets`) | that member only | fresh per ballot | secret |
| Ballot `c_1 = g^r`, `c_2 = g^v·h^r` | each member | member and server; listed in `tally_info` | per vote | public (reveals nothing about `v`) |
| Ballot signature on `["ballot", GROUP, name, k, c_1, c_2]` | each member (ECDSA) | member and server | per ballot | public |
| `close_vote` request (`seq`, signature) | any member | member and server; in the ledger | when a vote is closed early | public |
| Aggregate `C_1 = ∏ c_1`, `C_2 = ∏ c_2` | server computes | everyone (members recompute it) | when the vote closes | public |
| `tally_id = SHA-256(["tally", GROUP, k, C_1, C_2])` | anyone computes | everyone | when the vote closes | public |
| Tally share `d_i = C_1^{s_i}`, proof `T_1, T_2, e, z` (nonce `w`) | member `i` | member and server; `w` member only | per tally | public; `w` secret |
| `λ_i`, `D = ∏ d_i^{λ_i}` | server | server | per tally | `λ_i` public; `D` never logged |
| `g^T = C_2·D^{−1}` and `T` (yes votes) | server | everyone | per tally | public (the result) |
| Pass rule `T ≥ 3` | the handout (`tally.PASS_THRESHOLD`) | everyone | fixed | public |

## Message flow (Milestone 3)

All messages run on the M1 channel after login. The server takes the member's
name from the authenticated session.

```
Spending request opens a vote
  M -> S : {"type":"request","op":"spend","seq":s,"body":{"amount","reason"},
            "sig": sign_M(["request", GROUP, name, s, "spend", body])}
  S -> M : {"type":"request_result","ok":true,"seq":s,"vote_number":k}
  server: M1 request checks and ledger; one vote open at a time (vote_in_progress)

Ballot (each member 1..n, once)
  M -> S : {"type":"vote_info"}  ->  {"vote_number":k,"status":"open",...}
  M      : r fresh; c1 = g^r; c2 = g^v * h^r          (h = C_0 from the signed commitments)
  M -> S : {"type":"ballot","vote_number":k,"c1","c2",
            "sig": sign_M(["ballot", GROUP, name, k, c1, c2])}
  S -> M : {"type":"ballot_result","vote_number":k,"ok":true,"voted","closed"}
  server: vote open and k current, member of this vault, c1/c2 in the subgroup,
          signature OK, no earlier ballot from this member in vote k

Close (automatic when all n voted, or a signed request)
  M -> S : {"type":"request","op":"close_vote","seq","body":{"vote_number":k},"sig"}
  S -> M : {"type":"vote_closed","vote_number":k,"ballots","tallied"}
  server: C1 = ∏ c1, C2 = ∏ c2 (mod p), ballot set frozen, tally_id fixed

Tally (any t members)
  M -> S : {"type":"tally_info"}
  S -> M : {"vote_number","tally_id","C1","C2","ballots":{name:{c1,c2}},"t",...}
  M      : recompute C1, C2, tally_id from the ballots; else refuse
  M -> S : {"type":"tally_share","tally_id","d": C1^s_i,"proof":{"T1","T2","z"}}
  server : g^z == T1·h_i^e and C1^z == T2·d_i^e  (e = H("dec", i, C1, h_i, d_i, T1, T2))
  S -> M : {"type":"tally_result","status":"accepted","accepted","t"}
  at t:    D = ∏ d_i^λ_i, g^T = C2 / D, try T = 0..k
  S -> M : {"status":"tallied","yes":T,"no","ballots","passed": T >= 3}  or {"status":"failed"}
```

## Attacks: what we demonstrate

M3 has no mandatory attack. The bonus attack A7 (`--weak unsigned-ballots`) is
**not selected**, because the team's one bonus is A6 in M2. With signatures
always on, a ballot changed in transit (`c_2·g`) or signed with another
member's key fails the signature check and is rejected (`bad_signature`), so
the total is unchanged (tested in `tests/test_m3_vote.py`).

| Attack | Mallory's goal | Weakness | What stops her (secure) |
|---|---|---|---|
| A7 (not selected) | Add a yes vote by multiplying a "no" ballot's `c_2` by `g` in transit | `--weak unsigned-ballots` (not built) | The ballot signature covers `c_2`, so the server rejects the changed ballot |

## Things to be ready to explain

- **Multiplying adds the votes.**
  `∏ c_2 = g^{Σ v}·h^{Σ r}` and `∏ c_1 = g^{Σ r}`, so `(C_1, C_2)` encrypts `g^T`.
  The M2 decryption gives `g^T` without forming `s`, and no single ballot is
  ever decrypted. A share for one ballot's own `c_1` fails the proof against `C_1`.
- **Finding T.** Decryption gives `g^T`. `T` is at most the number of ballots,
  so the server compares with `g^0, g^1, …`. No match means a ballot was out of
  range, and the tally gives no result.
- **v = 5 is not caught.** The signature shows who sent the ballot, not that
  `v ∈ {0, 1}`. A disjunctive (OR) Chaum-Pedersen proof that the ballot
  encrypts 0 or 1 would stop it. That proof is not required.
- **What stays private.** Only the total is ever decrypted. If everyone votes
  the same way, or only one member votes, the total itself reveals the votes.
