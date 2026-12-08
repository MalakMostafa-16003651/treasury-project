# Treasury Project — design sheet

**GROUP = `16001313-16002622-16003651`**. It is the student IDs sorted and joined with `-`. GROUP is in:
- every certificate and every signed message (handshake, request, ballot, founder package);
- every proof hash `H`;
- every key derivation: channel keys `ICS505|GROUP|channel|…`, vault file key `ICS505|GROUP|vault-file`;
- `vault_id` and `tally_id`.

| Member | Student ID |
|---|---|
| Kenzy Mohamed | 16001313 |
| Lama El Gendy | 16002622 |
| Malak Mostafa | 16003651 |

Group for login, vault and votes: RFC 3526 group 14, `q = (p−1)/2`, `g = 4`. A received element `u` is accepted only if `1 < u < p` and `u^q = 1 (mod p)`. Threshold `t`, members `n`: 3 and 5 by default, set with `founder --t/--n`.

## Values

| Value | Chosen by | Known to | Created | Public / secret |
|---|---|---|---|---|
| Founder, server, member P-256 signing keys | each owner | that owner | once, `--init-key` | secret |
| `founder.pub`; certificates `{group, name, public_key, expires, sig}` | founder | everyone | founder init; `--issue-cert` | public |
| Ephemeral ECDH `x`/`X` (member), `y`/`Y` (server) | each end | `x`, `y` own end; `X`, `Y` on the wire | every connection | `x`, `y` secret, erased |
| ECDH secret, HKDF keys `k_m2s`, `k_s2m` | both compute | member and server | per connection | secret |
| AES-GCM nonce counters | each sender | both | per connection, from 0 | public |
| Login secret `x_M`; `X_M = g^{x_M}` | member | `x_M` member; `X_M` member and server | first login | `x_M` secret, `X_M` public |
| Login `k`, `R = g^k`; challenge `e` or nonce `N`; `z = k + e·x_M` | member; server picks `e`, `N` | `k` member; rest both | every login | `k` secret, rest public |
| Request `seq`, ECDSA request signature; ledger | member; server keeps ledger | member and server | per request | public |
| Master secret `s = a_0`, coefficients `a_1…a_{t−1}` | founder | nobody after setup | `--setup-vault` | secret, erased |
| Commitments `C_j = g^{a_j}`, `h = C_0`; `h_i = ∏ C_j^{i^j}` | founder (signed); anyone computes `h_i` | everyone | setup | public |
| Share `s_i = f(i)` | founder | member `i` only | setup | secret |
| `u`, `m = g^u`, ElGamal `r` | founder | nobody after setup (server rebuilds `m` when opening) | setup | secret, erased |
| `c_1 = g^r`, `c_2 = m·h^r`, AES-GCM file (signed); `vault_id` | founder | everyone | setup | public |
| File key `HKDF(m, "ICS505\|GROUP\|vault-file")` | derived | founder at setup, server at opening | setup, each opening | secret, never stored |
| Open request, share complaint (signed, `seq`); `opening_id` | member; server | member and server | per opening / complaint | public |
| Decryption share `d_i = c^{s_i}` (`c = c_1` or `C_1`); proof `T_1, T_2, e, z` | member `i` | member and server | per opening / tally | public |
| Proof nonce `w` | member `i` | that member | fresh per share | secret |
| `λ_i`; `D = ∏ d_i^{λ_i}` | server | `λ_i` everyone; `D` server | per opening / tally | `D` never logged |
| Vote number `k` | server counter | everyone | per spend request | public |
| Vote `v ∈ {0,1}`, ballot randomness `r` | member | that member | per vote | secret, never sent |
| Ballot `c_1 = g^r`, `c_2 = g^v·h^r`, signature | member | member and server | per vote | public |
| `C_1 = ∏ c_1`, `C_2 = ∏ c_2`, `tally_id`; result `g^T`, `T` | server; members recompute | everyone | vote close; tally | public |

## Message flow

All frames are a 4-byte big-endian length, then JSON. Large numbers are lowercase hex. Signatures are over canonical JSON. After the handshake every frame is `nonce ‖ AES-256-GCM`.

```
M1 Handshake  M->S {cert, X}
              S->M {cert, Y, sig_S["hs-server", GROUP, name, X, Y]}
              M->S {sig_M["hs-member", GROUP, name, X, Y]}
              both: cert OK (founder sig, GROUP, name, expiry), signature OK, else close
              ECDH -> HKDF(info "ICS505|GROUP|channel|" + SHA256(["hs",GROUP,name,X,Y]))
                   -> k_m2s || k_s2m
   Register   S->M auth_status; M->S register {X_M}; S->M register_result   (first time)
   Login      interactive:     M->S {R};  S->M {e};  M->S {z}
              non-interactive: S->M {N};  M->S {R, z},  e = H("login", name, X_M, R, N)
              S: g^z == R·X_M^e (each N once) -> login_result {ok, last_seq}
   Request    M->S {op, seq, body, sig_M["request", GROUP, name, seq, op, body]}
              S: logged in, signature OK, seq > last_seq -> ledger -> request_result

M2 Setup      founder: f(x) = s + a_1 x + ... + a_{t-1} x^{t-1};  signed commitments.json
              {GROUP, t, n, C_j};  signed vault.json {GROUP, c1, c2, file};  one share.json
              per member;  then erase s, a_j, u, m, r
   Check      M->S vault_info;  S->M {signed commitments, vault_id, c1, c2, opening}
              M: founder sig OK and g^{s_i} == h_i;  if not: signed request
              op=share_complaint -> ledger, and M refuses to take part
   Open       M->S signed request op=open_vault {vault_id} -> ledger
              S->M open_started {opening_id, c1, t}
   Shares     M->S decryption_share {opening_id, d_i = c1^{s_i}, T1 = g^w, T2 = c1^w,
                   z = w + e·s_i},  e = H("dec", i, c1, h_i, d_i, T1, T2)
              S: g^z == T1·h_i^e and c1^z == T2·d_i^e, else reject and exclude
   Combine    at t shares: D = ∏ d_i^{λ_i}, m = c2·D^{-1}, key = HKDF(m),
              AES-GCM decrypt, log the file's sha256

M3 Vote       M->S signed request op=spend {amount, reason} -> ledger
              S->M request_result {vote_number k}
   Ballot     M: c1 = g^r, c2 = g^v·h^r
              M->S ballot {k, c1, c2, sig_M["ballot", GROUP, name, k, c1, c2]}
              S: vote k open, member 1..n, valid elements, signature OK, one per member
   Close      all n voted, or signed request op=close_vote {k}
              S: C1 = ∏ c1, C2 = ∏ c2, ballot set frozen, tally_id fixed
   Tally      M->S tally_info;  S->M {C1, C2, ballots, tally_id}  (M recomputes all three)
              M->S tally_share {tally_id, d_i = C1^{s_i}, proof}  (same check as M2)
              at t shares: g^T = C2·D^{-1}; try T = 0..k; passes iff T >= 3
              S->M tally_result {yes, no, passed}
```

## Attacks

A1 and A5 are mandatory. Our one bonus is **A6**. A2, A3, A4 and A7 are not selected.

| Attack | Mallory's goal | Weakness | The fix (secure version) |
|---|---|---|---|
| A1 | Sit between M1 and the server, read and change its traffic | `--weak unsigned-handshake`: handshake not signed | Both handshake messages are signed over `[GROUP, name, X, Y]`. Mallory's `X'` breaks the server signature M1 checks, so M1 closes |
| A5 | Cheating member M3 stops the vault opening without being caught | `--weak no-proof`: decryption shares carry no proof | Chaum-Pedersen proof. `d_3·g` fails `c_1^z = T_2·d_i^e`, the server rejects M3 and opens with another member |
| A6 (bonus) | Dishonest founder gives M4 a bad share (`--cheat-share M4`), so openings with M4 fail and M4 is blamed | `--weak no-share-check`: members skip `g^{s_i} = h_i` | M4's check fails at setup, its signed complaint is logged in the ledger, and the vault opens without M4 |
