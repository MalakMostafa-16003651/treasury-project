# M3 interfaces: votes, ballots, aggregate and tally

Malak's server side (`treasury/tally.py`) is implemented against the formats
below. Sections 1–3 started as a proposal and are now implemented and merged:
Lama owns the ballot (section 2) and Kiki owns the vote workflow and routing
(sections 1, 3 and 7). Change this document and the code together, as in M2.

The same rules as M1/M2 apply:
- large integers are minimal lowercase hex strings on the wire;
- signatures are `crypto_utils.sign_json` (ECDSA P-256 over canonical JSON);
- every message runs on the M1 secure channel after login;
- the server takes the member's name from the authenticated session, never
  from a message.

## 1. Vote lifecycle (Kiki, implemented — see section 7)

| Member sends | Server answers |
|---|---|
| M1 signed request `op` `spend`, body `{"amount", "reason"}` (as in M1) | `{"type": "request_result", "ok": true, "seq", "vote_number": k}`. The server opens vote `k`, a fresh number that is never reused, for this request. |
| `{"type": "vote_info"}` | `{"type": "vote_info", "vote_number": k, "request": {"name", "amount", "reason"}, "status": "open" or "closed", "voted": [names]}` |

* One vote is open at a time. A request made while a vote is open is
  refused (`vote_in_progress`), so vote numbers and requests stay paired.
* The vote closes when all `n` members have voted, or when a member sends a
  signed request `op` `close_vote`, body `{"vote_number": k}`. Kiki decides
  which; either way the closed ballot set is final.
* On close the workflow freezes the tally (section 3) and keeps it as the
  current tally.

## 2. Ballot (Lama, implemented)

```json
{"type": "ballot", "vote_number": 1, "c1": "<g^r>", "c2": "<g^v * h^r>", "sig": "<ECDSA hex>"}
```

* `v` is 1 (yes) or 0 (no). `r` is fresh from `secrets` in `1..q-1`, and
  `h = C_0` comes from the founder-signed `commitments.json` (the vault key).
* `sig = sign_json(member_key, ["ballot", GROUP, name, vote_number, c1_hex, c2_hex])`.
  `vote_number` is a JSON integer; `c1_hex` and `c2_hex` are the same strings as
  on the wire.
* The server checks, in order:
  * the vote is open and `vote_number` is the current one;
  * `c1` and `c2` are subgroup elements;
  * the signature verifies under the session's certificate key;
  * this member has no accepted ballot for this vote yet.
* Reply `{"type": "ballot_result", "vote_number", "ok": true}`. Errors:
  `no_vote`, `wrong_vote`, `vote_closed`, `bad_request`, `bad_signature`,
  `duplicate_ballot`.
* `v` and `r` never leave the member. The server log may show `c1`/`c2`
  prefixes and the voter's name, never a vote.

## 3. Freezing and tallying (Malak, implemented)

The workflow closes the vote and calls:

```python
from treasury import tally
current = tally.Tally(k, {"M1": (c1, c2), ...}, vault_slot.get().vault,
                      logger=log, complained=vault_slot.get().complaints)
```

* `Tally` copies the accepted ballots, so the set is frozen. It multiplies
  them into `C1 = ∏ c1`, `C2 = ∏ c2 (mod p)` and names the result
  `tally_id = SHA-256(canonical ["tally", GROUP, k, C1_hex, C2_hex])`.
* Routing in `server.py` (Kiki edits this section):

  ```python
  elif kind in tally.TALLY_MESSAGE_TYPES:
      tally.handle_tally_message(session, message, <current tally or None>)
  ```

| Member sends | Server answers |
|---|---|
| `{"type": "tally_info"}` | `{"type": "tally_info", "vote_number", "tally_id", "C1", "C2", "ballots": {"M1": {"c1", "c2"}, ...}, "t", "accepted": [i...], "result": null or {...}}` |
| `{"type": "tally_share", "tally_id", "d": "<C1^s_i>", "proof": {"T1", "T2", "z"}}` | `{"type": "tally_result", "tally_id", "status": "accepted", "accepted": k, "t"}`, and at the t-th share `"status": "tallied", "yes": T, "no", "ballots", "passed", "pass_threshold": 3, "members"` or `"status": "failed"` |

* Errors: `login_required`, `no_tally`, `bad_request`, `wrong_tally`,
  `not_member`, `complained`, `duplicate_share`, `excluded`, `invalid_proof`,
  `tally_closed`, `unexpected_message`.
* **Member side (Kiki):**
  ```python
  info = tally.verify_tally_info(reply)   # recompute C1, C2 and tally_id from the ballots
  d, proof = opening.make_decryption_share(s_i, i, info["C1"], commitments)
  ```
  The member sends only after `verify_tally_info` passes, so its share can
  open only this aggregate. It should also check its own ballot is in the list.
* **Proofs are always on.** M3 has no weak mode, and A7 is not selected.
* **Only the aggregate is decrypted.** Every share is checked against `C1`, so a
  share made for one member's own `c1` fails the proof (tested).
* **Result.** At `t` verified shares the M2 combiner gives `g^T = C2 · D^(-1)`.
  The server tries `T = 0, 1, …, k`, where `k` is the number of ballots (at
  most `n`), and finds the match. No match means some ballot encrypted a `v`
  outside {0, 1}: the tally ends as `failed` and gives no result. The request
  passes iff `T >= 3`.

## 4. Pass policy

The handout's rule is **T ≥ 3** for the project's 3-of-5. `tally.PASS_THRESHOLD`
stays 3 for other `t` and `n` as well. It is deliberately not replaced by `t`,
as the team plan asks. If the TA wants another rule for other values of `t`
and `n`, it is that one constant. Tested: 2-of-4 with T = 2 does not pass;
4-of-5 with T = 3 passes.

## 5. Message flow (for the design sheet, M3)

```
Spending request and vote
  M -> S : signed request op=spend {amount, reason}           (M1 rules, ledger)
  S -> M : request_result {seq, vote_number k}                (vote k open)
Ballot (each member)
  M      : fresh r; c1 = g^r; c2 = g^v * h^r
  M -> S : {"type":"ballot", k, c1, c2, sig_M(["ballot", GROUP, name, k, c1, c2])}
  S -> M : ballot_result                                       (one per member)
Close and aggregate
  S      : C1 = ∏ c1, C2 = ∏ c2 (mod p); tally_id = H(["tally", GROUP, k, C1, C2])
Tally (any t members)
  M -> S : tally_info;   S -> M : {C1, C2, ballots, tally_id}  (member recomputes them)
  M -> S : tally_share {tally_id, d_i = C1^s_i, proof T1, T2, z}
  S      : g^z == T1·h_i^e and C1^z == T2·d_i^e, else reject
  S      : at t shares D = ∏ d_i^λ_i, g^T = C2 / D, try T = 0..k, pass iff T >= 3
  S -> M : tally_result {yes: T, no, passed}
```

## 6. How to explain it (Malak)

* **Multiplying adds the votes.** `∏ c2 = ∏ g^(v_j) h^(r_j) = g^(Σ v_j) · h^(Σ r_j)`
  and `∏ c1 = g^(Σ r_j)`. So `(C1, C2)` is an encryption of `g^T` with
  randomness `R = Σ r_j`. Decrypting it the M2 way gives `C2 / C1^s = g^T`. No
  single ballot is ever decrypted.
* **Why try 0..n.** Decryption gives `g^T`, not `T`. In general, recovering an
  exponent is the discrete log problem, but `T` is at most the number of
  voters, so the server simply compares with `g^0, g^1, …`.
* **v = 5 is not caught.** The signature proves who sent the ballot, not that
  `v ∈ {0, 1}`. `g^5 · h^r` is as valid a ciphertext as `g^1 · h^r`, and nobody
  can tell them apart without decrypting. One member could then add 5 yes
  votes, and with T ≤ k nobody notices. Only when the total goes past `k`
  does the tally fail (tested both).
* **What would stop it.** A zero-knowledge proof that the ballot encrypts 0
  **or** 1: a disjunctive (OR) Chaum-Pedersen proof. The member proves
  `log_g c1 = log_h c2` (v = 0) **or** `log_g c1 = log_h (c2/g)` (v = 1). It
  simulates the branch that is false and proves the true one, with challenges
  `e_0 + e_1 = H(...)`, so the server learns that one of them holds but not
  which.
* **Privacy limits.** The total itself is public. If every member votes the
  same way, or only one member votes, the total reveals the individual votes.
  That is inherent in publishing a tally.

## 7. Vote lifecycle and member tally flow (Kiki, implemented)

Section 1 is now implemented in `treasury/vote.py` and routed from
`treasury/server.py`; the member tally flow is in `treasury/member.py`.

* **`vote.VoteBox`** holds the one open vote and the last frozen tally. A spend
  request opens a vote (`handle_spend_request`: ledger via M1 `accept_request`,
  then `open_vote`, replying `request_result` with `vote_number`); a fresh
  monotone number is never reused in a run. `handle_ballot` accepts one signed
  ballot per member, checking the vote is open and current, `c1`/`c2` are
  subgroup elements, and the signature over
  `["ballot", GROUP, name, vote_number, c1_hex, c2_hex]` verifies under the
  session's key. `handle_close_request` (signed `close_vote`, body
  `{"vote_number"}`) and "all `n` voted" both close and freeze into a
  `tally.Tally`. Errors: `vote_in_progress`, `no_vote`, `wrong_vote`,
  `vote_closed`, `bad_request`, `bad_signature`, `duplicate_ballot`,
  `not_member`.
* **Server routing.** `server.VoteSlot` builds the `VoteBox` from the loaded
  vault (sharing its complaint record for A6). A spend with **no vault loaded**
  falls back to the plain M1 ledger (nothing to vote on yet); with a vault it
  opens a vote. `close_vote` is added to `requests.SUPPORTED_OPS`.
* **Member side (`member --tally`, `--close-vote`).** `--tally` reuses the M2
  proof flow on the aggregate: it calls `tally.verify_tally_info` to recompute
  `C1`, `C2` and `tally_id` from the listed ballots, then
  `opening.make_decryption_share(s_i, i, C1, commitments)` and sends
  `tally_share`. It fetches the founder commitments with the M2 `vault_info`
  first. `--close-vote` sends the signed `close_vote` request for the open vote.
* **A7 is not implemented** (A6 is the selected bonus); there is no
  `unsigned-ballots` weak mode. Ordinary ballot tampering is still rejected by
  the signature check, and that is tested.

The ballot client `member --vote yes/no` (section 2) is implemented in
`treasury/voting.py` and `treasury/member.py::run_ballot`, tested end-to-end
against the real `treasury.vote.VoteBox` in `tests/test_voting.py`.
`tests/test_m3_vote.py`, `python -m tools.demo_vote` and `python -m
tools.demo_tally` now use that same `voting.encrypt_vote`.

* **Voters are members 1..n of the vault.** With a 2-of-4 vault, M5's ballot is
  refused (`not_member`) by both `VoteBox.submit_ballot` and `tally.Tally`, and
  the vote closes automatically when all `n` members have voted.
