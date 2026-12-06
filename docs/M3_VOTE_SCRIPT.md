# M3 script — private spending vote

Milestone 3 has **no mandatory attack** and the team's selected bonus is A6
(M2), so the unsigned-ballots bonus **A7 is not implemented**. This script
covers the two "show live" cases from the handout and the ordinary
ballot-tampering rejection the plan asks us to show anyway.

> One-command walk-through (real server lifecycle + real tally on Lama's real
> founder setup; a local stand-in for Lama's ballot encryptor):
>
> ```
> python -m tools.demo_vote                    # votes 1 0 1 0 1 -> 3 yes, passes
> python -m tools.demo_vote --votes 0 1 0 0 0  # 1 yes, rejected
> python -m tools.demo_vote --close-after 3    # close early, tally 3 ballots
> ```

## What M3 adds

1. A member's **signed spending request** (`op` `spend`, M1 rules) opens a vote
   with a fresh number; the reply carries `vote_number`. One vote is open at a
   time (a second request meanwhile is refused with `vote_in_progress`).
2. Each member encrypts its vote `v ∈ {0,1}` under the vault key `h`:
   `c1 = g^r`, `c2 = g^v · h^r`, and signs `["ballot", GROUP, name, vote_number,
   c1, c2]`. The server accepts one signed ballot per member.
3. On close (all members voted, or a signed `close_vote` request) the server
   multiplies the ballots into `C1 = ∏ c1`, `C2 = ∏ c2`, which encrypts `g^T`
   with `T` the number of yes votes.
4. Three members decrypt **only** `(C1, C2)` with the M2 proof; the server finds
   `T` by trying `0..n` and the request passes iff `T ≥ 3`.

## Show live 1 — five members vote, the total is correct

```powershell
.\.venv\Scripts\python.exe -m treasury.member --name M1 --amount 500 --reason speakers   # opens vote 1
.\.venv\Scripts\python.exe -m treasury.member --name M1 --vote yes      # Lama's voting client
.\.venv\Scripts\python.exe -m treasury.member --name M2 --vote no
.\.venv\Scripts\python.exe -m treasury.member --name M3 --vote yes
.\.venv\Scripts\python.exe -m treasury.member --name M4 --vote no
.\.venv\Scripts\python.exe -m treasury.member --name M5 --vote yes      # all voted -> auto-close
.\.venv\Scripts\python.exe -m treasury.member --name M1 --tally
.\.venv\Scripts\python.exe -m treasury.member --name M3 --tally
.\.venv\Scripts\python.exe -m treasury.member --name M5 --tally         # 3rd share -> T=3, PASSES
```

If not everyone votes, any member closes the vote first:

```powershell
.\.venv\Scripts\python.exe -m treasury.member --name M1 --close-vote
```

`--close-vote` and `--tally` are Kiki's (this part); `--vote yes/no` is Lama's
ballot client. `--tally` fetches the aggregate, recomputes `C1`, `C2` and
`tally_id` itself (`tally.verify_tally_info`), then sends `d_i = C1^(s_i)` with
the M2 proof — so a share can open only the total, never one ballot.

## Show live 2 — the server log contains no vote in the clear

The server logs each ballot as `ballot from Mi for vote k accepted: c1=… c2=…
sig=… OK` and the result as `T=… yes, … no`, but never a member's `v`. The
member keeps `v` and `r`; only `(c1, c2)` ever leave it.

## Ordinary ballot tampering is rejected

Not A7 (no weak mode): with signatures on, change any byte of a ballot in
flight and the signature no longer matches, so the server rejects it
(`bad_signature`) and the total is unaffected. A ballot signed by the wrong
member's key, or one replayed under another name, is rejected the same way.
This is covered by `tests/test_m3_vote.py`
(`test_tampered_or_forged_ballot_signature_is_rejected`).

## Be ready to explain

* **Why multiplying the ballots adds the votes.**
  `∏ c2 = ∏ g^(v_j) h^(r_j) = g^(Σ v_j) · h^(Σ r_j)` and `∏ c1 = g^(Σ r_j)`, so
  `(C1, C2)` is an encryption of `g^T`, `T = Σ v_j`. Decrypting it the M2 way
  gives `g^T` and no single ballot is opened.
* **Why `v = 5` is not caught.** The signature proves who sent the ballot, not
  that `v ∈ {0,1}`: `g^5 · h^r` is as valid a ciphertext as `g^1 · h^r`. A
  disjunctive (OR) Chaum-Pedersen proof that the ballot encrypts 0 **or** 1
  would stop it; it is not required here.

## Live prerequisites (coordination)

The live multi-terminal run needs Lama's member voting client (`member
--vote yes/no`, section 2 of `docs/M3_INTERFACES.md`); the founder M2 setup and
`treasury/vault.py` are already merged. Until the voting client lands, the full
vote is exercised end to end by `tests/test_m3_vote.py` and
`python -m tools.demo_vote`.
