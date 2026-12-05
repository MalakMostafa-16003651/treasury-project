# A5 script — cheating member (`--weak no-proof`)

Mandatory Milestone 2 attack. Four steps from the Overview: state the goal and
weakness, run with the flag and show the logs, show the damage, then restart
without the flag and show exactly what stops the cheat. M2 does not require an
extra named Wireshark capture; the evidence is the program logs. Recording is
deferred with the A1 recording until all three milestones are done.

> One-command walk-through (real server + member logic, local stand-in for the
> founder's file so it runs before Lama's setup is merged):
>
> ```
> python -m tools.demo_a5          # pauses between the four steps
> python -m tools.demo_a5 --auto   # no pauses
> ```

## The weakness

`--weak no-proof` lets a member send its decryption share `d_i` with **no**
proof. The server, in that mode, counts any valid group element once per member
and checks no proof. The cheating member M3 sends `d_3 · g` instead of
`d_3 = c_1^(s_3)`.

## Step 1 — goal and weakness
Say: "Any 3 of 5 members open the vault by each sending a decryption share
`d_i = c_1^(s_i)`. With `--weak no-proof` nobody proves the share is honest. M3
sends `d_3 · g`. The vault will not open, and the server cannot say who cheated.
With proofs on, M3 is caught and the vault opens with another member."

## Step 2 — run the weak version
Members send shares with no proof; M3 cheats. The server log shows each share
`counted` without a proof check, then the combine and:

```
vault did NOT open with S={M1,M3,M5}: file authentication failed;
proofs were skipped (--weak no-proof), so nobody can tell which share was wrong
```

## Step 3 — the damage
The opening **fails**: three shares were combined but one was wrong, so `m` is
wrong and the file does not authenticate. The log names no cheater — with no
proofs the server only has the `d_i` values, and any of M1, M3, M5 could be the
bad one.

## Step 4 — the secure version stops it
Restart without `--weak`. M3 tries the same `d_3 · g`, but now the share carries
a Chaum-Pedersen proof. The server log shows M3's two equations:

```
g^z = T1*h_i^e: OK; c1^z = T2*d_i^e: FAILED; proof FAILED, rejected (not counted)
```

M3 is excluded by name; a replacement (M4) sends its share and the vault opens:

```
vault OPENED with S={M1,M4,M5}: file ... bytes, sha256=...
```

**Why the proof catches it.** The proof shows the *same* secret `s_i` satisfies
both `h_i = g^(s_i)` (public, from the founder's commitments) and
`d_i = c_1^(s_i)`. For `d_3 · g` the first equation still holds (it does not
involve `d_i`), but the second cannot: `c_1^z = T_2 · (d_3 g)^e = c_1^z · g^e`
would need `g^e = 1`, which fails. So a cheat is detected and attributed.

## Live multi-terminal version (once Lama's founder M2 setup is merged)

Each program in its own terminal on one laptop. After the founder has written
the vault package and each member's share file (Lama's M2 setup), and
`treasury/vault.py` exists:

Weak run (the weakness is on):

```powershell
.\.venv\Scripts\python.exe -m treasury.server --weak no-proof
.\.venv\Scripts\python.exe -m treasury.member --name M1 --open-vault --weak no-proof
.\.venv\Scripts\python.exe -m treasury.member --name M3 --contribute --weak no-proof --cheat
.\.venv\Scripts\python.exe -m treasury.member --name M5 --contribute --weak no-proof
```

Secure run (restart the server without `--weak`, every member sends a proof):

```powershell
.\.venv\Scripts\python.exe -m treasury.server
.\.venv\Scripts\python.exe -m treasury.member --name M1 --open-vault
.\.venv\Scripts\python.exe -m treasury.member --name M3 --contribute --cheat   # rejected: invalid_proof
.\.venv\Scripts\python.exe -m treasury.member --name M5 --contribute
.\.venv\Scripts\python.exe -m treasury.member --name M4 --contribute           # opens with M1,M4,M5
```

`M1 --open-vault` sends the signed `open_vault` request (recorded in the M1
ledger) and contributes M1's own share; the others `--contribute` to the
opening in progress. `--cheat` sends `d_i · g`; `--weak no-proof` omits the
proof. The member always runs the share check `g^(s_i) = h_i` first and refuses
if its own share does not match the founder's commitments.
