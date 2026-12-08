# Treasury project

M1 now has owner key setup, founder-signed certificates, a signed encrypted
channel, both login methods, signed requests, the server ledger and the
mandatory A1 man-in-the-middle demonstration, plus the replayed/changed frame
and bad-certificate demos. The M1 Wireshark captures are in `captures/`. The M1
design sheet is `docs/DESIGN_SHEET_M1.md`. Still to do: the A1 screen recording.

Milestone 2 (threshold vault opening) is implemented and tested: the founder's
setup, shares and vault file (Lama), the server's opening state, proof checks
and combining (Malak), and the member side (Kenzy). It includes the mandatory
attack A5 and the team's bonus attack A6 with the member's signed share
complaint. The M2 design sheet is `docs/DESIGN_SHEET_M2.md`. Still to do: the
A5 and A6 screen recordings. See "Opening the vault (Milestone 2)" and "Bonus
attack A6" below, and `docs/M2_A5_SCRIPT.md`.

Milestone 3 (private spending vote) adds the homomorphic ElGamal tally: a
member's signed spending request opens a vote, each member casts a signed
encrypted ballot, and on close the server multiplies the ballots and lets any
three members decrypt only the aggregate with the M2 proof to recover the yes
count. The tally and server aggregation (Malak), the encrypted signed ballot
and `member --vote` (Lama), and the vote lifecycle, routing and member tally
flow (Kenzy) are implemented, tested and run live end to end. The M3 design
sheet part is `docs/DESIGN_SHEET_M3.md`.
Milestone 3 has no mandatory attack and the team's one counted bonus is A6
(M2), so A7 is not implemented. See "M3 tally (server side, Malak)" and "M3
vote workflow and member tally (Kiki)" below, `docs/M3_INTERFACES.md` and
`docs/M3_VOTE_SCRIPT.md`.

GROUP: `16001313-16002622-16003651`

## Install

Use Python 3.10+ (the team tests with Python 3.12). In PowerShell, from the repo root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```


Use the virtual environment interpreter for the commands below too. On
macOS/Linux its path is `.venv/bin/python`.

## Fresh start (live evaluation step 1)

The evaluation starts by deleting all old keys and files. Everything a run
creates (keys, certificates, login secrets, shares, the vault, the server state
and the logs) is under `runtime/`, so stop every program and delete that one
folder:

```powershell
Remove-Item -Recurse -Force runtime
```

On macOS/Linux: `rm -rf runtime`. Then run the identity setup below, the
founder's vault setup (M2) and start the server. Setup is one-shot by design:
the founder refuses to overwrite an existing vault, so a new vault (for
example 2-of-4 instead of 3-of-5) also starts from a fresh `runtime/`:

```powershell
.\.venv\Scripts\python.exe -m treasury.founder --setup-vault --file treasury.txt --t 2 --n 4
```

## First-time identity setup

Each command creates only that role's private key and exports its public key.
Existing identities are never silently overwritten.

```powershell
.\.venv\Scripts\python.exe -m treasury.founder --init-key
.\.venv\Scripts\python.exe -m treasury.server --init-key
.\.venv\Scripts\python.exe -m treasury.member --name M1 --init-key
.\.venv\Scripts\python.exe -m treasury.member --name M2 --init-key
.\.venv\Scripts\python.exe -m treasury.founder --issue-cert server
.\.venv\Scripts\python.exe -m treasury.founder --issue-cert M1
.\.venv\Scripts\python.exe -m treasury.founder --issue-cert M2
```


Repeat the member setup and certificate issuance for M3-M5 when needed.
Founder reads public requests, never another role's private key.
Certificates default to expiry 2026-12-31; founder accepts `--expires YYYY-MM-DD`.

## Check secure login

In terminal 1:

```powershell
.\.venv\Scripts\python.exe -m treasury.server --auth-only
```


In terminal 2:

```powershell
.\.venv\Scripts\python.exe -m treasury.member --name M1 --login interactive --login-only
.\.venv\Scripts\python.exe -m treasury.member --name M1 --login noninteractive --login-only
.\.venv\Scripts\python.exe -m treasury.member --name M2 --login interactive --login-only
.\.venv\Scripts\python.exe -m treasury.member --name M2 --login noninteractive --login-only
```


Expect a signed handshake, registration on the first run, proof verification
and `login <name> OK`. Stop the server with Ctrl+C. Restart it and repeat;
registration and consumed nonces survive. A registered member must retain its
own login secret. Missing/corrupt identity or login files produce an error.

`--auth-only` is an explicit login demo. It uses
`runtime/data/server/auth_only.json` and rejects spending requests with
`requests_unavailable`. It does not implement a ledger or spending approval.
One server process owns this file.

## Signed requests and the ledger

In terminal 1 start the normal server:

```powershell
.\.venv\Scripts\python.exe -m treasury.server
```

In terminal 2 log in and send a signed request (default: spend 50 for pizza):

```powershell
.\.venv\Scripts\python.exe -m treasury.member --name M1 --login interactive
.\.venv\Scripts\python.exe -m treasury.member --name M2 --login noninteractive --amount 20 --reason snacks
```

Each request is `{"type":"request","op","seq","body","sig"}`, where `sig` is the
member's ECDSA signature on `["request", GROUP, name, seq, op, body]`. The
server takes the member's name and public key from the verified handshake, then
checks the body, the signature and `seq > last_seq`. Only then does it write the
ledger entry and the new `last_seq` together, in one atomic save to
`runtime/data/server/state.json`. The server log shows each decision, for
example `request M1 seq 1 spend 50 (pizza): sig=3045... signature OK, seq 1 > 0,
added to ledger`.

Rejected requests change nothing. They return `bad_request`, `bad_signature`,
`stale_sequence` or `login_required`. To show a replay, resend an old
sequence number:

```powershell
.\.venv\Scripts\python.exe -m treasury.member --name M1 --seq 1
```

Registrations, used login nonces, sequences and the ledger survive a restart.
The `--auth-only` state is a separate file.

## Mandatory attack A1: unsigned handshake (man in the middle)

Mallory's goal is to sit between M1 and the server, read M1's login and
requests, and change a signed request. She listens on port 6000 and forwards to
the real server on 5050; M1 is pointed at 6000. Mallory has no certificate and
reads no private files.

Run the four steps on one laptop, each program in its own terminal. Start the
server and Mallory first, then M1.

Weak run (the weakness is on):

```powershell
.\.venv\Scripts\python.exe -m treasury.server --weak unsigned-handshake
.\.venv\Scripts\python.exe -m treasury.mallory --attack A1 --weak unsigned-handshake
.\.venv\Scripts\python.exe -m treasury.member --name M1 --port 6000 --weak unsigned-handshake
```

Mallory's log shows the register, login and spend messages in clear, because
nobody signs the handshake so she completes one with each side. To show she
still cannot forge a signed request, add `--tamper-request`: she changes the
first spend amount by +1 but keeps M1's signature, and the server rejects it
with `bad_signature`.

```powershell
.\.venv\Scripts\python.exe -m treasury.mallory --attack A1 --weak unsigned-handshake --tamper-request
```

Secure run (restart every program without `--weak`):

```powershell
.\.venv\Scripts\python.exe -m treasury.server
.\.venv\Scripts\python.exe -m treasury.mallory --attack A1
.\.venv\Scripts\python.exe -m treasury.member --name M1 --port 6000
```

The server now signs `["hs-server", GROUP, M1, X, Y]`, but Mallory had to send
the server her own `X'`, so the signature covers `X'`, not the `X` M1 sent. M1
checks the signature against its own `X` in `channel.member_handshake`
(`_verify_signature(... ["hs-server", GROUP, member_name, X, Y] ...)`),
the check fails, M1 closes the connection, and Mallory reads nothing.

Use `--host`, `--listen-port` and `--server-port` to move the ports; `--member`
labels the expected member.

## Transport modes

Secure mode is the default. The following deliberate weaknesses are explicit
options on both endpoints:

- `--weak unsigned-handshake`: certificates are checked and traffic is
  encrypted, but handshake signatures are omitted. This drives attack A1 above.
- `--weak no-encryption`: the handshake remains signed, then application
  frames are plaintext (used to make capture `1_plain`).

For a selected mode, add the same option to server and member commands.
`--expect-member M1` pins the server to M1 for wrong-name rejection tests.
`--host` and `--port` override localhost:5050; Mallory uses port 6000.

The original cleartext hello is available only with explicit `--baseline`
on server and member. It does not perform the secure handshake or login.

## Refused certificates (show live)

Show that the three bad certificates the examiner asks about are refused. The
demo builds one valid certificate and three bad ones for M1, each wrong in
exactly one field, and checks them against the real founder trust key:

```powershell
.\.venv\Scripts\python.exe -m treasury.cert_demo
```

It prints `wrong_issuer`, `wrong_group` and `wrong_name` as REFUSED and the
valid one as accepted. To also present each bad certificate to a running
server, start the server pinned to M1 and add `--live`:

```powershell
.\.venv\Scripts\python.exe -m treasury.server --expect-member M1
.\.venv\Scripts\python.exe -m treasury.cert_demo --live
```

The server closes each connection: `Certificate verification failed` for the
wrong issuer and wrong group (`certificates.verify_certificate` checks the
founder signature and the group), and `Unexpected member identity` for the
wrong name (the server pin). The wrong-group certificate carries a genuine
founder signature, so only the group check rejects it.

## Replayed or changed encrypted frame

This shows the secure channel's integrity protection and produces capture 6. It
uses the normal signed handshake; Mallory relays the session byte-for-byte (she
cannot read it) and injects one fault into a member->server frame.

Resend one captured frame (its nonce counter repeats):

```powershell
.\.venv\Scripts\python.exe -m treasury.server
.\.venv\Scripts\python.exe -m treasury.mallory --attack replay-frame
.\.venv\Scripts\python.exe -m treasury.member --name M1 --port 6000
```

The server logs `Unexpected encrypted frame counter: expected 1, received 0`
and closes the connection. Change one bit in a frame instead:

```powershell
.\.venv\Scripts\python.exe -m treasury.mallory --attack tamper-frame
```

Now the server logs `Encrypted frame authentication failed` (the AES-GCM tag)
and closes. Both checks are in `channel.SecureChannel.decrypt`. `--frame-index`
chooses which member->server frame to hit (default 3, the first encrypted frame
after the two handshake frames).

## M2 founder vault setup (Lama)

Once the founder has its own key (`--init-key` above), deal the vault's
Shamir secret and publish the signed package. This is one-shot: it refuses
to run again once `commitments.json`, `vault.json` or any member's
`share.json` already exists.

```powershell
.\.venv\Scripts\python.exe -m treasury.founder --setup-vault --file treasury.txt
```

This picks a fresh random secret `s` and degree `t-1` polynomial, publishes
the founder-signed commitments (`runtime/public/vault/commitments.json`) and
the ElGamal-encrypted vault ciphertext plus the AES-256-GCM-encrypted file
(`runtime/public/vault/vault.json`), and writes each member's own share to
`runtime/data/<name>/share.json`. `--t`/`--n` set the threshold (default 3/5,
matching `--init-key`'s members). The secret `s`, the polynomial's other
coefficients, `u`, `m` and `r` exist only for the duration of this command and
are deleted at its end; nothing but the member share files and the public
commitments/ciphertext is ever written. The file format (`treasury/vault.py`'s
`encrypt_file`/`decrypt_file`) derives the AES key from `m` with HKDF-SHA256;
the server calls `decrypt_file` only after combining `t` verified decryption
shares. The HKDF info is `ICS505|GROUP|vault-file`, so GROUP enters this key
derivation too.

Right after setup each member checks its share against the public commitments
(`g^(s_i) = h_i`). If the check fails it sends a signed complaint and refuses
to take part (see "Bonus attack A6" below):

```powershell
.\.venv\Scripts\python.exe -m treasury.member --name M1 --check-share
```

## M2 vault opening (server side)

The server verifies the founder's vault package and combines the members'
decryption shares. It starts as usual. It loads and checks
`runtime/public/vault/commitments.json` and `vault.json` when it starts, or
on the first vault message if the founder sets up later:

```powershell
.\.venv\Scripts\python.exe -m treasury.server
```

The log shows `vault package verified: founder signatures OK, GROUP OK, t=3 n=5`.
A member starts an opening with an M1 signed request (`op` `open_vault`). Each
agreeing member then sends `d_i` with its proof. The server logs both proof
equations for every share and counts only shares that pass. At `t` shares it
logs the Lagrange coefficients and `vault OPENED with S={...}`, with the file's
SHA-256. It writes the file to `runtime/data/server/opened_vault.bin`. Two
subsets opening the same file show the same SHA-256.

Attack A5 (`--weak no-proof`) turns off only the server's proof check:

```powershell
.\.venv\Scripts\python.exe -m treasury.server --weak no-proof
```

With M3 sending `d_3 * g`, the weak run ends in `vault did NOT open ... nobody
can tell which share was wrong`. The secure run logs `c1^z = T2*d_i^e: FAILED`
for M3, rejects and excludes it, and opens with another member. The check is
`opening.check_decryption_proof`. Message formats, the founder package and
the threshold API are in `docs/M2_INTERFACES.md`. Founder setup is above.

## Opening the vault (Milestone 2, member side)

A member opens the vault with these commands. Each member reads only its own
share file `runtime/data/<name>/share.json` (written by the founder's M2 setup),
verifies the founder's commitments, and checks its own share `g^(s_i) = h_i`
before taking part. One member starts the opening and contributes its share;
the others contribute to the opening in progress:

```powershell
.\.venv\Scripts\python.exe -m treasury.member --name M1 --open-vault
.\.venv\Scripts\python.exe -m treasury.member --name M3 --contribute
.\.venv\Scripts\python.exe -m treasury.member --name M5 --contribute
```

`--open-vault` sends the M1 signed `open_vault` request (recorded in the M1
ledger, bound to this vault's `vault_id`) and then this member's decryption
share with its proof. `--contribute` sends only the share, to the opening
already in progress. Run the same with `M2`, `M4`, `M5` to show a second subset
opens the identical file (same SHA-256), and with only two members to show it
does not open.

For the mandatory attack A5, `--weak no-proof` omits the proof and `--cheat`
sends `d_i * g` (the cheating member). The four steps and the one-command
`python -m tools.demo_a5` walk-through are in `docs/M2_A5_SCRIPT.md`:

```powershell
.\.venv\Scripts\python.exe -m treasury.member --name M3 --contribute --cheat          # secure: rejected
.\.venv\Scripts\python.exe -m treasury.member --name M3 --contribute --weak no-proof --cheat  # weak
```

Run the founder's M2 setup (`founder --setup-vault`, above) before the live
multi-terminal run. `tests/test_m2_member.py` and `python -m tools.demo_a5`
also exercise the member side and A5 end to end.

## Bonus attack A6: dishonest founder (Milestone 2)

A6 is the team's one bonus attack. Use a fresh `runtime/` (setup is one-shot),
create the identities as above, then follow the four steps.

1. **Goal and weakness.** The founder gives M4 the share `f(4) + 1`, which does
   not match the commitments it publishes. With `--weak no-share-check` the
   members skip the check `g^(s_i) = h_i`, so M4 does not notice.

   ```powershell
   .\.venv\Scripts\python.exe -m treasury.founder --setup-vault --file treasury.txt --cheat-share M4
   ```

   The founder log shows `A6 DISHONEST FOUNDER: M4's share is f(4) + 1`.

2. **Run with the weakness.** Start the server normally, then:

   ```powershell
   .\.venv\Scripts\python.exe -m treasury.member --name M4 --check-share --weak no-share-check
   .\.venv\Scripts\python.exe -m treasury.member --name M1 --open-vault
   .\.venv\Scripts\python.exe -m treasury.member --name M4 --contribute --weak no-share-check
   .\.venv\Scripts\python.exe -m treasury.member --name M5 --contribute
   ```

   M4 logs `SKIPS the check`. The server logs, for M4,
   `g^z = T1*h_i^e: FAILED ... proof FAILED, rejected`.

3. **Damage.** Every opening that uses M4 stays at 2 of 3 shares. The server
   blames M4, but the founder cheated, and nobody checked the share when it
   was dealt. Restart the server to abandon this opening.

4. **Secure version.** Without the flag, M4's check fails right after setup:

   ```powershell
   .\.venv\Scripts\python.exe -m treasury.member --name M4 --check-share
   .\.venv\Scripts\python.exe -m treasury.member --name M1 --open-vault
   .\.venv\Scripts\python.exe -m treasury.member --name M2 --contribute
   .\.venv\Scripts\python.exe -m treasury.member --name M5 --contribute
   ```

   M4 logs `share check FAILED` and `signed COMPLAINT sent by M4 (seq 1)`, then
   refuses. The server logs `COMPLAINT from M4 ... The founder dealt a bad
   share; M4 is excluded`, the ledger gets `M4 share_complaint`, a share from
   M4 would get `complained`, and the vault opens with M1, M2, M5.
   The check is `member._check_own_share`. The server side is
   `vault_opening.handle_complaint`.

`python -m tools.demo_a6` shows the same four steps in one terminal with the
real founder setup in a temporary directory.

## M3 tally (server side, Malak)

The server multiplies the accepted ballots of a closed vote into `(C1, C2)`.
Any `t` members then decrypt only that total, exactly as they open the vault
in M2, with proofs. The server finds `T` (yes votes) by trying `0..k` ballots,
and the spending request passes iff `T >= 3`. The code is `treasury/tally.py`.
Ballot format, vote workflow and messages are in `docs/M3_INTERFACES.md`.

To check the tally on its own with the real founder setup, Lama's ballot
encryption and the real server-side code:

```powershell
.\.venv\Scripts\python.exe -m tools.demo_tally
.\.venv\Scripts\python.exe -m tools.demo_tally --votes 0 1 0 1 0 --decrypt-with M2 M4 M5
```

The server log shows `tally for vote 1 frozen: 5 ballots ... no ballot is
decrypted`, each share's two proof equations, and
`TALLY for vote 1: ... T=3 yes, 2 no of 5 ballots; spending request PASSES`.
No individual vote appears in the log.

## M3 vote workflow and member tally (Kiki)

A member's signed spending request opens a vote with a fresh number (reply
`request_result` carries `vote_number`); one vote is open at a time. Each
member casts one signed ballot; the vote closes when all members have voted or
a member sends a signed `close_vote` request, and the closed ballots are frozen
into the tally above. Then three members open only the total.

```powershell
.\.venv\Scripts\python.exe -m treasury.member --name M1 --amount 500 --reason speakers  # opens the vote
.\.venv\Scripts\python.exe -m treasury.member --name M1 --vote yes      # Lama's ballot client
# ... M2..M5 --vote ...
.\.venv\Scripts\python.exe -m treasury.member --name M1 --close-vote     # if not everyone voted
.\.venv\Scripts\python.exe -m treasury.member --name M1 --tally
.\.venv\Scripts\python.exe -m treasury.member --name M3 --tally
.\.venv\Scripts\python.exe -m treasury.member --name M5 --tally          # 3rd share -> T, pass/reject
```

`--close-vote` and `--tally` are Kiki's part; `--vote yes/no` (the ballot
client) is Lama's. `--tally` recomputes the aggregate
from the ballots the server lists and sends `d_i = C1^(s_i)` with the M2 proof,
so a share opens only the total. The four-step script, the integrated demo and
the "no vote in the clear" check are in `docs/M3_VOTE_SCRIPT.md`:

```powershell
.\.venv\Scripts\python.exe -m tools.demo_vote                      # full vote end to end
.\.venv\Scripts\python.exe -m tools.demo_vote --votes 0 1 0 0 0    # 1 yes: rejected
```

Milestone 3 has no mandatory attack; the selected bonus is A6, so the
unsigned-ballots bonus A7 is not implemented. Ordinary ballot tampering is
still rejected by the signature check (`tests/test_m3_vote.py`).

## Wireshark captures — making each one

On Windows install Npcap with loopback support and capture on the "Adapter for
loopback traffic capture"; on macOS use `lo0`, on Linux `lo`. In every capture
use the display filter `tcp.port == 5050 || tcp.port == 6000` and
Analyze > Follow > TCP Stream to read a conversation. Start the capture, run the
commands, then stop and save. Keep each program's `runtime/logs/<name>.log` from
the same run in the capture's folder.

Ready-made reference captures from these exact runs are in `captures/` (see
`captures/CAPTURES_README.md`); re-capture live for the evaluation.

**1_plain** — login and request readable. Start the capture, then:

```powershell
.\.venv\Scripts\python.exe -m treasury.server --weak no-encryption
.\.venv\Scripts\python.exe -m treasury.member --name M1 --weak no-encryption --login interactive
```

Point at the 127.0.0.1:5050 stream: the login `R`/`z` and the
`{"op":"spend","body":{"amount":50,"reason":"pizza"}}` request in clear.

**2_secure** — the same run, secure (restart without `--weak`):

```powershell
.\.venv\Scripts\python.exe -m treasury.server
.\.venv\Scripts\python.exe -m treasury.member --name M1 --login interactive
```

Point at the three clear handshake messages (GROUP inside both certificates, X
and Y), then only ciphertext, each frame starting with the nonce counter
0, 1, 2, ...

**3_A1_mitm** — the A1 weak run (server, Mallory, then M1), from the A1 section:

```powershell
.\.venv\Scripts\python.exe -m treasury.server --weak unsigned-handshake
.\.venv\Scripts\python.exe -m treasury.mallory --attack A1 --weak unsigned-handshake
.\.venv\Scripts\python.exe -m treasury.member --name M1 --port 6000 --weak unsigned-handshake
```

Point at the two TCP connections: M1 to Mallory on port 6000 and Mallory to the
server on port 5050. The X M1 sends differs from the X' Mallory sends onward
(both values are in `mallory.log`).

**6_replayed_frame** — the replay run (server, Mallory, then M1), secure:

```powershell
.\.venv\Scripts\python.exe -m treasury.server
.\.venv\Scripts\python.exe -m treasury.mallory --attack replay-frame
.\.venv\Scripts\python.exe -m treasury.member --name M1 --port 6000
```

Point at the repeated nonce counter on the resent frame and the server closing
the connection (`server.log`: "Unexpected encrypted frame counter").

Captures `4_A3_short_challenge` and `5_A4_replay` belong to bonus attacks A3/A4,
which this team did not select; confirm with the TA whether they are waived.

## Files and evidence

Private role files stay under `runtime/data/<role>/`; public trust,
key requests and certificates are under `runtime/public/`. Logs are
`runtime/logs/<name>.log`. Git ignores runtime data and private files.
Never commit signing keys, login secrets, shares or virtual environments.

Use `secrets` for secret random values. Keep `GROUP` consistent in
certificates, transcripts, hashes and key derivation. Request identity must
come from the verified Session, never an application claim.

Reference captures are in `captures/` (each with its run logs; see
`captures/CAPTURES_README.md`), and `sudo python3 tools/capture_m1.py . <out_dir>`
regenerates them on Linux as `.pcapng` files. See "Wireshark captures" above for how to make each one. The design
sheets are `docs/DESIGN_SHEET_M1.md`, `docs/DESIGN_SHEET_M2.md` and `docs/DESIGN_SHEET_M3.md`; the screen recordings remain submission work. Review any
capture/log evidence before publishing it.
