# A1 screen-recording script (≤ 3 minutes)

Mandatory attack A1, unsigned handshake. Four steps from the overview: state the
goal and weakness, run with the flag and show logs + Wireshark, show the damage,
then restart without the flag and show exactly what stops Mallory. Record with
OBS at ≤ 3 minutes.

> Tip: `python -m tools.demo_a1` walks these four steps in one terminal with
> on-screen banners and pauses, so you can record and just advance through it
> (keep Wireshark capturing alongside). Use the separate-terminal commands below
> if you prefer the classic layout.

## Before you hit record (not filmed)

- Fresh identities so the run is clean:
  `founder --init-key`, `server --init-key`, `member --name M1 --init-key`,
  then `founder --issue-cert server`, `founder --issue-cert M1`.
- Open Wireshark on the loopback adapter, filter
  `tcp.port == 5050 || tcp.port == 6000`, and clear it so it is empty.
- Arrange four visible panes: **Server**, **Mallory**, **M1**, **Wireshark**.
- Have `treasury/channel.py` open at `member_handshake` for step 4.

## Shot list

### 0:00–0:20 — Step 1: goal and weakness
Say: "Attack A1. Mallory is a man in the middle. With `--weak
unsigned-handshake` nobody signs the handshake, so she does her own handshake
with each side, reads M1's login and requests, and tries to change a signed
request. M1 connects to Mallory on port 6000; Mallory forwards to the real
server on 5050."

### 0:20–1:10 — Step 2: run the weak version
Start the capture, then run, one per pane:

```
python -m treasury.server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake --tamper-request
python -m treasury.member --name M1 --port 6000 --weak unsigned-handshake
```

- Point at **Mallory's log**: `read M1 -> server: {... "z" ...}` and
  `read M1 -> server: {"body":{"amount":50,...},"op":"spend", ...}` — she sees
  the login and the request in clear.
- Point at **Wireshark**: two TCP connections, M1↔6000 and Mallory↔5050. Open
  Follow TCP Stream on the handshake and show the X on the 6000 side differs
  from the X' on the 5050 side.

### 1:10–1:40 — Step 3: the damage, and its limit
- Mallory's log: `TAMPER: changed spend amount 50 -> 51 but kept the original
  signature ...`.
- Server's log: `request M1 seq ... spend: ... ECDSA signature does not verify,
  rejected (bad_signature)`.
- Say: "She reads everything, but the request is signed by M1's key over the
  original body, so her change is rejected. She can eavesdrop, not forge."

### 1:40–2:40 — Step 4: the secure version stops her
Stop all three. Clear Wireshark. Restart without `--weak`:

```
python -m treasury.server
python -m treasury.mallory --attack A1
python -m treasury.member --name M1 --port 6000
```

- Point at **M1's log**: `handshake rejected: Handshake signature verification
  failed; closing connection`.
- Point at **Mallory's log**: `member rejected the handshake and sent nothing
  usable ...; Mallory read no login and no request`.
- Switch to `treasury/channel.py`, `member_handshake`, and read the check:
  `_verify_signature(peer_key, ["hs-server", GROUP, member_name, X, Y],
  reply["sig"])`. Say: "The server signs its own X', but M1 verifies the
  signature against the X **M1** sent. They differ, the signature fails, M1
  closes before any login."

### 2:40–3:00 — One-line close
Say: "Weak: Mallory reads the login and the request but cannot forge a signed
request. Secure: the signed handshake binds X and Y, so the man in the middle is
rejected at the handshake."

## Notes
- If you would rather show the eavesdrop and the forgery attempt separately, run
  once without `--tamper-request` (step 2, reading) and once with it (step 3,
  rejected). With time tight, `--tamper-request` shows both at once.
- The matching logs and a reference capture for this run are in
  `captures/3_A1_mitm/`.
