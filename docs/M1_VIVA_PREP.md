# Milestone 1 — live-defense notes

Full answers to the three questions the handout says to be ready for, with the
code each one points at, plus a quick map for "explain any part of the code".

---

## 1. Why fresh `x` and `y` every connection protect old sessions if a long-term key is stolen later (forward secrecy)

**The point.** The session's encryption keys come only from the *ephemeral*
Diffie–Hellman values, not from the long-term signing keys. So a signing key
stolen tomorrow cannot decrypt a conversation recorded today.

**How it works in our code.** For each connection the member picks a fresh
secret `x` and the server a fresh `y` (`channel._ephemeral_key`, a brand-new
P-256 key per handshake). They exchange `X = xP` and `Y = yP` and compute the
same shared point by ECDH:

```
shared = x·Y = y·X = xy·P        (channel.member_handshake / server_handshake)
keys   = HKDF-SHA256(shared, info = "ICS505|GROUP|channel|" + SHA256(transcript))
```

The long-term ECDSA keys only **sign** the handshake transcript
(`["hs-server", …]`, `["hs-member", …]`); they are never fed into `shared`.

**Why a later key theft does not help.** An eavesdropper who recorded a past
session has `X` and `Y` (they are public) and, after the theft, the long-term
private key. To read the session they still need `xy·P` from `X = xP` and
`Y = yP` — that is the Diffie–Hellman problem, and the long-term key is no help
with it. `x` and `y` were random, used once, and erased: the ephemeral private
keys are local variables that go out of scope when the handshake returns, and
`SecureChannel.close` (called from `Session.close`) drops the derived keys. The
stolen key lets Mallory impersonate someone in **new** handshakes, but it cannot
reconstruct the keys of **old** ones. That property is forward secrecy.

---

## 2. Why a login transcript tells the server nothing about `x_M`, even though it sees `R`, `e` and `z`

**The point.** This is a Schnorr proof of knowledge of `x_M` where
`X_M = g^{x_M} mod p`. The server is convinced the member knows `x_M`, yet the
transcript it sees could have been produced without `x_M` at all, so it carries
no information about the secret.

**The transcript.** `R = g^k` (fresh random `k`), challenge `e`, response
`z = k + e·x_M mod q`, accepted iff `g^z = R · X_M^e mod p`
(`login.make_interactive_commitment / make_interactive_response /
verify_interactive_login`).

**Two ways to say why it leaks nothing:**

- *One equation, two unknowns.* The server sees `z = k + e·x_M mod q`. `k` is
  fresh, uniform and secret (from `secrets`, never reused), so `z` is a uniform
  value that masks `x_M` exactly like a one-time pad. From one transcript you
  cannot separate `k` from `x_M`.
- *Simulation (zero-knowledge).* Pick any `z` at random and set
  `R = g^z · X_M^{−e}`. Then `g^z = R · X_M^e` holds by construction, and this
  fake `(R, e, z)` has the *same distribution* as a real one. Anyone — including
  the server — can make a convincing transcript without knowing `x_M`, so a real
  transcript cannot contain anything the server did not already have. (This is
  exactly the trick attack A3 abuses when the challenge is only 4 bits.)

**Non-interactive version.** Same proof with `e = H("login", name, X_M, R, N)`
(`encoding.H`, `login.make_noninteractive_response`); the server-chosen one-use
`N` stops replay. GROUP is inside `H`, so a transcript from another group never
verifies here.

---

## 3. Why one reused signing nonce exposes the whole private key (attack A2 theory)

**The point.** ECDSA's per-signature nonce `k` must be fresh and secret. Two
signatures made with the *same* `k` give two linear equations in the two
unknowns `k` and the private key `a`, so both fall out with simple algebra.

**The algebra.** With private key `a`, nonce `k`, `r = (kG).x mod n` and message
hashes `m1, m2` (`n` = order of P-256):

```
s1 = k^{-1}(m1 + r·a)        s2 = k^{-1}(m2 + r·a)
```

Same `k` ⇒ same `r`. Subtract:

```
s1 − s2 = k^{-1}(m1 − m2)   ⇒   k = (m1 − m2)·(s1 − s2)^{-1} mod n
```

Then from `s1`:

```
s1·k = m1 + r·a             ⇒   a = (s1·k − m1)·r^{-1} mod n
```

Two signatures that share `r` are the tell-tale sign, and they hand over `a` —
the member's whole long-term key. That is why every signature must draw a fresh
random `k`; the library does this for us (`crypto_utils.sign_json` uses the
standard ECDSA, which generates a fresh nonce each time). The weakened A2 signer
would force a fixed `k`; we do not select A2, but the recovery above is the
answer if the examiner hands you two nonce-reusing signatures to break.

---

## Quick code map — "explain any part of the code"

Likely examiner prompts (from the overview) and where to point:

- **"Change one character in this signed request; show it is rejected."** The
  server re-verifies `sign_json` over `["request", GROUP, name, seq, op, body]`
  in `requests.ServerState.accept_request`; any change breaks the ECDSA check →
  `bad_signature`, and nothing is written.
- **"Replay this login."** Interactive: the server issues a fresh 128-bit `e`
  and binds one `pending_login` to the connection. Non-interactive: `N` is
  issued and `consume_nonce` marks it used before success, so a replayed
  `(R, z)` fails (`login.py`, `requests.ServerState.issue_login_nonce /
  consume_nonce`). A replayed *frame* hits the counter check in
  `SecureChannel.decrypt`.
- **"Replay an old request (old seq)."** `accept_request` requires
  `seq > last_seq` → `stale_sequence`; see `--seq` in `member.py`.
- **"Show where GROUP enters this hash and this certificate."** `encoding.H`
  puts GROUP in `["ICS505", GROUP, label, …]`; `certificates.create_certificate`
  /`verify_certificate` put it in the signed fields and check `group == GROUP`.
- **"Show the login packet in Wireshark."** Capture `1_plain` (R, z readable);
  in secure mode it is ciphertext (`2_secure`).
- **"Wrong issuer / group / name certificate."** `certificates.verify_certificate`
  checks founder signature, GROUP, expected name, expiry; demo with
  `treasury.cert_demo`.
- **"Tamper with an encrypted frame."** `SecureChannel.decrypt` fails the
  AES-GCM tag or the nonce counter and closes; demo with
  `treasury.mallory --attack tamper-frame` / `replay-frame`.

Everyone on the team should be able to walk through `channel.py`
(handshake + `SecureChannel`), `login.py` (both proofs) and `requests.py`
(signature + seq + ledger), since any student may be asked about any part.
