# M2 interfaces: vault package, opening messages, threshold API

Malak's server side (`treasury/vault_opening.py`, `treasury/opening.py`,
`treasury/sharing.py`) is written against the formats below. They are a
**proposal for team agreement**: Lama's founder setup must write the
package, and Kiki's member must send the messages, exactly like this, or we
change this document and the code together.

All large integers are minimal lowercase hex strings on the wire and in files
(`format(x, "x")`). Signatures are `crypto_utils.sign_json` (ECDSA P-256,
SHA-256, hex DER) over the canonical JSON of every field except `sig`, the same
rule as certificates.

## 1. Files the founder writes (Lama)

`runtime/public/vault/commitments.json`

```json
{"group": GROUP, "t": 3, "n": 5,
 "commitments": ["<C_0>", "<C_1>", "<C_2>"],
 "sig": "<founder signature>"}
```

* `commitments[j] = g^(a_j) mod p` for j = 0..t-1, with `a_0 = s`. So there are
  exactly `t` of them, and `h = C_0`.
* The server refuses the package unless the founder signature verifies,
  `group == GROUP`, `1 <= t <= n <= 5` and every `C_j` is a subgroup element.

`runtime/public/vault/vault.json`

```json
{"group": GROUP, "c1": "<g^r>", "c2": "<m*h^r>", "file": {...}, "sig": "<founder signature>"}
```

* `file` is Lama's encrypted-file object (for example nonce and ciphertext).
  The server never looks inside it. It only passes it to Lama's function below.
* The founder also signs this package, so nobody can swap `c1`, `c2` or the
  file. This is not in the handout; it is our proposal.

Share files stay private to each member (Lama/Kiki choose the layout). The
server never reads them. The agreed layout is in section 7 below.

## 2. The function the server needs from Lama

```python
# treasury/vault.py
def decrypt_file(m: int, file: dict) -> bytes:
    """Derive the AES-256-GCM key from m with HKDF exactly as at setup and
    decrypt. Raise cryptography.exceptions.InvalidTag (or ValueError) when it
    does not authenticate."""
```

Agreed KDF: HKDF-SHA256, input `m` as 256 big-endian bytes, no salt, info
`ICS505|GROUP|vault-file`, 32-byte key. AES-256-GCM with a fresh 12-byte nonce
and no associated data; `file = {"nonce", "ciphertext"}` in hex, the tag at the
end of the ciphertext.

The server loads it only when it combines, the same way `channel.py` loaded the
identity helpers in M1. Until it exists the opening ends with "failed" and the
log says the module is missing.

## 3. Messages on the M1 secure channel (Kiki's member side)

Every message needs a logged-in session. The server takes the member's name,
and so its index `i` (M3 → 3), from the authenticated session, never from the
message.

| Member sends | Server answers |
|---|---|
| `{"type": "vault_info"}` | `{"type": "vault_info", "commitments": <signed package above>, "vault": {"vault_id", "c1", "c2"}, "opening": null or {"opening_id", "requester", "accepted": [i...], "t"}}` |
| M1 signed request: `{"type": "request", "op": "open_vault", "seq", "body": {"vault_id": "<64 hex>"}, "sig"}` | `{"type": "open_started", "opening_id": "<16 hex>", "seq", "vault_id", "c1", "t"}` |
| M1 signed request: `{"type": "request", "op": "share_complaint", "seq", "body": {"vault_id": "<64 hex>"}, "sig"}` (only after `g^(s_i) != h_i`) | `{"type": "complaint_recorded", "seq", "vault_id"}` |
| `{"type": "decryption_share", "opening_id", "d": "<d_i>", "proof": {"T1", "T2", "z"}}` | `{"type": "share_result", "opening_id", "status": "accepted", "accepted": k, "t"}`, or at the t-th share `"status": "opened", "members": [...], "sha256", "size"` or `"status": "failed"` |

* `vault_id = SHA-256(canonical ["vault", GROUP, c1, c2])` in hex. A member
  signs it inside the open request, so its consent covers exactly this
  ciphertext. The open request goes into the M1 ledger and uses the M1
  `seq` rules.
* Under `--weak no-proof` (A5) members leave out `"proof"`. The server checks
  no proof but still requires a valid group element, a logged-in member and
  one share per member.
* Errors are `{"type": "error", "code": ...}` with code `login_required`,
  `no_vault`, `bad_request`, `bad_signature`, `stale_sequence`,
  `opening_in_progress`, `no_opening`, `wrong_opening`, `not_member`,
  `duplicate_share`, `invalid_proof`, `excluded` or `complained`.
* A share complaint (A6) uses the same M1 request checks as an open request
  (signature, `seq`, ledger). The server logs `COMPLAINT from Mi` and accepts
  no decryption share from that member for this vault (`complained`). The
  record is in memory and in the ledger; a server restart keeps the ledger
  entry, and the member itself still refuses because its check still fails. A rejected share changes
  nothing and the connection stays open.

The proof Kiki's `opening.make_decryption_share` must produce:

```
d_i = c1^(s_i) mod p
w   fresh from secrets
T1  = g^w mod p,   T2 = c1^w mod p
e   = opening.decryption_challenge(i, c1, h_i, d_i, T1, T2, q)   # = H("dec", i, c1, h_i, d_i, T1, T2)
z   = (w + e * s_i) mod q
h_i = sharing.verification_key(i, commitments, p, q)
```

## 4. Opening rules on the server

* **One opening at a time.** It starts with an accepted open request. It ends
  when the t-th accepted share arrives: the file opens or fails. After that a
  new open request is needed. State is in memory, so a server restart abandons
  an open opening.
* **Shares that count.** A share counts only if both proof equations hold.
  Each member counts at most once.
* **Failed proofs.** A member whose proof fails is named in the log and
  excluded from that opening. The opening continues and needs another member.
* **Opened file.** The server writes it to `runtime/data/server/opened_vault.bin`
  and logs its SHA-256. Comparing the hash shows that two subsets opened the
  same file.
* **What is never logged.** The server never logs `m`, `D` or the file key.

## 5. Threshold API for M3 (frozen after M2)

```python
opening.verify_decryption_share(i, c1, h_i, d_i, proof, p, q, g) -> bool
opening.check_decryption_proof(...)  -> {"e", "first", "second"} | None   # for logs
opening.combine_decryption_shares({i: d_i}, p, q) -> D                   # = c1^s
opening.threshold_decrypt(c1, c2, {i: d_i}, t, p, q) -> m                 # raises InsufficientShares
sharing.verification_key(i, commitments, p, q) -> h_i
sharing.lagrange_coefficient(i, S, q) -> lambda_i
vault_opening.ciphertext_id(c1, c2, label="vault")                        # M3: label "tally"
```

`threshold_decrypt` works on any ElGamal pair under `h`. In M3 the server
passes the aggregate `(C_1, C_2)` and gets `g^T` back. The file step stays
separate (`VaultOpener`).

## 7. Member share file and member side (Kiki)

The founder (Lama) writes one private share file per member at setup; each
member reads only its own. Layout (agreed Kiki↔Lama), at
`runtime/data/<name>/share.json`:

```json
{"group": GROUP, "name": "M3", "index": 3, "share": "<s_i hex>"}
```

* `index` is the member's position M1→1 … M5→5; the reader cross-checks it
  against the name, so a swapped file is rejected. `share` is `s_i = f(i)` in
  `0..q-1`, minimal lowercase hex. The share is secret and never logged.
* `role_files.load_share(name) -> (index, s_i)` reads and validates it.

The member side is now implemented (`treasury/opening.py`,
`treasury/member.py`):

```python
opening.make_decryption_share(s_i, i, c1, commitments, *, p=P, q=Q, g=G, d_i=None)
    -> (d_i, {"T1", "T2", "z"})          # d_i may be overridden only for A5
```

* The member verifies the founder-signed commitments
  (`verify_commitment_package`), recomputes `h_i` itself, and checks
  `g^(s_i) == h_i` before taking part. On a mismatch it sends the signed
  `share_complaint` (section 3) and refuses. `member --check-share` runs only
  this check, right after setup. `--weak no-share-check` (A6) skips it.
* It also checks `vault_id == ciphertext_id(c1, c2)` before signing the open
  request, so its consent is bound to exactly this ciphertext.
* CLI: `member --open-vault` (sign the open request and contribute a share),
  `member --contribute` (add a share to the opening in progress) and `member
  --check-share`; `--weak no-proof` and `--cheat` drive A5, `--weak
  no-share-check` with `founder --cheat-share M4` drives A6.

The founder setup (`commitments.json`, `vault.json`, share files) and
`treasury/vault.py` are merged, so the live multi-terminal run uses the real
pieces. `python -m tools.demo_a5` and `python -m tools.demo_a6` run the same
real setup in a temporary directory.

## 6. How to explain each check (Malak)

* **h_i from public values.** `h_i = C_0 · C_1^i · C_2^(i²) = g^(s + a_1 i + a_2 i²) = g^f(i) = g^(s_i)`.
  The server knows every member's "public share" without knowing any share.
* **The proof, equation 1: `g^z = T_1 · h_i^e`.** Expand the right side:
  `g^w · g^(s_i e) = g^(w + e s_i) = g^z`. It holds only if the member knows
  `s_i = log_g h_i`, because `e` is fixed by the hash *after* `T_1` and `T_2`
  are chosen.
* **The proof, equation 2: `c_1^z = T_2 · d_i^e`.** The same `z` must also work
  with base `c_1`. That forces `d_i = c_1^(s_i)` with the same `s_i`.
* **A5.** M3 sends `d_3 · g`. Equation 1 still holds (it does not involve
  `d_i`), but equation 2 fails: `T_2 · (d_3 g)^e = c_1^z · g^e ≠ c_1^z`.
* **Lagrange.** `lambda_i = ∏_{j≠i} j/(j−i) mod q` are the weights with
  `f(0) = Σ lambda_i f(i)` for any t points, because a degree t−1 polynomial is
  fixed by t points.
* **Combining.** `D = ∏ d_i^(lambda_i) = c_1^(Σ lambda_i s_i) = c_1^s = g^(r s) = h^r`.
  Then `m = c_2 / D = m · h^r / h^r`. The weights go into the exponent of `d_i`.
  Nobody adds up `lambda_i s_i`, so `s` never exists.
* **Why 2 shares reveal nothing.** With t = 3, for any guess of `s` there is
  exactly one degree-2 polynomial through `(0, guess)` and the two known
  points. Every value of `s` is equally possible.
* **The share check (A6).** `g^(s_i) = g^f(i) = ∏ C_j^(i^j) = h_i`, so a share
  that is off by anything fails it, and the member finds out at setup instead
  of being blamed for a failed proof later.
* **Why the cheater stays unknown in weak mode.** Without proofs the server has
  only the `d_i` values. The result is wrong, but any of the three could be the
  bad one.
* **If the founder kept `s`.** It could decrypt the vault (`m = c_2 / c_1^s`)
  and every M3 ballot alone. Distributed key generation removes the dealer:
  each member shares its own random polynomial and `s` is the sum of their
  secrets, so nobody ever knows it.
