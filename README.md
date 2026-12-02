# Treasury project

M1 now has owner key setup, founder-signed certificates, a signed encrypted
channel and both login methods. Signed requests, the ledger and A1 are still
waiting for Kenzy's implementation. This is not a completed M1 submission.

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

Normal server mode will load Kenzy's `requests.ServerState` and
`handle_request_message` from `runtime/data/server/state.json` once integrated.
Until then it exits with a clear dependency message. The two stores are
separate; a later full server registers the member's existing public login
value again. Member requests default to spend 50 for pizza and support
`--op`, `--amount`, `--reason` and explicit test sequence `--seq`.
Without the request signer, use `--login-only`.

## Transport modes

Secure mode is the default. The following deliberate weaknesses are explicit
options on both endpoints:

- `--weak unsigned-handshake`: certificates are checked and traffic is
  encrypted, but handshake signatures are omitted. This supplies the A1 hook;
  Mallory's proxy demonstration is still pending.
- `--weak no-encryption`: the handshake remains signed, then application
  frames are plaintext for the required capture.

For a selected mode, add the same option to server and member commands.
`--expect-member M1` pins the server to M1 for wrong-name rejection tests.
`--host` and `--port` override localhost:5050; Mallory uses port 6000.

The original cleartext hello is available only with explicit `--baseline`
on server and member. It does not perform the secure handshake or login.

## Files and evidence

Private role files stay under `runtime/data/<role>/`; public trust,
key requests and certificates are under `runtime/public/`. Logs are
`runtime/logs/<name>.log`. Git ignores runtime data and private files.
Never commit signing keys, login secrets, shares or virtual environments.

Use `secrets` for secret random values. Keep `GROUP` consistent in
certificates, transcripts, hashes and key derivation. Request identity must
come from the verified Session, never an application claim.

Wireshark captures use loopback with
`tcp.port == 5050 || tcp.port == 6000`. On Windows, install Npcap's
loopback support. The attack demos, captures and final design sheet remain
submission work. Review any capture/log evidence before publishing it.
