"""Milestone 2 server side: verified vault package, opening state and combining.

Owner: Malak. The founder setup that writes the package (Lama) and the
member that sends decryption shares (Kiki) talk to this module only through
the formats in docs/M2_INTERFACES.md.

Flow on the server, one logged-in member connection at a time:

  1. vault_info        any logged-in member reads the founder-signed
                       commitments, the vault ciphertext (c_1, c_2) and the
                       active opening, if there is one.
  2. request op=open_vault
                       a member's M1 signed request (seq + ECDSA signature,
                       recorded in the ledger) starts one opening.
  3. decryption_share  each agreeing member sends d_i with its proof. The
                       server takes i from the authenticated session, never
                       from the message, checks both proof equations against
                       h_i and counts only shares that pass, once per member.
                       A member whose proof fails is excluded for the
                       rest of that opening.
  4. at t accepted shares the server combines them (Lagrange in the
     exponent), recovers m = c_2 / D and decrypts the file. s is never
     formed; neither is any s_i.

  A6 (bonus): request op=share_complaint
                       a member whose g^(s_i) != h_i sends a signed complaint
                       (also in the ledger). The server logs it and accepts no
                       decryption share from that member for this vault.

``--weak no-proof`` (attack A5) skips step 3's proof check only: d_i must
still be a valid group element, from a logged-in member, once per member.
"""
from dataclasses import dataclass, field
from importlib import import_module
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import tempfile

from cryptography.exceptions import InvalidTag

from . import channel, crypto_utils
from .config import DATA_DIR, GROUP, MEMBER_NAMES, PUBLIC_DIR
from .encoding import canonical_json
from .group_params import G, P, Q, valid_group_element
from .opening import InsufficientShares, check_decryption_proof, threshold_decrypt
from .requests import RequestRejected
from .sharing import lagrange_coefficient, verification_key

VAULT_DIR = PUBLIC_DIR / "vault"
COMMITMENTS_PATH = VAULT_DIR / "commitments.json"
VAULT_PATH = VAULT_DIR / "vault.json"
OPENED_PATH = DATA_DIR / "server" / "opened_vault.bin"

OPEN_OP = "open_vault"
COMPLAINT_OP = "share_complaint"
VAULT_OPS = (OPEN_OP, COMPLAINT_OP)  # a tuple: "op" may be unhashable junk
WEAK_MODES = {None, "no-proof"}
_HEX = re.compile(r"0|[1-9a-f][0-9a-f]*")
_ID = re.compile(r"[0-9a-f]{64}")
_OPENING_ID = re.compile(r"[0-9a-f]{16}")


class VaultSetupError(ValueError):
    """The public vault package is missing, malformed or not signed by the founder."""


class OpeningRejected(Exception):
    """A vault message that must not change the opening. ``code`` goes on the wire."""

    def __init__(self, code: str, reason: str = ""):
        super().__init__(reason or code)
        self.code = code
        self.reason = reason or code


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _hex_int(value) -> int | None:
    """Minimal lowercase hex, as every large integer travels; None if malformed."""
    if not isinstance(value, str) or len(value) > 1024 or not _HEX.fullmatch(value):
        return None
    return int(value, 16)


def _short(value: int) -> str:
    return format(value, "x")[:8]


def ciphertext_id(c1: int, c2: int, label: str = "vault") -> str:
    """SHA-256 of canonical ["<label>", GROUP, c_1, c_2]: names one ciphertext.

    The open request signs this id, so a member's consent is bound to this
    exact ciphertext. M3 can reuse it with label "tally" for an aggregate.
    """
    return hashlib.sha256(canonical_json(
        [label, GROUP, format(c1, "x"), format(c2, "x")])).hexdigest()


# --- Loading and checking the founder's public package ---

def _signed_fields(package: dict, fields: set, founder_public_key, what: str) -> dict:
    if not isinstance(package, dict) or set(package) != fields | {"sig"}:
        raise VaultSetupError(f"{what} has the wrong fields")
    if package.get("group") != GROUP:
        raise VaultSetupError(f"{what} belongs to a different GROUP")
    unsigned = {key: value for key, value in package.items() if key != "sig"}
    if not crypto_utils.verify_json(founder_public_key, unsigned, package["sig"]):
        raise VaultSetupError(f"{what} is not signed by the founder")
    return unsigned


def verify_commitment_package(package: dict, founder_public_key) -> tuple[int, int, list[int]]:
    """Return (t, n, [C_0..C_{t-1}]) from a founder-signed commitment package."""
    unsigned = _signed_fields(package, {"group", "t", "n", "commitments"},
                              founder_public_key, "Commitment package")
    t, n, encoded = unsigned["t"], unsigned["n"], unsigned["commitments"]
    if not (_is_int(t) and _is_int(n) and 1 <= t <= n <= len(MEMBER_NAMES)):
        raise VaultSetupError(f"Need 1 <= t <= n <= {len(MEMBER_NAMES)} members")
    if not isinstance(encoded, list) or len(encoded) != t:
        raise VaultSetupError("A degree t-1 polynomial needs exactly t commitments")
    commitments = [_hex_int(value) for value in encoded]
    if any(value is None or not valid_group_element(value) for value in commitments):
        raise VaultSetupError("Every commitment must be a subgroup element")
    return t, n, commitments


def verify_vault_package(package: dict, founder_public_key) -> tuple[int, int, dict]:
    """Return (c_1, c_2, file) from a founder-signed vault package."""
    unsigned = _signed_fields(package, {"group", "c1", "c2", "file"},
                              founder_public_key, "Vault package")
    c1, c2 = _hex_int(unsigned["c1"]), _hex_int(unsigned["c2"])
    if c1 is None or c2 is None or not valid_group_element(c1) or not valid_group_element(c2):
        raise VaultSetupError("Vault c_1 and c_2 must be subgroup elements")
    if not isinstance(unsigned["file"], dict):
        raise VaultSetupError("Vault file must be a JSON object")
    return c1, c2, unsigned["file"]


@dataclass(frozen=True)
class PublicVault:
    t: int
    n: int
    commitments: tuple
    c1: int
    c2: int
    file: dict = field(repr=False)
    vault_id: str
    commitment_package: dict = field(repr=False)


def load_public_vault(founder_public_key, directory: Path = VAULT_DIR) -> PublicVault:
    """Read and verify commitments.json and vault.json written at founder setup."""
    paths = (Path(directory) / "commitments.json", Path(directory) / "vault.json")
    try:
        commitment_package, vault_package = (
            json.loads(path.read_text(encoding="utf-8")) for path in paths)
    except FileNotFoundError as exc:
        raise VaultSetupError(f"No vault package yet ({exc.filename}); run founder setup") from exc
    except (OSError, ValueError) as exc:
        raise VaultSetupError(f"Unreadable vault package: {exc}") from exc
    t, n, commitments = verify_commitment_package(commitment_package, founder_public_key)
    c1, c2, file = verify_vault_package(vault_package, founder_public_key)
    return PublicVault(t, n, tuple(commitments), c1, c2, file,
                       ciphertext_id(c1, c2), commitment_package)


def _lama_decrypt_file(m: int, file: dict) -> bytes:
    """Founder's file format: treasury.vault.decrypt_file(m, file) -> bytes (Lama)."""
    try:
        vault = import_module(".vault", __package__)
    except ModuleNotFoundError as exc:
        if exc.name != f"{__package__}.vault":
            raise
        raise RuntimeError("Lama's treasury.vault.decrypt_file must be integrated "
                           "before the server can decrypt the vault file") from exc
    return vault.decrypt_file(m, file)


# --- Opening state ---

def judge_share(info, name: str, i: int, c1: int, h_i: int, d_i: int, proof: dict | None,
                counted: int, t: int) -> str | None:
    """Check both proof equations for one decryption share and log the verdict.

    Shared by the M2 vault opening and the M3 tally, so both use exactly the
    same check and the same log line. ``info`` is a logger-style function,
    ``counted`` the number of shares already accepted. Returns None when the
    share passes, otherwise the reason it was rejected.
    """
    checks = None if proof is None else check_decryption_proof(i, c1, h_i, d_i, proof, P, Q, G)
    if checks is None:
        info("decryption share from %s (i=%d): d=%s missing or malformed proof, rejected "
             "(not counted, %d/%d)", name, i, _short(d_i), counted, t)
        return "missing or malformed proof"
    verdict = checks["first"] and checks["second"]
    info("decryption share from %s (i=%d): d=%s h_i=%s T1=%s T2=%s e=%s z=%s; "
         "g^z = T1*h_i^e: %s; c1^z = T2*d_i^e: %s; %s (%d/%d)",
         name, i, _short(d_i), _short(h_i), _short(proof["T1"]), _short(proof["T2"]),
         _short(checks["e"]), _short(proof["z"]),
         "OK" if checks["first"] else "FAILED", "OK" if checks["second"] else "FAILED",
         "accepted" if verdict else "proof FAILED, rejected (not counted)",
         counted + 1 if verdict else counted, t)
    return None if verdict else "decryption proof failed"


def member_index(name: str, n: int) -> int:
    """M3 -> 3. Only members 1..n hold a share of the vault key."""
    if name not in MEMBER_NAMES:
        raise OpeningRejected("not_member", f"{name} is not a member")
    index = MEMBER_NAMES.index(name) + 1
    if index > n:
        raise OpeningRejected("not_member", f"{name} holds no share when n={n}")
    return index


class VaultOpener:
    """One server's opening state for one verified vault.

    At most one opening collects shares at a time. It ends when the file
    opens or fails to open; a new signed open request starts the next one.
    State is kept in memory: restarting the server abandons an opening.
    """

    def __init__(self, vault: PublicVault, *, weak=None, decrypt_file=None,
                 logger=None, output_path: Path | None = OPENED_PATH):
        if weak not in WEAK_MODES:
            raise ValueError("Vault opening supports only the no-proof weakness")
        self.vault = vault
        self.weak = weak
        self.decrypt_file = decrypt_file or _lama_decrypt_file
        self.log = logger
        self.output_path = output_path
        # h_i for every member, from public commitments only.
        self.h = {i: verification_key(i, list(vault.commitments), P, Q)
                  for i in range(1, vault.n + 1)}
        self.opening = None
        # Members whose signed complaint says their share does not match the
        # commitments (A6). Their decryption shares are not accepted.
        self.complaints = {}

    def _info(self, message, *args):
        if self.log is not None:
            self.log.info(message, *args)

    def member_index(self, name: str) -> int:
        """M3 -> 3. Only members 1..n of this vault hold a share."""
        return member_index(name, self.vault.n)

    def record_complaint(self, name: str, seq: int) -> int:
        """Log a member's signed complaint (already verified and in the ledger)."""
        i = self.member_index(name)
        self.complaints[name] = seq
        self._info("COMPLAINT from %s (i=%d, seq %d) for vault_id=%s: its share does not "
                   "match the founder's commitments (g^s_i != h_i=%s). The founder dealt "
                   "a bad share; %s is excluded from openings of this vault",
                   name, i, seq, self.vault.vault_id[:8], _short(self.h[i]), name)
        return i

    def summary(self) -> dict | None:
        if self.opening is None:
            return None
        return {"opening_id": self.opening["id"], "requester": self.opening["requester"],
                "accepted": sorted(self.opening["shares"]), "t": self.vault.t}

    def check_can_start(self) -> None:
        if self.opening is not None:
            raise OpeningRejected("opening_in_progress",
                                  f"opening {self.opening['id']} is still collecting shares")

    def start(self, requester: str, seq: int) -> str:
        self.check_can_start()
        opening_id = secrets.token_hex(8)
        self.opening = {"id": opening_id, "requester": requester, "seq": seq,
                        "shares": {}, "rejected": []}
        self._info("vault open request from %s (seq %d) accepted: opening %s started, "
                   "vault_id=%s c1=%s, need t=%d verified shares from %d members%s",
                   requester, seq, opening_id, self.vault.vault_id[:8], _short(self.vault.c1),
                   self.vault.t, self.vault.n,
                   " [WEAK no-proof: proofs are NOT checked]" if self.weak else "")
        return opening_id

    def submit_share(self, name: str, opening_id, d_i: int, proof: dict | None) -> dict:
        """Check one member's d_i; count it only if it passes. Returns the status."""
        if self.opening is None:
            raise OpeningRejected("no_opening", "no opening is collecting shares")
        if opening_id != self.opening["id"]:
            raise OpeningRejected("wrong_opening", f"share is for opening {opening_id!r}")
        i = self.member_index(name)
        if name in self.complaints:
            raise OpeningRejected("complained",
                                  f"{name} complained that its share is bad")
        if i in self.opening["shares"]:
            raise OpeningRejected("duplicate_share", f"{name} already gave a share")
        if name in self.opening["rejected"]:
            # A failed proof identifies the cheater: it takes no further part in
            # this opening, and another member's share is needed instead.
            raise OpeningRejected("excluded", f"{name}'s proof already failed in this opening")
        if not valid_group_element(d_i):
            raise OpeningRejected("bad_request", "d_i is not a subgroup element")
        h_i, c1 = self.h[i], self.vault.c1
        count = len(self.opening["shares"])
        if self.weak == "no-proof":
            self._info("decryption share from %s (i=%d): d=%s; proof NOT checked "
                       "(--weak no-proof), counted (%d/%d)", name, i, _short(d_i),
                       count + 1, self.vault.t)
        else:
            reason = judge_share(self._info, name, i, c1, h_i, d_i, proof, count, self.vault.t)
            if reason is not None:
                self.opening["rejected"].append(name)
                raise OpeningRejected("invalid_proof", reason)
        self.opening["shares"][i] = d_i
        if len(self.opening["shares"]) < self.vault.t:
            return {"status": "accepted", "accepted": len(self.opening["shares"]),
                    "t": self.vault.t}
        return self._combine()

    def _combine(self) -> dict:
        opening, vault = self.opening, self.vault
        self.opening = None  # this opening ends here, opened or not
        S = sorted(opening["shares"])[:vault.t]
        lambdas = ", ".join(f"lambda_{i}={_short(lagrange_coefficient(i, S, Q))}" for i in S)
        members = ",".join(MEMBER_NAMES[i - 1] for i in S)
        self._info("combining %d shares from S={%s}: %s; D = prod d_i^lambda_i, "
                   "m = c2 * D^-1 (s is never computed)", vault.t, members, lambdas)
        try:
            m = threshold_decrypt(vault.c1, vault.c2, {i: opening["shares"][i] for i in S},
                                  vault.t, P, Q)
            plaintext = self.decrypt_file(m, vault.file)
            if not isinstance(plaintext, bytes):
                raise ValueError("vault decryption must return bytes")
        except (InvalidTag, ValueError, RuntimeError) as exc:
            reason = "file authentication failed" if isinstance(exc, InvalidTag) else str(exc)
            blame = ("proofs were skipped (--weak no-proof), so nobody can tell which "
                     "share was wrong" if self.weak else
                     "every counted share had a valid proof")
            self._info("vault did NOT open with S={%s}: %s; %s", members, reason, blame)
            return {"status": "failed", "members": S, "t": vault.t}
        digest = hashlib.sha256(plaintext).hexdigest()
        if self.output_path is not None:
            _write_atomic(Path(self.output_path), plaintext)
        self._info("vault OPENED with S={%s}: file %d bytes, sha256=%s%s", members,
                   len(plaintext), digest[:16],
                   f", written to {self.output_path}" if self.output_path else "")
        return {"status": "opened", "members": S, "t": vault.t, "sha256": digest,
                "size": len(plaintext)}


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.",
                                     delete=False) as stream:
        temporary = Path(stream.name)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


# --- Message handlers, called by server.py for logged-in sessions ---

def _send_error(session, code: str, reason: str = "") -> None:
    logger = getattr(session, "_logger", None)
    if logger is not None:
        logger.info("vault message from %s: rejected (%s)%s", session.member_name,
                    code, f": {reason}" if reason and reason != code else "")
    channel.send_message(session, {"type": "error", "code": code})


def handle_vault_info(session, message: dict, opener: VaultOpener) -> None:
    if set(message) != {"type"}:
        _send_error(session, "bad_request")
        return
    vault = opener.vault
    channel.send_message(session, {
        "type": "vault_info",
        "commitments": vault.commitment_package,
        "vault": {"vault_id": vault.vault_id, "c1": format(vault.c1, "x"),
                  "c2": format(vault.c2, "x")},
        "opening": opener.summary(),
    })


def handle_open_request(session, message: dict, state, opener: VaultOpener) -> None:
    """An M1 signed request with op "open_vault" and body {"vault_id": ...}."""
    name = session.member_name
    body = message.get("body")
    if (not isinstance(body, dict) or set(body) != {"vault_id"}
            or body["vault_id"] != opener.vault.vault_id):
        _send_error(session, "bad_request", "open request must name this vault's vault_id")
        return
    try:
        opener.check_can_start()
        opener.member_index(name)
        state.accept_request(name, session.peer_public_key, message)
    except (OpeningRejected, RequestRejected) as exc:
        _send_error(session, exc.code, exc.reason)
        return
    opening_id = opener.start(name, message["seq"])
    channel.send_message(session, {"type": "open_started", "opening_id": opening_id,
                                   "seq": message["seq"], "vault_id": opener.vault.vault_id,
                                   "c1": format(opener.vault.c1, "x"), "t": opener.vault.t})


def handle_complaint(session, message: dict, state, opener: VaultOpener) -> None:
    """An M1 signed request with op "share_complaint" and body {"vault_id": ...}.

    The member found g^(s_i) != h_i. Its signature and fresh seq make the
    complaint attributable and non-replayable, and it lands in the ledger.
    """
    name = session.member_name
    body = message.get("body")
    if (not isinstance(body, dict) or set(body) != {"vault_id"}
            or body["vault_id"] != opener.vault.vault_id):
        _send_error(session, "bad_request", "complaint must name this vault's vault_id")
        return
    try:
        opener.member_index(name)
        state.accept_request(name, session.peer_public_key, message)
    except (OpeningRejected, RequestRejected) as exc:
        _send_error(session, exc.code, exc.reason)
        return
    opener.record_complaint(name, message["seq"])
    channel.send_message(session, {"type": "complaint_recorded", "seq": message["seq"],
                                   "vault_id": opener.vault.vault_id})


def parse_proof(value) -> dict | None:
    if not isinstance(value, dict) or set(value) != {"T1", "T2", "z"}:
        return None
    parsed = {key: _hex_int(value[key]) for key in ("T1", "T2", "z")}
    return None if any(item is None for item in parsed.values()) else parsed


def handle_decryption_share(session, message: dict, opener: VaultOpener) -> None:
    """{"type": "decryption_share", "opening_id", "d", "proof": {"T1","T2","z"}}.

    The proof is required in secure mode. Under --weak no-proof members send
    no proof and the server checks none.
    """
    fields = set(message)
    allowed = ({"type", "opening_id", "d"}, {"type", "opening_id", "d", "proof"})
    if fields not in allowed or not isinstance(message.get("opening_id"), str) \
            or not _OPENING_ID.fullmatch(message["opening_id"]):
        _send_error(session, "bad_request")
        return
    d_i = _hex_int(message["d"])
    proof = None
    if "proof" in message:
        proof = parse_proof(message["proof"])
        if proof is None:
            _send_error(session, "bad_request", "malformed proof")
            return
    if d_i is None:
        _send_error(session, "bad_request", "malformed d")
        return
    try:
        result = opener.submit_share(session.member_name, message["opening_id"], d_i, proof)
    except OpeningRejected as exc:
        _send_error(session, exc.code, exc.reason)
        return
    channel.send_message(session, {"type": "share_result",
                                   "opening_id": message["opening_id"], **result})


VAULT_MESSAGE_TYPES = {"vault_info", "decryption_share"}


def handle_vault_message(session, message: dict, state, opener: VaultOpener | None) -> None:
    """Route vault_info, decryption_share and request(op=open_vault/share_complaint)."""
    if not session.logged_in:
        _send_error(session, "login_required")
        return
    if opener is None:
        _send_error(session, "no_vault", "no verified vault package is loaded")
        return
    kind = message.get("type")
    if kind == "vault_info":
        handle_vault_info(session, message, opener)
    elif kind == "decryption_share":
        handle_decryption_share(session, message, opener)
    elif kind == "request" and message.get("op") == OPEN_OP:
        handle_open_request(session, message, state, opener)
    elif kind == "request" and message.get("op") == COMPLAINT_OP:
        handle_complaint(session, message, state, opener)
    else:
        _send_error(session, "unexpected_message")
