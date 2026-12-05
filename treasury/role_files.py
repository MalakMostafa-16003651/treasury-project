"""Each server/member owns its private files and exports only its public key."""
import json
import os
from pathlib import Path
import re
import tempfile

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec

from . import certificates, crypto_utils, login
from .config import DATA_DIR, GROUP, MEMBER_NAMES, PUBLIC_DIR
from .group_params import G, P, Q, valid_group_element


def _role(name):
    if name not in ("server", *MEMBER_NAMES):
        raise ValueError("Unknown server/member identity")
    return DATA_DIR / name


def _json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Cannot read valid state from {path}") from exc


def _int(value):
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9a-f][0-9a-f]*", value):
        raise ValueError("State contains a non-canonical integer")
    return int(value, 16)


def _write_atomic(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=path.name + ".", delete=False) as output:
            temporary = Path(output.name)
            json.dump(value, output, sort_keys=True, indent=2)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def init_identity(name, log):
    key_path = _role(name) / "signing.key.pem"
    request_path = PUBLIC_DIR / "key-requests" / f"{name}.pub"
    cert_path = PUBLIC_DIR / "certificates" / f"{name}.json"
    if any(path.exists() for path in (key_path, request_path, cert_path)):
        raise ValueError(f"Identity files for {name} already exist; refusing to overwrite")
    private, public = crypto_utils.generate_p256_keypair()
    key_path.parent.mkdir(parents=True, exist_ok=True)
    request_path.parent.mkdir(parents=True, exist_ok=True)
    with key_path.open("x", encoding="ascii") as output:
        output.write(crypto_utils.private_key_to_pem(private))
    with request_path.open("x", encoding="ascii") as output:
        output.write(crypto_utils.public_key_to_pem(public))
    log.info("%s created its own identity; public request exported to %s", name, request_path)


def load_identity(name):
    key_path = _role(name) / "signing.key.pem"
    try:
        private = crypto_utils.load_private_key(key_path.read_text(encoding="ascii"))
        founder = crypto_utils.load_public_key((PUBLIC_DIR / "founder.pub").read_text(encoding="ascii"))
        certificate = _json(PUBLIC_DIR / "certificates" / f"{name}.json")
    except OSError as exc:
        raise ValueError(f"Missing identity files for {name}; initialize keys and issue certificates first") from exc
    except (UnsupportedAlgorithm, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid identity files for {name}") from exc
    if not isinstance(private, ec.EllipticCurvePrivateKey) or not isinstance(private.curve, ec.SECP256R1):
        raise ValueError("Private signing key must use P-256")
    if not isinstance(founder, ec.EllipticCurvePublicKey) or not isinstance(founder.curve, ec.SECP256R1):
        raise ValueError("Founder trust key must use P-256")
    if not certificates.verify_certificate(certificate, founder, name):
        raise ValueError(f"Invalid local certificate for {name}")
    certified = crypto_utils.load_public_key(certificate["public_key"])
    if certified.public_numbers() != private.public_key().public_numbers():
        raise ValueError("Local certificate does not match the signing key")
    return private, certificate, founder


def login_secret(name, *, registered):
    if name not in MEMBER_NAMES:
        raise ValueError("Login secrets belong to members")
    path = _role(name) / "login.json"
    if path.exists():
        value = _json(path)
        if (not isinstance(value, dict) or set(value) != {"group", "name", "x_M", "X_M"}
                or value["group"] != GROUP or value["name"] != name):
            raise ValueError("Login state has the wrong group, identity or fields")
        x, X = _int(value["x_M"]), _int(value["X_M"])
        if not 0 < x < Q or not valid_group_element(X) or pow(G, x, P) != X:
            raise ValueError("Invalid saved login secret/public value")
        return x, X
    if registered:
        raise ValueError("Server already registered this member, but its local login secret is missing")
    x, X = login.register_login_secret(name, P, Q, G)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        json.dump({"group": GROUP, "name": name, "x_M": format(x, "x"), "X_M": format(X, "x")}, output)
    return x, X


def next_sequence(name):
    path = _role(name) / "request_state.json"
    if not path.exists():
        return 1
    value = _json(path)
    if (not isinstance(value, dict) or value.get("group") != GROUP or value.get("name") != name
            or type(value.get("next_seq")) is not int or value["next_seq"] < 1):
        raise ValueError("Invalid saved request sequence state")
    return value["next_seq"]


def save_next_sequence(name, value):
    if type(value) is not int or value < 1:
        raise ValueError("Next sequence must be a positive integer")
    _write_atomic(_role(name) / "request_state.json",
                  {"group": GROUP, "name": name, "next_seq": value})


# --- Milestone 2: a member's own Shamir share (private file) ---
#
# The founder writes one share file per member at setup; each member reads only
# its own (treasury.config.DATA_DIR / <name> / share.json). The index is the
# member's position M1->1 ... M5->5, so it is cross-checked against the name and
# never taken on trust. Layout agreed with Lama's founder setup
# (docs/M2_INTERFACES.md). The share s_i is secret and is never logged.

def member_share_path(name):
    return _role(name) / "share.json"


def load_share(name):
    """Return (index, s_i) for this member's own share file, validated.

    Raises ValueError if the file is missing, has the wrong group/name/index,
    or holds a share outside 0..q-1. Does not write anything.
    """
    if name not in MEMBER_NAMES:
        raise ValueError("Shares belong to members")
    path = member_share_path(name)
    if not path.exists():
        raise ValueError(f"No share file for {name} at {path}; ask the founder to run M2 setup")
    value = _json(path)
    expected_index = MEMBER_NAMES.index(name) + 1
    if (not isinstance(value, dict) or set(value) != {"group", "name", "index", "share"}
            or value["group"] != GROUP or value["name"] != name
            or value["index"] != expected_index):
        raise ValueError("Share file has the wrong group, name, index or fields")
    share = _int(value["share"])
    if not 0 <= share < Q:
        raise ValueError("Saved share is outside 0..q-1")
    return expected_index, share
