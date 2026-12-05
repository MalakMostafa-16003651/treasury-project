"""Run the real founder M2 setup in a throwaway directory, for the guided demos.

The guided attack demos (tools.demo_a5, tools.demo_a6) call Lama's real
founder.setup_vault, so the commitments, the ElGamal vault, the HKDF/AES-GCM
file and every member's share file are the production ones. Everything is
written under a temporary directory that is deleted afterwards, so the real
runtime/ tree is never touched. The live multi-terminal run is in the README.
"""
from contextlib import contextmanager
import json
import logging
from pathlib import Path
import tempfile
from unittest.mock import patch

from treasury import crypto_utils, founder, vault_opening
from treasury.config import MEMBER_NAMES

PLAINTEXT = b"club treasure: 1000 coins\n"


@contextmanager
def real_vault(t=3, n=5, *, cheat_share=None, log=None, plaintext=PLAINTEXT):
    """Yield (PublicVault, {i: s_i}, plaintext, opened_path) from a real setup.

    The server side only ever sees the public package (load_public_vault).
    The shares are read back from each member's own share.json, as each
    member does with role_files.load_share.
    """
    log = log or logging.getLogger("founder-demo")
    with tempfile.TemporaryDirectory(prefix="m2-demo-") as tmp:
        root = Path(tmp)
        data, public = root / "data", root / "public"
        with patch.object(founder, "DATA_DIR", data), patch.object(founder, "PUBLIC_DIR", public):
            founder.init_key(log)
            source = root / "treasury.txt"
            source.write_bytes(plaintext)
            founder.setup_vault(str(source), t, n, log, cheat_share=cheat_share)
        founder_public = crypto_utils.load_public_key(
            (public / "founder.pub").read_text(encoding="ascii"))
        vault = vault_opening.load_public_vault(founder_public, public / "vault")
        shares = {}
        for i, name in enumerate(MEMBER_NAMES[:n], start=1):
            record = json.loads((data / name / "share.json").read_text(encoding="ascii"))
            shares[i] = int(record["share"], 16)
        yield vault, shares, plaintext, root / "opened.bin"
