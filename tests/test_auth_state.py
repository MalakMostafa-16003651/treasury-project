from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from treasury.auth_state import AuthOnlyState
from treasury.config import GROUP
from treasury.group_params import G, P


class AuthOnlyStateTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "auth" / "state.json"

    def write(self, value):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(value), encoding="utf-8")

    @staticmethod
    def valid_state():
        return {"group": GROUP, "members": {"M1": {"X_M": format(G, "x")}},
                "issued_login_nonces": ["0", "f"], "used_login_nonces": ["0"]}

    def test_empty_state_has_no_registration_or_accepted_requests(self):
        state = AuthOnlyState(self.path)
        self.assertIsNone(state.get_registration("M1"))
        self.assertEqual(state.last_sequence("M1"), 0)

    def test_registration_survives_restart_and_cannot_be_replaced(self):
        state = AuthOnlyState(self.path)
        state.register("M1", G)
        before = self.path.read_bytes()
        state.register("M1", G)
        with self.assertRaises(ValueError):
            state.register("M1", pow(G, 2, P))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(state.get_registration("M1"), G)
        restored = AuthOnlyState(self.path)
        self.assertEqual(restored.get_registration("M1"), G)
        self.assertEqual(restored.last_sequence("M1"), 0)
        self.assertIsNone(restored.get_registration("M2"))

    def test_registration_rejects_unknown_names_and_invalid_elements(self):
        state = AuthOnlyState(self.path)
        for name in ("M0", "M6", "server", "", None):
            with self.subTest(name=name), self.assertRaises(ValueError):
                state.register(name, G)
        for public in (0, 1, P, P - 1, -1, True, False, "4", None):
            with self.subTest(public=public), self.assertRaises(ValueError):
                state.register("M1", public)
        self.assertIsNone(state.get_registration("M1"))

    def test_nonce_reservation_and_consumption_survive_restart(self):
        state = AuthOnlyState(self.path)
        with patch("treasury.auth_state.secrets.randbits", side_effect=[0, 15]):
            self.assertEqual(state.issue_login_nonce(), 0)
            self.assertEqual(state.issue_login_nonce(), 15)
        state.consume_nonce(0)
        restored = AuthOnlyState(self.path)
        before = self.path.read_bytes()
        for nonce in (0, 9, True, False, -1, 1 << 128, "f", None):
            with self.subTest(nonce=nonce), self.assertRaises(ValueError):
                restored.consume_nonce(nonce)
            self.assertEqual(self.path.read_bytes(), before)
        # The already-issued nonce 15 must not be issued again after restart.
        with patch("treasury.auth_state.secrets.randbits", side_effect=[15, 16]):
            self.assertEqual(restored.issue_login_nonce(), 16)
        restored.consume_nonce(15)
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(data["issued_login_nonces"], ["0", "f", "10"])
        self.assertEqual(data["used_login_nonces"], ["0", "f"])

    def test_existing_corrupt_schema_is_never_silently_reinitialized(self):
        base = self.valid_state()
        cases = []
        def changed(key, value):
            data = deepcopy(base)
            data[key] = value
            return data
        cases.extend([
            [], None, changed("group", "another-group"), changed("group", True),
            changed("members", []), changed("members", {"M6": {"X_M": "4"}}),
            changed("members", {"M1": {"X_M": 4}}),
            changed("members", {"M1": {"X_M": "04"}}),
            changed("members", {"M1": {"X_M": "1"}}),
            changed("members", {"M1": {"X_M": format(P - 1, "x")}}),
            changed("members", {"M1": {"X_M": "4", "last_seq": 9}}),
            changed("issued_login_nonces", "0"),
            changed("issued_login_nonces", [False]),
            changed("issued_login_nonces", ["00"]),
            changed("issued_login_nonces", ["F"]),
            changed("issued_login_nonces", ["0x1"]),
            changed("issued_login_nonces", [format(1 << 128, "x")]),
            changed("issued_login_nonces", ["0", "0"]),
            changed("used_login_nonces", ["0", "0"]),
            changed("used_login_nonces", ["2"]),
        ])
        missing = deepcopy(base)
        del missing["used_login_nonces"]
        cases.append(missing)
        extra = deepcopy(base)
        extra["ledger"] = []
        cases.append(extra)
        for index, value in enumerate(cases):
            with self.subTest(case=index):
                self.write(value)
                before = self.path.read_bytes()
                with self.assertRaises(ValueError):
                    AuthOnlyState(self.path)
                self.assertEqual(self.path.read_bytes(), before)

    def test_malformed_json_and_duplicate_fields_are_rejected(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        for text in ("{not JSON", '{"group":"x","group":"y"}',
                     '{"members":{"M1":{},"M1":{}}}'):
            with self.subTest(text=text):
                self.path.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError):
                    AuthOnlyState(self.path)
                self.assertEqual(self.path.read_text(encoding="utf-8"), text)

    def test_failed_registration_save_preserves_memory_and_disk(self):
        state = AuthOnlyState(self.path)
        state.register("M1", G)
        before = self.path.read_bytes()
        with patch("treasury.auth_state.os.replace", side_effect=OSError("disk failure")):
            with self.assertRaises(OSError):
                state.register("M2", G)
        self.assertIsNone(state.get_registration("M2"))
        self.assertEqual(state.get_registration("M1"), G)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.path.parent.glob("*.tmp")), [])

    def test_failed_nonce_save_does_not_reserve_or_consume_in_memory(self):
        state = AuthOnlyState(self.path)
        state.register("M1", G)
        before = self.path.read_bytes()
        with patch("treasury.auth_state.secrets.randbits", return_value=8):
            with patch("treasury.auth_state.os.replace", side_effect=OSError("disk failure")):
                with self.assertRaises(OSError):
                    state.issue_login_nonce()
            self.assertEqual(self.path.read_bytes(), before)
            self.assertEqual(state.issue_login_nonce(), 8)
        before = self.path.read_bytes()
        with patch("treasury.auth_state.os.replace", side_effect=OSError("disk failure")):
            with self.assertRaises(OSError):
                state.consume_nonce(8)
        self.assertEqual(self.path.read_bytes(), before)
        state.consume_nonce(8)
        with self.assertRaises(ValueError):
            state.consume_nonce(8)

    def test_concurrent_nonce_operations_keep_unique_complete_state(self):
        state = AuthOnlyState(self.path)
        with ThreadPoolExecutor(max_workers=4) as pool:
            nonces = list(pool.map(lambda _: state.issue_login_nonce(), range(12)))
            self.assertEqual(len(set(nonces)), 12)
            list(pool.map(state.consume_nonce, nonces))
        restored = AuthOnlyState(self.path)
        for nonce in nonces:
            with self.assertRaises(ValueError):
                restored.consume_nonce(nonce)
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(set(data["issued_login_nonces"]), set(data["used_login_nonces"]))
        self.assertEqual(len(data["used_login_nonces"]), 12)


if __name__ == "__main__":
    unittest.main()
