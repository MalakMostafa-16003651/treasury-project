"""The guided M2 attack demos run end to end on the real founder setup."""
import contextlib
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import demo_a5, demo_a6  # noqa: E402


def run(module):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        module.weak_run(True)
        module.secure_run(True)
    return out.getvalue()


class GuidedDemoTests(unittest.TestCase):
    def test_a5_weak_fails_and_secure_opens_without_m3(self):
        text = run(demo_a5)
        self.assertIn("nobody can tell which share was wrong", text)
        self.assertIn("result: opened with members [1, 4, 5]", text)
        self.assertIn("file recovered == original: True", text)

    def test_a6_weak_blames_m4_and_secure_logs_the_complaint(self):
        text = run(demo_a6)
        self.assertEqual(text.count("[M4] REJECTED by the server: invalid_proof"), 2)
        self.assertIn("COMPLAINT from M4", text)
        self.assertIn("ledger: M4 op=share_complaint seq=1", text)
        self.assertIn("[M4] REJECTED by the server: complained", text)
        self.assertIn("result: opened with members [1, 2, 5]", text)
        self.assertIn("file recovered == original: True", text)


if __name__ == "__main__":
    unittest.main()
