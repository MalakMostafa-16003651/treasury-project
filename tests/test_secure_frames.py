"""Capture 6 demo: a replayed or changed encrypted frame closes the connection.

Mallory relays one secure session byte-for-byte and injects a single fault into
a member->server frame. The server's counter and AES-GCM checks must reject it
and close, so the member's request never reaches the ledger.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


class SecureFrameTests(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="treasury-frame-", ignore_cleanup_errors=True)
        self.addCleanup(self._temporary.cleanup)
        self.workdir = Path(self._temporary.name)
        self.environment = os.environ.copy()
        self.environment["PYTHONPATH"] = os.pathsep.join(
            filter(None, (str(REPO_ROOT), self.environment.get("PYTHONPATH"))))
        self.environment["PYTHONDONTWRITEBYTECODE"] = "1"
        self.environment["PYTHONUNBUFFERED"] = "1"
        for command in (("treasury.founder", "--init-key"),
                        ("treasury.server", "--init-key"),
                        ("treasury.member", "--name", "M1", "--init-key"),
                        ("treasury.founder", "--issue-cert", "server"),
                        ("treasury.founder", "--issue-cert", "M1")):
            result = self.run_python("-m", *command)
            self.assertEqual(result.returncode, 0, result.stdout)

    def run_python(self, *arguments, timeout=25):
        return subprocess.run([sys.executable, *arguments], cwd=self.workdir,
                              env=self.environment, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=timeout)

    def log_text(self, name):
        path = self.workdir / "runtime" / "logs" / f"{name}.log"
        return path.read_text(encoding="utf-8") if path.exists() else ""

    @contextmanager
    def background(self, name, *arguments, ready_marker):
        log_path = self.workdir / "runtime" / "logs" / f"{name}.log"
        process = subprocess.Popen([sys.executable, *arguments], cwd=self.workdir,
                                   env=self.environment, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    self.fail(f"{name} exited during startup:\n{self.log_text(name)}")
                if log_path.exists() and ready_marker in log_path.read_text(encoding="utf-8"):
                    break
                time.sleep(0.05)
            else:
                self.fail(f"{name} never became ready:\n{self.log_text(name)}")
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

    def run_fault(self, attack):
        server_port, mallory_port = _free_port(), _free_port()
        with self.background("server", "-m", "treasury.server", "--port", str(server_port),
                             ready_marker="listening for M1 sessions"):
            with self.background("mallory", "-m", "treasury.mallory", "--attack", attack,
                                 "--listen-port", str(mallory_port), "--server-port",
                                 str(server_port), ready_marker="proxy listening"):
                member = self.run_python("-m", "treasury.member", "--name", "M1",
                                         "--port", str(mallory_port))
        return member

    def assert_connection_closed_without_ledger(self, member):
        # The member's request never gets a result: the server closes first.
        self.assertNotEqual(member.returncode, 0, member.stdout)
        self.assertNotIn("Traceback", member.stdout)
        # A valid earlier frame (e.g. registration) may persist, but no accepted
        # request may ever reach the ledger.
        state_path = self.workdir / "runtime/data/server/state.json"
        if state_path.exists():
            ledger = json.loads(state_path.read_text(encoding="utf-8"))["ledger"]
            self.assertEqual(ledger, [], "a rejected session must not write the ledger")

    def test_replayed_frame_is_rejected_by_the_counter(self):
        member = self.run_fault("replay-frame")
        self.assert_connection_closed_without_ledger(member)
        self.assertIn("REPLAY frame 3", self.log_text("mallory"))
        self.assertIn("Unexpected encrypted frame counter", self.log_text("server"))

    def test_changed_frame_is_rejected_by_aes_gcm(self):
        member = self.run_fault("tamper-frame")
        self.assert_connection_closed_without_ledger(member)
        self.assertIn("TAMPER frame 3", self.log_text("mallory"))
        self.assertIn("authentication failed", self.log_text("server"))


if __name__ == "__main__":
    unittest.main()
