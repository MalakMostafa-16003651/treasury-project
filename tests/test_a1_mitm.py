"""Mandatory attack A1: Mallory's man-in-the-middle proxy, weak and secure.

Each test runs real server, mallory and member processes in a fresh working
directory (so registrations, sequences and the ledger start empty), then reads
the program logs the demonstration points at.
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


class A1Tests(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="treasury-a1-", ignore_cleanup_errors=True)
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

    def run_attack(self, *, weak, tamper=False):
        server_port, mallory_port = _free_port(), _free_port()
        server_args = ["-m", "treasury.server", "--port", str(server_port)]
        mallory_args = ["-m", "treasury.mallory", "--attack", "A1",
                        "--listen-port", str(mallory_port), "--server-port", str(server_port)]
        member_args = ["-m", "treasury.member", "--name", "M1", "--port", str(mallory_port)]
        if weak:
            server_args += ["--weak", "unsigned-handshake"]
            mallory_args += ["--weak", "unsigned-handshake"]
            member_args += ["--weak", "unsigned-handshake"]
        if tamper:
            mallory_args.append("--tamper-request")
        with self.background("server", *server_args, ready_marker="listening for M1 sessions"):
            with self.background("mallory", *mallory_args, ready_marker="A1 proxy listening"):
                member = self.run_python(*member_args)
        return member

    def test_weak_lets_mallory_read_login_and_request(self):
        member = self.run_attack(weak=True)
        self.assertEqual(member.returncode, 0, member.stdout)
        self.assertIn("login M1 OK", member.stdout)
        mallory = self.log_text("mallory")
        self.assertIn('read M1 -> server: {"R"', mallory)       # login response seen
        self.assertIn('"op": "spend"', mallory)                  # request seen in clear
        self.assertIn('read M1 -> server: {"body"', mallory)
        ledger = json.loads((self.workdir / "runtime/data/server/state.json")
                            .read_text(encoding="utf-8"))["ledger"]
        self.assertEqual([(e["name"], e["seq"]) for e in ledger], [("M1", 1)])

    def test_weak_tamper_is_rejected_by_the_server(self):
        member = self.run_attack(weak=True, tamper=True)
        self.assertNotEqual(member.returncode, 0, member.stdout)
        self.assertIn("bad_signature", member.stdout)
        self.assertIn("TAMPER", self.log_text("mallory"))
        self.assertIn("bad_signature", self.log_text("server"))
        # The forged spend never reached the ledger.
        ledger = json.loads((self.workdir / "runtime/data/server/state.json")
                            .read_text(encoding="utf-8"))["ledger"]
        self.assertEqual(ledger, [])

    def test_secure_handshake_shuts_mallory_out(self):
        member = self.run_attack(weak=False)
        self.assertNotEqual(member.returncode, 0, member.stdout)
        self.assertIn("Handshake signature verification failed", member.stdout)
        self.assertIn("read no login and no request", self.log_text("mallory"))
        self.assertFalse((self.workdir / "runtime/data/server/state.json").exists())


if __name__ == "__main__":
    unittest.main()
