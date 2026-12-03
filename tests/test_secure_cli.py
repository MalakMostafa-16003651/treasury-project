"""Exercise real CLI processes without using the developer's runtime files."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]


class SecureCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._temporary = tempfile.TemporaryDirectory(prefix="treasury-cli-", ignore_cleanup_errors=True)
        cls.addClassCleanup(cls._temporary.cleanup)
        cls.workdir = Path(cls._temporary.name)
        cls.environment = os.environ.copy()
        cls.environment["PYTHONPATH"] = os.pathsep.join(
            filter(None, (str(REPO_ROOT), cls.environment.get("PYTHONPATH"))))
        cls.environment["PYTHONDONTWRITEBYTECODE"] = "1"
        cls.environment["PYTHONUNBUFFERED"] = "1"
        cls._server_number = 0
        commands = [
            ("treasury.founder", "--init-key"),
            ("treasury.server", "--init-key"),
            ("treasury.member", "--name", "M1", "--init-key"),
            ("treasury.member", "--name", "M2", "--init-key"),
            ("treasury.founder", "--issue-cert", "server"),
            ("treasury.founder", "--issue-cert", "M1"),
            ("treasury.founder", "--issue-cert", "M2"),
        ]
        for command in commands:
            result = cls.run_python("-m", *command)
            if result.returncode:
                raise RuntimeError(f"CLI identity setup failed for {command}:\n{result.stdout}")

    @classmethod
    def run_python(cls, *arguments):
        return subprocess.run(
            [sys.executable, *arguments], cwd=cls.workdir, env=cls.environment,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

    @contextmanager
    def auth_server(self):
        with self.server_process("--auth-only") as port:
            yield port

    @contextmanager
    def server_process(self, *extra):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        type(self)._server_number += 1
        log_path = self.workdir / f"server-process-{self._server_number}.log"
        with log_path.open("w", encoding="utf-8") as server_output:
            process = subprocess.Popen(
                [sys.executable, "-m", "treasury.server", *extra, "--port", str(port)],
                cwd=self.workdir, env=self.environment, stdout=server_output,
                stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        self.fail("Server exited during startup:\n"
                                  + log_path.read_text(encoding="utf-8"))
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.025)
                else:
                    self.fail("Server never listened:\n"
                              + log_path.read_text(encoding="utf-8"))
                yield port
                self.assertIsNone(process.poll(), "Server unexpectedly stopped during the session")
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)

    def member_login(self, name, mode, port, *, login_only=True):
        arguments = ["-m", "treasury.member", "--name", name,
                     "--port", str(port), "--login", mode]
        if login_only:
            arguments.append("--login-only")
        return self.run_python(*arguments)

    def test_both_members_use_both_logins_and_keep_registration_after_restart(self):
        with self.auth_server() as port:
            for name in ("M1", "M2"):
                for mode in ("interactive", "noninteractive"):
                    with self.subTest(member=name, login=mode):
                        result = self.member_login(name, mode, port)
                        self.assertEqual(result.returncode, 0, result.stdout)
                        self.assertIn(f"login {name} OK using {mode}", result.stdout)
                        self.assertIn("no request submitted", result.stdout)

        state_path = self.workdir / "runtime/data/server/auth_only.json"
        persisted = json.loads(state_path.read_text(encoding="utf-8"))
        saved_logins = {}
        for name in ("M1", "M2"):
            login_path = self.workdir / f"runtime/data/{name}/login.json"
            saved_logins[name] = login_path.read_bytes()
            public_value = json.loads(saved_logins[name])["X_M"]
            self.assertEqual(persisted["members"][name]["X_M"], public_value)

        with self.auth_server() as port:
            for name, mode in (("M1", "noninteractive"), ("M2", "interactive")):
                result = self.member_login(name, mode, port)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"login {name} OK using {mode}", result.stdout)
                self.assertTrue(
                    (self.workdir / f"runtime/data/{name}/login.json").read_bytes()
                    == saved_logins[name], "Member replaced its stored login secret")
        reloaded = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(reloaded["members"], persisted["members"])
        self.assertFalse((self.workdir / "runtime/data/server/state.json").exists())

    def test_members_send_signed_requests_that_reach_the_ledger(self):
        state_path = self.workdir / "runtime/data/server/state.json"
        with self.server_process() as port:
            for name in ("M1", "M2"):
                for mode in ("interactive", "noninteractive"):
                    with self.subTest(member=name, login=mode):
                        result = self.member_login(name, mode, port, login_only=False)
                        self.assertEqual(result.returncode, 0, result.stdout)
                        self.assertIn(f"login {name} OK using {mode}", result.stdout)
                        self.assertIn("accepted", result.stdout)
            # An explicit old sequence is a replay and must be refused.
            replay = self.run_python("-m", "treasury.member", "--name", "M1", "--port", str(port),
                                     "--seq", "1")
            self.assertNotEqual(replay.returncode, 0, replay.stdout)
            self.assertIn("stale_sequence", replay.stdout)
            self.assertNotIn("Traceback", replay.stdout)

        ledger = json.loads(state_path.read_text(encoding="utf-8"))["ledger"]
        self.assertEqual([(e["name"], e["seq"]) for e in ledger],
                         [("M1", 1), ("M1", 2), ("M2", 1), ("M2", 2)])
        self.assertTrue(all(e["op"] == "spend" and e["body"] == {"amount": 50, "reason": "pizza"}
                            for e in ledger))

        # Sequences and the ledger survive a restart.
        with self.server_process() as port:
            result = self.run_python("-m", "treasury.member", "--name", "M2", "--port", str(port),
                                     "--amount", "7", "--reason", "books")
            self.assertEqual(result.returncode, 0, result.stdout)
        ledger = json.loads(state_path.read_text(encoding="utf-8"))["ledger"]
        self.assertEqual((ledger[-1]["name"], ledger[-1]["seq"], ledger[-1]["body"]),
                         ("M2", 3, {"amount": 7, "reason": "books"}))
        self.assertEqual(len(ledger), 5)

    def test_auth_only_rejects_a_signed_request_after_real_login(self):
        script = textwrap.dedent("""
            import json
            import sys
            from treasury import channel, crypto_utils, member, role_files
            from treasury.config import GROUP
            from treasury.logging_utils import get_logger
            from treasury.network import open_member_session

            private, certificate, founder = role_files.load_identity("M1")
            session = open_member_session("127.0.0.1", int(sys.argv[1]), "M1",
                                          private, certificate, founder)
            try:
                member.authenticate(session, "M1", "interactive", get_logger("M1"))
                body = {"amount": 50, "reason": "pizza"}
                signature = crypto_utils.sign_json(
                    private, ["request", GROUP, "M1", 1, "spend", body])
                channel.send_message(session, {"type": "request", "op": "spend",
                                              "seq": 1, "body": body, "sig": signature})
                print("AUTH_ONLY_REPLY=" + json.dumps(channel.receive_message(session)))
            finally:
                session.close()
        """)
        with self.auth_server() as port:
            result = self.run_python("-c", script, str(port))
            self.assertEqual(result.returncode, 0, result.stdout)
            replies = [line.removeprefix("AUTH_ONLY_REPLY=")
                       for line in result.stdout.splitlines() if line.startswith("AUTH_ONLY_REPLY=")]
            self.assertEqual(len(replies), 1, result.stdout)
            self.assertEqual(json.loads(replies[0]),
                             {"type": "error", "code": "requests_unavailable"})
        self.assertFalse((self.workdir / "runtime/data/server/state.json").exists())


if __name__ == "__main__":
    unittest.main()
