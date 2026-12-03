"""The show-live certificate demo: three bad certificates are refused."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from treasury import crypto_utils
from treasury.cert_demo import build_demo_certificates
from treasury.certificates import verify_certificate

REPO_ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


class CertDemoOfflineTests(unittest.TestCase):
    def setUp(self):
        self.founder_private, self.founder_public = crypto_utils.generate_p256_keypair()
        _, member_public = crypto_utils.generate_p256_keypair()
        self.member_pem = crypto_utils.public_key_to_pem(member_public)
        self.certs = build_demo_certificates(self.founder_private, self.member_pem,
                                             expected_name="M1")

    def test_valid_certificate_is_accepted(self):
        self.assertTrue(verify_certificate(self.certs["valid"], self.founder_public, "M1"))

    def test_each_bad_certificate_is_refused(self):
        for label in ("wrong_issuer", "wrong_group", "wrong_name"):
            with self.subTest(label=label):
                self.assertFalse(verify_certificate(self.certs[label], self.founder_public, "M1"))

    def test_bad_certificates_differ_in_exactly_one_field(self):
        valid = self.certs["valid"]
        self.assertNotEqual(self.certs["wrong_issuer"]["sig"], valid["sig"])
        self.assertEqual(self.certs["wrong_issuer"]["group"], valid["group"])
        self.assertNotEqual(self.certs["wrong_group"]["group"], valid["group"])
        self.assertNotEqual(self.certs["wrong_name"]["name"], valid["name"])
        # The wrong-group certificate carries a genuine founder signature, so
        # only the group check rejects it.
        unsigned = {k: v for k, v in self.certs["wrong_group"].items() if k != "sig"}
        self.assertTrue(crypto_utils.verify_json(self.founder_public, unsigned,
                                                 self.certs["wrong_group"]["sig"]))


class CertDemoLiveTests(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="treasury-certlive-", ignore_cleanup_errors=True)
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

    @contextmanager
    def pinned_server(self):
        port = _free_port()
        log_path = self.workdir / "runtime" / "logs" / "server.log"
        process = subprocess.Popen(
            [sys.executable, "-m", "treasury.server", "--port", str(port),
             "--expect-member", "M1"], cwd=self.workdir, env=self.environment,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    self.fail("server exited during startup")
                if log_path.exists() and "listening for M1 sessions" in log_path.read_text():
                    break
                time.sleep(0.05)
            else:
                self.fail("server never listened")
            yield port
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

    def test_live_server_refuses_all_three(self):
        with self.pinned_server() as port:
            result = self.run_python("-m", "treasury.cert_demo", "--live", "--port", str(port))
        self.assertEqual(result.returncode, 0, result.stdout)
        for label in ("wrong_issuer", "wrong_group", "wrong_name"):
            self.assertRegex(result.stdout, rf"live\s+{label}\s+-> REFUSED")
        self.assertIn("Unexpected member identity", self.log_text())
        self.assertIn("Certificate verification failed", self.log_text())

    def log_text(self):
        return (self.workdir / "runtime" / "logs" / "server.log").read_text(encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
