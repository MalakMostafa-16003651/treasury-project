"""Guided A1 demo runner for the screen recording (local lab only).

Walks the four steps of attack A1 in one terminal with on-screen banners and
pauses, so you can record (OBS) and advance through it while Wireshark captures
alongside. It drives the real programs; it does not replace them.

Run from the repo root after the normal identity setup (founder/server/M1
--init-key and the certificates). Keep a Wireshark capture on the loopback
interface with filter `tcp.port == 5050 || tcp.port == 6000` running.

    python -m tools.demo_a1            # interactive, pauses between steps
    python -m tools.demo_a1 --auto     # no pauses (for a quick self-check)

Each step prints what to point at on screen and in Wireshark. The programs log
to runtime/logs/<name>.log as usual.
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LOGS = REPO / "runtime" / "logs"
PY = sys.executable
HOST = "127.0.0.1"
SERVER_PORT = "5050"
MALLORY_PORT = "6000"


def banner(title):
    line = "=" * 70
    print(f"\n{line}\n  {title}\n{line}", flush=True)


def pause(auto, prompt="Press Enter to continue..."):
    if auto:
        time.sleep(0.3)
    else:
        input(f"\n>>> {prompt}")


def wait_log(name, marker, timeout=10):
    path = LOGS / f"{name}.log"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and marker in path.read_text(encoding="utf-8"):
            return True
        time.sleep(0.05)
    return False


def tail(name, needles):
    path = LOGS / f"{name}.log"
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        if any(n in raw for n in needles):
            print("   " + raw)


def start(*args):
    return subprocess.Popen([PY, "-m", *args], cwd=REPO)


def start_server_ready(*args):
    """Start the server and wait until it is listening (retrying a busy port)."""
    for attempt in range(5):
        server = start(*args)
        if wait_log("server", "listening for M1 sessions", timeout=8):
            return server
        stop(server)
        time.sleep(1.0)  # let the port leave TIME_WAIT before retrying
        (LOGS / "server.log").write_text("", encoding="utf-8")
    print("!! server did not start listening; is port 5050 free?")
    return None


def run(*args):
    return subprocess.run([PY, "-m", *args], cwd=REPO, timeout=30)


def stop(*procs):
    for p in procs:
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)


def weak_run(auto):
    banner("STEP 1 — Goal and weakness")
    print("Mallory is a man in the middle. With --weak unsigned-handshake nobody")
    print("signs the handshake, so she completes one with each side, reads M1's")
    print("login and requests, and tries to change a signed request.")
    print("M1 -> Mallory (6000) -> server (5050).")
    pause(auto, "Make sure Wireshark is capturing, then press Enter to run the WEAK attack")

    banner("STEP 2 — Weak run: Mallory reads the traffic")
    server = start_server_ready("treasury.server", "--port", SERVER_PORT,
                                "--weak", "unsigned-handshake")
    mallory = start("treasury.mallory", "--attack", "A1", "--weak", "unsigned-handshake",
                    "--listen-port", MALLORY_PORT, "--server-port", SERVER_PORT, "--tamper-request")
    wait_log("mallory", "A1 proxy listening")
    run("treasury.member", "--name", "M1", "--port", MALLORY_PORT,
        "--weak", "unsigned-handshake", "--login", "interactive")
    time.sleep(0.4)
    stop(mallory, server)
    time.sleep(1.0)  # release port 5050 before the secure run reuses it
    print("\nMallory's log — she read M1's login and request in clear:")
    tail("mallory", ["read M1 -> server", "read server -> M1"])
    print("\nIn Wireshark: two connections (M1<->6000 and Mallory<->5050); the X on")
    print("the 6000 side differs from the X' on the 5050 side (both in mallory.log).")
    pause(auto, "Press Enter to see the damage and its limit")

    banner("STEP 3 — Damage, and what she still cannot do")
    print("Mallory changed the amount but kept M1's signature:")
    tail("mallory", ["TAMPER"])
    print("\nThe server rejected the forged request:")
    tail("server", ["bad_signature"])
    print("\n=> She eavesdrops, but cannot forge a signed request.")
    pause(auto, "Press Enter to run the SECURE version")


def secure_run(auto):
    banner("STEP 4 — Secure version stops her")
    print("Same attack, every program restarted WITHOUT --weak.")
    server = start_server_ready("treasury.server", "--port", SERVER_PORT)
    mallory = start("treasury.mallory", "--attack", "A1",
                    "--listen-port", MALLORY_PORT, "--server-port", SERVER_PORT)
    wait_log("mallory", "A1 proxy listening")
    run("treasury.member", "--name", "M1", "--port", MALLORY_PORT, "--login", "interactive")
    time.sleep(0.4)
    stop(mallory, server)
    print("\nM1 rejected the handshake:")
    tail("M1", ["handshake rejected", "Handshake signature"])
    print("\nMallory got nothing:")
    tail("mallory", ["read no login"])
    print("\nThe check that stops her is in treasury/channel.py, member_handshake:")
    print('   _verify_signature(peer_key, ["hs-server", GROUP, member_name, X, Y], reply["sig"])')
    print("The server signed its own X'; M1 verifies against the X M1 sent, they")
    print("differ, the signature fails, and M1 closes before any login.")
    banner("DONE — weak: reads but cannot forge; secure: rejected at the handshake")


def main():
    parser = argparse.ArgumentParser(description="Guided A1 demo for recording")
    parser.add_argument("--auto", action="store_true", help="skip the pauses (self-check)")
    parser.add_argument("--secure-only", action="store_true")
    parser.add_argument("--weak-only", action="store_true")
    args = parser.parse_args()
    if not LOGS.parent.parent.exists():
        pass
    try:
        if not args.secure_only:
            weak_run(args.auto)
        if not args.weak_only:
            secure_run(args.auto)
    except KeyboardInterrupt:
        print("\ninterrupted")


if __name__ == "__main__":
    main()
