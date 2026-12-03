"""Guided local A1 recording: weak interception, then secure rejection.

Run after founder/server/M1 identity setup and certificate issuance:
    python -m tools.demo_a1
    python -m tools.demo_a1 --auto
Capture loopback traffic on the selected server/proxy ports in Wireshark.
Existing logs are preserved; only bytes appended by this run are examined.
"""
import argparse
from pathlib import Path
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[1]
LOGS = REPO / "runtime" / "logs"


def banner(title):
    line = "=" * 70
    print(f"\n{line}\n  {title}\n{line}", flush=True)


def pause(auto, prompt="Press Enter to continue..."):
    if not auto:
        input(f"\n>>> {prompt}")


def log_offset(name):
    try:
        return (LOGS / f"{name}.log").stat().st_size
    except FileNotFoundError:
        return 0


def current_log(name, offset):
    try:
        with (LOGS / f"{name}.log").open("rb") as source:
            source.seek(offset)
            return source.read().decode("utf-8", errors="replace")
    except FileNotFoundError:
        return ""


def wait_ready(process, name, offset, marker, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{name} exited during startup (code {process.returncode})")
        if marker in current_log(name, offset):
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited during startup (code {process.returncode})")
            return
        time.sleep(0.05)
    raise RuntimeError(f"{name} did not become ready; check its current terminal output")


def tail(text, needles):
    for line in text.splitlines():
        if any(needle in line for needle in needles):
            print("   " + line)


def stop(processes):
    failures = []
    for process in reversed(processes):
        try:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired) as exc:
            failures.append(f"process {process.pid}: {exc}")
        finally:
            if process.stdout is not None:
                process.stdout.close()
    if failures:
        raise RuntimeError("Could not finish process cleanup: " + "; ".join(failures))


def attack_run(weak, server_port, listen_port):
    processes, offsets = [], {}

    def start(name, *arguments, capture=False):
        offsets[name] = log_offset(name)
        process = subprocess.Popen(
            [sys.executable, "-m", *arguments], cwd=REPO,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.STDOUT if capture else None, text=True,
        )
        processes.append(process)
        return process

    try:
        weakness = ["--weak", "unsigned-handshake"] if weak else []
        server = start("server", "treasury.server", "--port", str(server_port), *weakness)
        wait_ready(server, "server", offsets["server"], "listening for M1 sessions")
        mallory = start("mallory", "treasury.mallory", "--attack", "A1",
                        "--listen-port", str(listen_port), "--server-port", str(server_port),
                        *weakness, *(["--tamper-request"] if weak else []))
        wait_ready(mallory, "mallory", offsets["mallory"], "A1 proxy listening")
        member = start("M1", "treasury.member", "--name", "M1", "--port", str(listen_port),
                       "--login", "interactive", *weakness, capture=True)
        output, _ = member.communicate(timeout=30)
        print(output, end="" if output.endswith("\n") else "\n", flush=True)
        expected = "bad_signature" if weak else "Handshake signature verification failed"
        if member.returncode == 0 or expected not in output:
            raise RuntimeError(f"M1 did not show the expected rejection: {expected}")
        if mallory.wait(timeout=10) != 0:
            raise RuntimeError(f"Mallory exited unexpectedly (code {mallory.returncode})")
        if server.poll() is not None:
            raise RuntimeError(f"Server stopped unexpectedly (code {server.returncode})")
        required = {
            "mallory": (["derived both channel key sets", '"type": "login_start"',
                         '"type": "request"', "TAMPER: changed spend amount"] if weak else
                        ["relayed the server's signed reply", "Mallory read no login and no request"]),
            "server": (["handshake accepted from M1", "decision=accepted", "rejected (bad_signature)"]
                       if weak else ["sent handshake to M1", "handshake rejected"]),
            "M1": [] if weak else [expected],
        }
        deadline = time.monotonic() + 3
        while True:
            logs = {name: current_log(name, offset) for name, offset in offsets.items()}
            missing = [(name, marker) for name, markers in required.items()
                       for marker in markers if marker not in logs[name]]
            if not missing:
                break
            if time.monotonic() >= deadline or server.poll() is not None:
                name, marker = missing[0]
                raise RuntimeError(f"Current {name} log is missing evidence: {marker}")
            time.sleep(0.05)
        if not weak and ("read M1 -> server" in logs["mallory"] or "login M1 " in logs["server"]):
            raise RuntimeError("Secure run unexpectedly reached application traffic")
        return logs
    finally:
        stop(processes)


def weak_run(auto, server_port, listen_port):
    banner("STEP 1 - Goal and weakness")
    print("Unsigned handshakes let Mallory establish a channel with each side.")
    print("She reads M1's login/request and changes a spend amount without replacing its signature.")
    print(f"M1 -> Mallory ({listen_port}) -> server ({server_port}).")
    pause(auto, "Start Wireshark, then press Enter to run the WEAK attack")
    banner("STEP 2 - Weak run: Mallory reads the traffic")
    logs = attack_run(True, server_port, listen_port)
    print("\nCurrent Mallory log - plaintext login and request:")
    tail(logs["mallory"], ["read M1 -> server", "read server -> M1"])
    print("In Wireshark: two connections; M1's X differs from the X' reaching the server.")
    pause(auto, "Press Enter to see the damage and its limit")
    banner("STEP 3 - Damage, and what she still cannot do")
    tail(logs["mallory"], ["TAMPER"])
    tail(logs["server"], ["bad_signature"])
    print("WEAK CHECK PASSED: she eavesdrops, but the modified signed request is rejected.")


def secure_run(auto, server_port, listen_port):
    pause(auto, "Press Enter to run the SECURE version")
    banner("STEP 4 - Secure version stops her")
    print("Same attack, every program restarted WITHOUT --weak.")
    logs = attack_run(False, server_port, listen_port)
    print("\nCurrent M1 log - handshake rejected:")
    tail(logs["M1"], ["handshake rejected", "Handshake signature"])
    tail(logs["mallory"], ["read no login"])
    print("The check in treasury/channel.py, member_handshake:")
    print('   _verify_signature(peer_key, ["hs-server", GROUP, member_name, X, Y], reply["sig"])')
    print("The signature covers Mallory's X'; M1 checks its own X and closes before login.")
    banner("SECURE CHECK PASSED - rejected at the handshake")


def main():
    parser = argparse.ArgumentParser(description="Guided A1 demo for recording")
    parser.add_argument("--auto", action="store_true", help="skip the pauses (self-check)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--secure-only", action="store_true")
    mode.add_argument("--weak-only", action="store_true")
    parser.add_argument("--server-port", type=int, default=5050)
    parser.add_argument("--listen-port", type=int, default=6000)
    args = parser.parse_args()
    if (not 1 <= args.server_port <= 65535 or not 1 <= args.listen_port <= 65535
            or args.server_port == args.listen_port):
        parser.error("server/listen ports must be different numbers between 1 and 65535")
    try:
        if not args.secure_only:
            weak_run(args.auto, args.server_port, args.listen_port)
        if not args.weak_only:
            secure_run(args.auto, args.server_port, args.listen_port)
    except KeyboardInterrupt:
        print("\nDemo interrupted; owned child processes stopped.", file=sys.stderr)
        return 130
    except (OSError, RuntimeError, subprocess.TimeoutExpired, EOFError) as exc:
        print(f"\nDemo failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
