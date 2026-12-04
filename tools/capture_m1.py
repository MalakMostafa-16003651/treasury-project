# Usage (Linux, root, loopback): python3 tools/capture_m1.py <repo_root> <out_dir>
# Writes pcapng files. Produces 1_plain, 2_secure, 3_A1_mitm, 6_replayed_frame, each with logs.
# On Windows, capture the same runs live with Wireshark + Npcap instead.
"""Generate the Milestone 1 Wireshark captures from the real programs on lo.

Captures loopback TCP on ports 5050 and 6000 with a raw AF_PACKET socket and
writes pcapng files (LINKTYPE_ETHERNET) that Wireshark opens directly.
Each capture goes in its own folder with the program logs from the same run.
"""
import os, shutil, signal, socket, struct, subprocess, sys, threading, time
from pathlib import Path

REPO = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2]).resolve()
WORK = OUT / "_work"
PORTS = {5050, 6000}
PY_ENV = dict(os.environ, PYTHONPATH=str(REPO), PYTHONUNBUFFERED="1", PYTHONDONTWRITEBYTECODE="1")


class Sniffer:
    def __init__(self):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.s.bind(("lo", 0)); self.s.settimeout(0.2)
        self.pkts = []; self.stop = False
        self.t = threading.Thread(target=self._run)
    def _keep(self, d):
        if len(d) < 34 or d[12:14] != b"\x08\x00" or d[23] != 6: return False
        ihl = (d[14] & 0x0f) * 4
        sp, dp = struct.unpack(">HH", d[14 + ihl:14 + ihl + 4])
        return sp in PORTS or dp in PORTS
    def _run(self):
        while not self.stop:
            try: d, addr = self.s.recvfrom(65535)
            except socket.timeout: continue
            ts = time.time()
            # On lo every packet is seen twice (outgoing and incoming); keep one
            # copy, or Wireshark shows each segment as a false retransmission.
            if addr[2] == socket.PACKET_OUTGOING: continue
            if self._keep(d): self.pkts.append((ts, d))
    def __enter__(self): self.t.start(); time.sleep(0.3); return self
    def __exit__(self, *a):
        time.sleep(0.4); self.stop = True; self.t.join(); self.s.close()
    def write(self, path):
        """Write a pcapng file: one section header, one Ethernet interface, one
        enhanced packet block per frame (timestamps in microseconds)."""
        with open(path, "wb") as f:
            f.write(struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28))
            f.write(struct.pack("<IIHHII", 0x00000001, 20, 1, 0, 65535, 20))
            for ts, d in self.pkts:
                usec = int(ts * 1_000_000)
                pad = (-len(d)) % 4
                total = 32 + len(d) + pad
                f.write(struct.pack("<IIIIIII", 0x00000006, total, 0, usec >> 32,
                                    usec & 0xFFFFFFFF, len(d), len(d)))
                f.write(d + b"\x00" * pad)
                f.write(struct.pack("<I", total))


def wait_log(log_path, marker, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if log_path.exists() and marker in log_path.read_text(): return True
        time.sleep(0.05)
    return False


def logs_dir(): return WORK / "runtime" / "logs"


def popen(*args):
    return subprocess.Popen([sys.executable, "-m", *args], cwd=WORK, env=PY_ENV,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run(*args, timeout=25):
    return subprocess.run([sys.executable, "-m", *args], cwd=WORK, env=PY_ENV,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=5)


def setup_identities():
    if WORK.exists(): shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    for cmd in (("treasury.founder", "--init-key"), ("treasury.server", "--init-key"),
                ("treasury.member", "--name", "M1", "--init-key"),
                ("treasury.founder", "--issue-cert", "server"),
                ("treasury.founder", "--issue-cert", "M1")):
        r = run(*cmd)
        assert r.returncode == 0, r.stdout


def save(folder, members=("M1",), extra=()):
    dest = OUT / folder
    if dest.exists(): shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for name in ("server", "mallory", *members, *extra):
        src = logs_dir() / f"{name}.log"
        if src.exists(): shutil.copy(src, dest / f"{name}.log")
    return dest


def fresh_logs():
    if logs_dir().exists(): shutil.rmtree(logs_dir())


def capture_secure():
    fresh_logs()
    with Sniffer() as sniff:
        srv = popen("treasury.server", "--port", "5050")
        assert wait_log(logs_dir() / "server.log", "listening for M1 sessions")
        run("treasury.member", "--name", "M1", "--port", "5050", "--login", "interactive")
        stop(srv)
    d = save("2_secure"); sniff.write(d / "2_secure.pcapng")
    print("2_secure:", len(sniff.pkts), "packets")


def capture_plain():
    fresh_logs()
    with Sniffer() as sniff:
        srv = popen("treasury.server", "--port", "5050", "--weak", "no-encryption")
        assert wait_log(logs_dir() / "server.log", "listening for M1 sessions")
        run("treasury.member", "--name", "M1", "--port", "5050", "--weak", "no-encryption",
            "--login", "interactive")
        stop(srv)
    d = save("1_plain"); sniff.write(d / "1_plain.pcapng")
    print("1_plain:", len(sniff.pkts), "packets")


def capture_a1():
    fresh_logs()
    with Sniffer() as sniff:
        srv = popen("treasury.server", "--port", "5050", "--weak", "unsigned-handshake")
        assert wait_log(logs_dir() / "server.log", "listening for M1 sessions")
        mal = popen("treasury.mallory", "--attack", "A1", "--weak", "unsigned-handshake",
                    "--listen-port", "6000", "--server-port", "5050")
        assert wait_log(logs_dir() / "mallory.log", "A1 proxy listening")
        run("treasury.member", "--name", "M1", "--port", "6000", "--weak", "unsigned-handshake",
            "--login", "interactive")
        stop(mal); stop(srv)
    d = save("3_A1_mitm"); sniff.write(d / "3_A1_mitm.pcapng")
    print("3_A1_mitm:", len(sniff.pkts), "packets")


def capture_replay():
    fresh_logs()
    with Sniffer() as sniff:
        srv = popen("treasury.server", "--port", "5050")
        assert wait_log(logs_dir() / "server.log", "listening for M1 sessions")
        mal = popen("treasury.mallory", "--attack", "replay-frame",
                    "--listen-port", "6000", "--server-port", "5050")
        assert wait_log(logs_dir() / "mallory.log", "proxy listening")
        run("treasury.member", "--name", "M1", "--port", "6000", "--login", "interactive")
        stop(mal); stop(srv)
    d = save("6_replayed_frame"); sniff.write(d / "6_replayed_frame.pcapng")
    print("6_replayed_frame:", len(sniff.pkts), "packets")


def main():
    if OUT.exists(): shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    setup_identities()
    capture_secure()   # registers M1
    capture_plain()
    capture_a1()
    capture_replay()
    shutil.rmtree(WORK)
    print("done ->", OUT)


if __name__ == "__main__":
    main()
