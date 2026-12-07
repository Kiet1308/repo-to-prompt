"""Exercise the real JSON-lines client and compare its request latency to a fresh CLI.

    python scripts/test_ready_worker.py build/dist/r2p.exe scripts/ready_worker.py
"""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
from pathlib import Path
import queue
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time


def digest(path):
    data = path.read_bytes()
    data, count = re.subn(rb"^Generated: [0-9-]+ [0-9:]+(?=\r?$)", b"Generated: <time>",
                          data, count=1, flags=re.MULTILINE)
    assert count == 1, f"missing snapshot timestamp in {path}"
    return hashlib.sha256(data).hexdigest()


@contextmanager
def client_session(client, exe, cwd):
    proc = subprocess.Popen([sys.executable, "-u", client, exe], cwd=cwd,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    events = queue.Queue()

    def drain():
        for line in proc.stdout:
            events.put(line)
        events.put(None)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()

    def event(expected):
        line = events.get(timeout=30)
        assert line is not None, f"client exited early, expected {expected}"
        msg = json.loads(line)
        assert msg.get("event") == expected, (expected, msg)
        return msg

    def send(request):
        proc.stdin.write(json.dumps(request, ensure_ascii=False).encode("utf-8") + b"\n")
        proc.stdin.flush()

    try:
        yield proc, event, send
    finally:
        if not proc.stdin.closed:
            proc.stdin.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        reader.join(timeout=5)
        proc.stdout.close()


def timeout_checks(client):
    spec = importlib.util.spec_from_file_location("r2p_ready_worker", client)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # A controlled hung process makes the deadlines deterministic even on fast
    # machines and avoids relying on scheduling or slow filesystem operations.
    stub = ("import sys,time; sys.stdout.buffer.write(b'READY\\n'); "
            "sys.stdout.buffer.flush(); sys.stdin.buffer.read(); time.sleep(30)")
    startup_stub = "import time; time.sleep(30)"
    for code, expected in ((startup_stub, RuntimeError), (stub, TimeoutError)):
        with subprocess.Popen([sys.executable, "-u", "-c", code], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as worker:
            try:
                if expected is RuntimeError:
                    module.wait_ready(worker, 0.1)
                else:
                    module.wait_ready(worker, 10)
                    module.run_snapshot(worker, b"request", 0.1)
            except expected:
                assert worker.poll() is not None, "timed-out worker survived"
            else:
                raise AssertionError("expected a timeout")
            finally:
                if worker.poll() is None:
                    worker.kill()


def smoke(exe, client, base, runs):
    with client_session(client, exe, base) as (proc, event, send):
        event("ready")
        send({"root": None, "output": ""})
        event("error")
        # Neither root existed when the worker signaled readiness.
        roots = [base / "tiny-東京😀", base / "nested-source"]
        for root, count in zip(roots, (1, 512)):
            root.mkdir()
            for i in range(count):
                parent = root if count == 1 else root / f"pkg{i % 32:02d}"
                parent.mkdir(exist_ok=True)
                (parent / f"f{i:04d}.rs").write_bytes(b"pub fn example() {}\n" * (1 + i % 12))
        times = [[[], []] for _ in roots]
        for trial in range(runs + 1):
            for index, root in enumerate(roots):
                (root / "fresh.txt").write_text(f"revision {trial} / {index}", encoding="utf-8")
                expected = []
                for mode in ((0, 1) if trial % 2 == 0 else (1, 0)):
                    out = base / f"snapshot-{index}-{mode}-é.md"
                    out.unlink(missing_ok=True)
                    started = time.perf_counter_ns()
                    if mode == 0:
                        subprocess.run([exe, "-r", root, "-o", out], capture_output=True,
                                       check=True, timeout=30)
                    else:
                        # Relative UTF-8 names resolve against the client's cwd.
                        send({"root": root.name, "output": out.name})
                        result = event("done")
                        assert result["output"] == out.name
                    assert out.is_file()
                    elapsed_ms = (time.perf_counter_ns() - started) / 1e6
                    if trial:
                        times[index][mode].append(elapsed_ms)
                    expected.append(digest(out))
                    if mode:
                        event("ready")  # replenishment is outside the measured request
                assert expected[0] == expected[1], (root, trial)
        proc.stdin.close()  # EOF with an idle scanner
        assert proc.wait(timeout=5) == 0
    for name, measurements in zip(("tiny", "nested-source-512"), times):
        cold, ready = map(statistics.median, measurements)
        print(f"{name}: new CLI {cold:.2f} ms, ready JSON request {ready:.2f} ms, "
              f"{cold / ready:.2f}x (median of {runs} paired trials; worker startup excluded)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("client", type=Path)
    parser.add_argument("--runs", type=int, default=7)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    client = args.client.resolve(strict=True)
    timeout_checks(client)
    with tempfile.TemporaryDirectory(prefix="r2p-ready-test-") as directory:
        smoke(args.exe.resolve(strict=True), client, Path(directory).resolve(), args.runs)
    print("PASS fresh scans, Unicode paths, successive worktrees, timeout cleanup and EOF")
