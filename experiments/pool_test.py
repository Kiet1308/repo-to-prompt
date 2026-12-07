"""Compare a fresh process with an already started process, using exactly the same full scanner."""
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
sys.path.insert(0, "scripts")
import benchmark

def elapsed(t):
    return (time.perf_counter_ns() - t) / 1e6

def run(exe, root, count, output):
    times = [[], []]
    prep = []
    expected = None
    for i in range(16):
        for mode in ((0, 1) if i % 2 == 0 else (1, 0)):
            output.unlink(missing_ok=True)
            if mode == 0:
                t = time.perf_counter_ns()
                subprocess.run([exe, "-r", root, "-o", output], capture_output=True, check=True, timeout=120)
            else:
                started = time.perf_counter_ns()
                with subprocess.Popen([exe, "--standby"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as p:
                    if p.stdout.readline() != b"READY\n":
                        raise RuntimeError(f"worker failed to start: {p.stderr.read()!r}")
                    if i: prep.append(elapsed(started))
                    t = time.perf_counter_ns()
                    a, b = (str(x).encode("utf-16-le") for x in (root, output))
                    command = struct.pack("<II", len(a)//2, len(b)//2) + a + b
                    _, err = p.communicate(command, timeout=120)
                    if p.returncode:
                        raise RuntimeError(f"standby exited {p.returncode}: {err!r}")
            dur = elapsed(t)
            got = benchmark.snapshot_digest(output, count)
            if expected is None: expected = got
            elif expected != got: raise ValueError(f"output mismatch for {root}")
            if i: times[mode].append(dur)
    before, after = map(statistics.median, times)
    print(f"POOL {root.name}: full CLI {before:.3f} ms, ready worker {after:.3f} ms, speedup {before/after:.2f}x, "
          f"worker startup excluded from ready latency {statistics.median(prep):.3f} ms", flush=True)

if __name__ == "__main__":
    exe = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as t:
        base = Path(t).resolve()
        for root, count in benchmark.create_workloads(base):
            run(exe, root, count, base/"out.md")
