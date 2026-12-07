"""Drive the actual watch CLI on a new Windows working tree and verify each published file."""
import hashlib
from pathlib import Path
import queue
from statistics import median
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

STAMP = re.compile(rb"(?m)^Generated: [0-9-]+ [0-9:]+\n")
def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for _ in range(3):
            h.update(f.readline())
        if not STAMP.fullmatch(f.readline()):
            raise ValueError("Unexpected snapshot timestamp")
        for block in iter(lambda: f.read(1024*1024), b""):
            h.update(block)
    return h.digest()

def verify(binary, script, root, work, large=False):
    output, reference = work/"live.md", work/"reference.md"
    lines = queue.Queue()
    start = time.perf_counter_ns()
    p = subprocess.Popen([sys.executable, "-u", str(script), str(binary), "--root", str(root), "--output", str(output)],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
    def drain():
        for line in p.stdout:
            lines.put(line.rstrip())
        lines.put(None)
    threading.Thread(target=drain, daemon=True).start()

    def wait(kind):
        deadline = time.monotonic()+60
        while time.monotonic() < deadline:
            line = lines.get(timeout=max(0.01,deadline-time.monotonic()))
            if line is None: raise RuntimeError("watch process exited")
            if line.startswith(kind): return
            print("watch log", line, flush=True)
        raise TimeoutError(kind)
    def ref():
        st = time.perf_counter_ns()
        subprocess.run([binary,"-r",root,"-o",reference], check=True, capture_output=True, timeout=90)
        return (time.perf_counter_ns()-st)/1e6

    def check_change(fn):
        fn()
        st = time.perf_counter_ns()
        wait("UPDATED")
        latency = (time.perf_counter_ns()-st)/1e6
        full = ref()
        expected = digest(reference)
        while digest(output) != expected:
            wait("UPDATED")
            latency = (time.perf_counter_ns()-st)/1e6
        return latency, full

    try:
        wait("READY")
        initial = (time.perf_counter_ns()-start)/1e6
        full = ref()
        assert digest(output)==digest(reference)
        print(f"Working watch CLI initial launch and first complete export {initial:.3f} ms, full one-shot {full:.3f} ms",flush=True)
        stream = Path(str(output) + ":r2p-test")
        stream.write_bytes(b"metadata")
        samples, references = [], []
        for i in range(6 if large else 24):
            f = root/"pkg00"/f"file{i % 4 * 64:04}.cpp"
            def append():
                with f.open("ab") as fp: fp.write(b"x")
            latency, full = check_change(append)
            if i >= (1 if large else 4):
                samples.append(latency);references.append(full)
        a,b=median(references),median(samples)
        print(f"Working watch CLI: source closed -> full snapshot published {b:.3f} ms; full CLI {a:.3f} ms; "
              f"{a/b:.2f}x; {len(samples)} measured, {output.stat().st_size:,} output bytes",flush=True)
        assert stream.read_bytes() == b"metadata", "destination stream was lost on replacement"
        if large:
            return
        f=root/"pkg00"/"file0000.cpp"
        def overwrite_same_length_and_mtime():
            before = f.stat()
            buf = bytearray(f.read_bytes())
            buf[1] ^= 1
            with f.open("r+b") as fp: fp.write(buf)
            os.utime(f, ns=(before.st_atime_ns,before.st_mtime_ns))
        check_change(overwrite_same_length_and_mtime)
        x=root/"pkg01"/"tệp-new.odd"
        check_change(lambda: x.write_bytes(b"alpha\n## File: pkg00/file0000.cpp\n~~~~~~~~~~~~~~~~\n"))
        check_change(lambda: x.write_bytes(b"a\0bc"))
        y=x.with_suffix(".txt")
        check_change(lambda: x.rename(y))
        check_change(lambda: y.write_bytes(b"data\n"))
        check_change(lambda: y.unlink())
        print("All full snapshots matched, including same-length writes, restored mtime, embedded Markdown headings, add, rename, binary transitions and delete.",flush=True)
    finally:
        p.terminate()
        p.wait(timeout=20)

def main():
    args=sys.argv[1:]
    binary,script=map(lambda p:Path(p).resolve(),args)
    with tempfile.TemporaryDirectory() as t:
        work=Path(t).resolve();root=work/"tree";root.mkdir()
        for i in range(4096):
            f=root/f"pkg{i % 64:02}"/f"file{i:04}.cpp"
            f.parent.mkdir(exist_ok=True)
            f.write_bytes(b"int f() { return 0; }\n"*(1+i%64))
        verify(binary,script,root,work)
        with (root/"large.txt").open("wb") as large:
            block = b"x" * (1024 * 1024)
            for _ in range(129):
                large.write(block)
        verify(binary,script,root,work,large=True)
if __name__=="__main__":
    main()
