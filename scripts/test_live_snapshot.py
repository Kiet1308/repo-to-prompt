"""Drive the actual watch CLI on a new Windows working tree and verify each published file."""

import ctypes
from ctypes import wintypes
import hashlib
from pathlib import Path
import queue
from statistics import median
import os
import re
import struct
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
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.digest()


def read_dacl(path):
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    get = api.GetFileSecurityW
    get.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                    ctypes.POINTER(wintypes.DWORD)]
    get.restype = wintypes.BOOL
    control_of = api.GetSecurityDescriptorControl
    control_of.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.DWORD)]
    control_of.restype = wintypes.BOOL
    needed = wintypes.DWORD()
    get(str(path), 4, None, 0, ctypes.byref(needed))  # DACL_SECURITY_INFORMATION
    descriptor = ctypes.create_string_buffer(needed.value)
    if not get(str(path), 4, descriptor, len(descriptor), ctypes.byref(needed)):
        raise OSError(f"GetFileSecurityW({path}) failed: {ctypes.WinError(ctypes.get_last_error())}")
    control, revision = wintypes.WORD(), wintypes.DWORD()
    if not control_of(descriptor, ctypes.byref(control), ctypes.byref(revision)):
        raise OSError(f"GetSecurityDescriptorControl({path}) failed: {ctypes.WinError(ctypes.get_last_error())}")
    # GetFileSecurityW returns a self-relative descriptor; hash its DACL independently of offsets.
    offset = struct.unpack_from("<I", descriptor, 16)[0]
    if not control.value & 0x0004 or not offset:
        raise ValueError(f"Missing destination DACL on {path}, control=0x{control.value:04x}")
    size = struct.unpack_from("<H", descriptor, offset + 2)[0]
    return bool(control.value & 0x1000), hashlib.sha256(descriptor[offset:offset + size]).hexdigest()


def verify(binary, script, root, work, large=False):
    output = work / ("large-live.md" if large else "live.md")
    reference = work / "reference.md"
    lines = queue.Queue()
    start = time.perf_counter_ns()
    process = subprocess.Popen([sys.executable, "-u", str(script), str(binary), "--root", str(root), "--output", str(output)],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace",
                         env={**os.environ, "R2P_LIVE_PROFILE": "1"})

    def drain():
        for line in process.stdout:
            lines.put(line.rstrip())
        lines.put(None)

    threading.Thread(target=drain, daemon=True).start()

    def wait(kind):
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            line = lines.get(timeout=max(0.01, deadline - time.monotonic()))
            if line is None:
                raise RuntimeError("watch process exited")
            if line == kind:
                return
            print("watch log", line, flush=True)
        raise TimeoutError(kind)

    def full_render():
        started = time.perf_counter_ns()
        subprocess.run([binary, "-r", root, "-o", reference], check=True, capture_output=True, timeout=90)
        return (time.perf_counter_ns() - started) / 1e6

    def check_change(fn):
        fn()
        started = time.perf_counter_ns()
        wait("UPDATED")
        latency = (time.perf_counter_ns() - started) / 1e6
        full = full_render()
        expected = digest(reference)
        while digest(output) != expected:
            wait("UPDATED")
            latency = (time.perf_counter_ns() - started) / 1e6
        return latency, full

    try:
        wait("READY")
        initial = (time.perf_counter_ns() - start) / 1e6
        full = full_render()
        assert digest(output) == digest(reference)
        print(f"Working watch CLI initial launch and first complete export {initial:.3f} ms, full one-shot {full:.3f} ms", flush=True)
        samples, references = [], []
        for i in range(6 if large else 24):
            source = root / "pkg00" / f"file{i % 4 * 64:04}.cpp"

            def append():
                with source.open("ab") as handle:
                    handle.write(b"x")

            latency, full = check_change(append)
            if i >= (1 if large else 4):
                samples.append(latency)
                references.append(full)
        baseline_ms, live_ms = median(references), median(samples)
        print(f"Working watch CLI: source closed -> full snapshot published {live_ms:.3f} ms; full CLI {baseline_ms:.3f} ms; "
              f"{baseline_ms / live_ms:.2f}x; {len(samples)} measured, {output.stat().st_size:,} output bytes", flush=True)
        # Check ACL-only and alternate-stream changes outside timed samples.
        source = root / "pkg00" / "file0000.cpp"

        def edit_with_metadata():
            with source.open("ab") as handle:
                handle.write(b"metadata test")

        if not large:
            subprocess.run(["icacls", output, "/inheritance:d"], check=True)
            before = read_dacl(output)
            if not before[0]:
                raise AssertionError(f"Could not establish protected DACL on {output}: {before}")
            check_change(edit_with_metadata)
            after = read_dacl(output)
            if after != before:
                raise AssertionError(f"DACL changed on {output}: before={before}, after={after}")
            print(f"Protected DACL and its SHA-256 matched before and after publication: {after[1]}", flush=True)

        stream = Path(str(output) + ":r2p-test")
        stream.write_bytes(b"metadata")
        strict_ms, reference_ms = check_change(edit_with_metadata)
        print(f"One update with an NTFS alternate stream: {strict_ms:.3f} ms "
              f"(one-shot {reference_ms:.3f} ms); metadata retained.", flush=True)
        assert stream.read_bytes() == b"metadata", "destination stream was lost on replacement"
        if large:
            return
        source = root / "pkg00" / "file0000.cpp"

        def overwrite_same_length_and_mtime():
            before = source.stat()
            buf = bytearray(source.read_bytes())
            buf[1] ^= 1
            with source.open("r+b") as handle:
                handle.write(buf)
            os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns))

        check_change(overwrite_same_length_and_mtime)
        added = root / "pkg01" / "tệp-new.odd"
        check_change(lambda: added.write_bytes(b"alpha\n## File: pkg00/file0000.cpp\n~~~~~~~~~~~~~~~~\n"))
        check_change(lambda: added.write_bytes(b"a\0bc"))
        renamed = added.with_suffix(".txt")
        check_change(lambda: added.rename(renamed))
        check_change(lambda: renamed.write_bytes(b"data\n"))
        check_change(lambda: renamed.unlink())
        print("All full snapshots matched, including same-length writes, restored mtime, embedded Markdown headings, add, rename, binary transitions and delete.", flush=True)
    finally:
        process.terminate()
        process.wait(timeout=20)


def main():
    binary, script = (Path(arg).resolve() for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory).resolve()
        root = work / "tree"
        root.mkdir()
        for i in range(4096):
            source = root / f"pkg{i % 64:02}" / f"file{i:04}.cpp"
            source.parent.mkdir(exist_ok=True)
            source.write_bytes(b"int f() { return 0; }\n" * (1 + i % 64))
        verify(binary, script, root, work)
        with (root / "large.txt").open("wb") as large:
            block = b"x" * (1024 * 1024)
            for _ in range(129):
                large.write(block)
        verify(binary, script, root, work, large=True)


if __name__ == "__main__":
    main()
