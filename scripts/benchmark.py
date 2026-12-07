"""Compare two r2p executables on identical inputs with a warm filesystem cache."""

import argparse
import hashlib
from pathlib import Path
import re
from statistics import median
import subprocess
import tempfile
import time


TIMESTAMP = re.compile(rb"Generated: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\n")


def create_workloads(base):
    def put(workload, relative, data):
        path = base / workload / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    put("tiny", "main.cpp", b"int main() {}\n")
    put("tiny", "README.md", b"# example")
    put("tiny", "empty.yml", b"")
    put("tiny", "logo.PNG", b"\x89PNG")

    for i in range(4096):
        path = f"lib/group{i % 8}/module{(i // 8) % 16:02}/source{i:04}.cpp"
        put("nested-source", path, b"int f() { return 0; }\n" * (1 + i % 64))
    put("nested-source", "lib/tệp-東京/Δ.lua", b"return 1")
    put("nested-source", "lib/node_modules/ignored.js", b"ignored")

    for i in range(256):
        put("medium-mixed", f"pkg{i % 8}/{i}.txt", b"x" * (64000 + 367 * i))
    put("medium-mixed", "first-probe.unknown", b"x" * 8191 + b"\0" + b"x" * 8192)
    put("medium-mixed", "after-probe.unknown", b"x" * 8192 + b"\0")
    put("medium-mixed", "crlf.txt", b"a\r\nb\r\n")

    for i in range(8000):
        ext, data = ("png", b"x" * 96) if i % 2 else ("ts", b"")
        put("metadata", f"assets{i % 64:02}/asset{i:04}.{ext}", data)

    put("streamed", "a.cpp", b"a" * (8 * 1024**2))
    put("streamed", "b.txt", b"line\n" * 4000001)
    put("streamed", "c.bin-unknown", b"\0" + b"x" * (9 * 1024**2))
    return [(base / name, count) for name, count in
            [("tiny", 4), ("nested-source", 4097), ("medium-mixed", 259),
             ("metadata", 8000), ("streamed", 3)]]


def snapshot_digest(path, expected_count):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        if stream.readline() != b"# Repository Snapshot\n" or stream.readline() != b"\n":
            raise ValueError(f"{path} has an invalid snapshot header")
        root = stream.readline()
        if not root.startswith(b"Root: ") or not TIMESTAMP.fullmatch(stream.readline()):
            raise ValueError(f"{path} has an invalid root or timestamp")
        if stream.readline() != b"\n":
            raise ValueError(f"{path} has an invalid header after its timestamp")
        count = stream.readline()
        match = re.fullmatch(rb"Total files: (\d+)\n", count)
        if not match or (expected_count is not None and int(match[1]) != expected_count):
            raise ValueError(f"Unexpected file count in {path}: {count!r}")
        digest.update(root)
        digest.update(count)
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.digest()


def compare(args, root, expected_count, output):
    times = [[], []]
    reference = None
    for iteration in range(args.runs + 1):
        for index in ((0, 1) if iteration % 2 == 0 else (1, 0)):
            exe = (args.baseline, args.candidate)[index]
            output.unlink(missing_ok=True)
            cmd = [exe, "-r", root, "-o", output]
            if args.threads:
                cmd.extend(["--threads", str(args.threads)])
            start = time.perf_counter_ns()
            subprocess.run(cmd, check=True, timeout=args.timeout, stdout=subprocess.DEVNULL)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            digest = snapshot_digest(output, expected_count)
            if reference is None:
                reference = digest
            elif digest != reference:
                raise ValueError(f"{exe} generated different bytes for {root} on run {iteration}")
            if iteration:
                times[index].append(elapsed)
    before, after = map(median, times)
    print(f"{root.name:<18} {before:12.2f} {after:12.2f} {before / after:8.2f}x", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--root", type=Path, help="benchmark only this existing directory")
    parser.add_argument("--runs", type=int, default=5, help="measured runs per executable")
    parser.add_argument("--timeout", type=int, default=120, help="seconds per invocation")
    parser.add_argument("--threads", type=int, help="r2p worker override for both executables")
    args = parser.parse_args()
    args.baseline, args.candidate = args.baseline.resolve(), args.candidate.resolve()
    if not all(p.is_file() for p in (args.baseline, args.candidate)):
        parser.error("both executables must exist")
    if args.runs < 1 or args.timeout < 1 or (args.threads is not None and args.threads < 1):
        parser.error("runs, timeout and threads must be positive")
    if args.root and not args.root.is_dir():
        parser.error("--root must be an existing directory")

    with tempfile.TemporaryDirectory(prefix="r2p-bench-") as tmp:
        base = Path(tmp).resolve()
        workloads = [(args.root.resolve(), None)] if args.root else create_workloads(base)
        print(f"{'Workload':<18} {'Baseline ms':>12} {'Candidate ms':>12} {'Speedup':>9}", flush=True)
        for root, count in workloads:
            compare(args, root, count, base / "output.md")


if __name__ == "__main__":
    main()
