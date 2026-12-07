"""Compare two r2p executables on identical inputs with a warm filesystem cache."""

import argparse
import hashlib
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import tempfile
import time


PROFILE = re.compile(rb"\[profile\] enum=([0-9.]+)ms sort\+header=([0-9.]+)ms "
                     rb"process\+write=([0-9.]+)ms total=([0-9.]+)ms")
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
    phase_times = [[], []]
    env = dict(os.environ)
    if args.profile:
        env["R2P_PROFILE"] = "1"
    reference = None
    for iteration in range(args.runs + 1):
        for index in ((0, 1) if iteration % 2 == 0 else (1, 0)):
            exe = (args.baseline, args.candidate)[index]
            output.unlink(missing_ok=True)
            cmd = [exe, "-r", root, "-o", output]
            if args.threads:
                cmd.extend(["--threads", str(args.threads)])
            start = time.perf_counter_ns()
            result = subprocess.run(cmd, timeout=args.timeout, capture_output=True, env=env)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            if result.returncode:
                raise RuntimeError(f"{exe} failed ({result.returncode}): {result.stderr!r}")
            if args.profile:
                match = PROFILE.search(result.stderr)
                if not match:
                    raise ValueError(f"Missing profile data from {exe}: {result.stderr!r}")
                if iteration:
                    phase_times[index].append(tuple(map(float, match.groups())))
            digest = snapshot_digest(output, expected_count)
            if reference is None:
                reference = digest
            elif digest != reference:
                raise ValueError(f"{exe} generated different bytes for {root} on run {iteration}")
            if iteration:
                times[index].append(elapsed)
    before, after = map(median, times)
    print(f"{root.name:<18} {before:12.2f} {after:12.2f} {before / after:8.2f}x", flush=True)

    if args.profile:
        for label, samples in zip(("baseline", "candidate"), phase_times):
            enum, sort, write, total = map(median, zip(*samples))
            print(f"  {label}: enum {enum:.1f}, sort+header {sort:.1f}, "
                  f"process+write {write:.1f}, total {total:.1f} ms", flush=True)


def check_cli(args, root):
    root.mkdir()
    for i in range(24):
        (root / f"buf{i:02}.txt").write_bytes(b"source code\n" * 14000)
    (root / "streamed.txt").write_bytes(b"S" * (2 * 1024**2 + 1))
    (root / "empty.lua").touch()
    (root / "blob").write_bytes(b"\0abc")
    # In byte order the files a! and a0 fall on opposite sides of a/.
    (root / "a").mkdir()
    for name in ("a!", "a0", "a/東京", "CMakeLists.txt", ".ENV", "Jenkinsfile"):
        (root / name).write_text(name, encoding="utf-8")
    output = root / "snapshot.md"
    output.touch()
    os.link(output, root / "alias.md")

    for threads in ("1", "8"):
        for mode in ("--full-file-list", "--no-file-list"):
            digests = []
            for exe in (args.baseline, args.candidate):
                subprocess.run([exe, "-r", root, "-o", output, "--threads", threads,
                                "--inflight-mb", "1", "--stream-large-mb", "1", mode],
                               stdout=subprocess.PIPE, check=True, timeout=args.timeout)
                digests.append(snapshot_digest(output, 33))
                data = output.read_bytes()
                if b"## File: alias.md\n" in data or b"## File: snapshot.md\n" in data:
                    raise ValueError(f"{exe} included the output in its snapshot")
                if (b"- streamed.txt\n" in data) != (mode == "--full-file-list"):
                    raise ValueError(f"{exe} did not honor {mode}")
            if digests[0] != digests[1]:
                raise ValueError(f"Snapshot mismatch with --threads {threads} {mode}")
    # The full UTF-8 root can exceed 256 bytes on ordinary Win32 paths.
    long_root = root.parent / ("界" * 80)
    long_root.mkdir()
    (long_root / "file.txt").write_bytes(b"ok")
    long_output = root.parent / "long.md"
    subprocess.run([args.candidate, "-r", long_root, "-o", long_output],
                   stdout=subprocess.PIPE, check=True, timeout=args.timeout)
    snapshot_digest(long_output, 1)
    with long_output.open("rb") as stream:
        stream.readline()
        stream.readline()
        if stream.readline() != b"Root: " + long_root.as_posix().encode("utf-8") + b"\n":
            raise ValueError("The snapshot truncated the UTF-8 root path")
    print("CLI checks passed (1 MiB budget, streaming, file-list modes and output hard link).",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--root", type=Path, help="benchmark only this existing directory")
    parser.add_argument("--runs", type=int, default=5, help="measured runs per executable")
    parser.add_argument("--timeout", type=int, default=120, help="seconds per invocation")
    parser.add_argument("--threads", type=int, help="r2p worker override for both executables")
    parser.add_argument("--profile", action="store_true", help="also report internal phase medians")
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
        if not args.root:
            check_cli(args, base / "cli")
        print(f"{'Workload':<18} {'Baseline ms':>12} {'Candidate ms':>12} {'Speedup':>9}", flush=True)
        for root, count in workloads:
            compare(args, root, count, base / "output.md")


if __name__ == "__main__":
    main()
