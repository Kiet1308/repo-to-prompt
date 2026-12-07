import argparse, os, sys, subprocess, tempfile
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, "scripts")
import benchmark

def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, stdout=subprocess.DEVNULL)

def main():
    before, after = map(lambda name: Path(name).resolve(), sys.argv[1:])
    with tempfile.TemporaryDirectory() as td:
        d = Path(td).resolve()
        root = d / "committed-sources"
        root.mkdir()
        for i in range(16384):
            path = root / f"module{i % 128:03d}" / f"file{i:05}.cpp"
            path.parent.mkdir(exist_ok=True)
            path.write_bytes((f"int func{i}() {{ return {i}; }}\n" * (1 + i % 40)).encode())
        git(root, "init", "-q")
        git(root, "config", "core.autocrlf", "false")
        git(root, "add", ".")
        git(root, "-c", "user.name=Perf", "-c", "user.email=perf@localhost", "commit", "-qm", "fixture")
        git(root, "repack", "-adq")
        print("Packed committed corpus; 16,384 unique C++ files, no checkout filters", flush=True)
        benchmark.compare(SimpleNamespace(baseline=before, candidate=after, profile=False, timeout=180, runs=9, threads=None),root,16384,d/"out.md")

if __name__ == "__main__":
    main()
