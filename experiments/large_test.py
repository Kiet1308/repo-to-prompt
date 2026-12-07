import base64, os, sys, subprocess, tempfile, time, statistics
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, "scripts")
import benchmark

def main():
    current, mapped = [Path(x).resolve() for x in sys.argv[1:]]
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp).resolve()
        root = d / "large-text"
        root.mkdir()
        for name, chunks in [("one.cpp", 32), ("two.txt", 96)]:
            with (root / name).open("wb") as f:
                for _ in range(chunks):
                    f.write(base64.b64encode(os.urandom(768 * 1024)))
        out = d / "out.md"
        tmpout = d / "emit.md"
        args = SimpleNamespace(baseline=current, candidate=mapped, profile=False, timeout=120, runs=9, threads=None)
        benchmark.compare(args, root, 2, out)
        subprocess.run([mapped,"-r",root,"-o",out], check=True, env={**os.environ,"R2P_STREAM_PROFILE":"1"})
        packed = out.read_bytes()
        emit, startup = [],[]
        for i in range(15):
            tmpout.unlink(missing_ok=True)
            t = time.perf_counter()
            tmpout.write_bytes(packed)
            if i: emit.append((time.perf_counter()-t)*1000)
            t = time.perf_counter()
            subprocess.run([current,"--help"], check=True, capture_output=True)
            if i: startup.append((time.perf_counter()-t)*1000)
        assert tmpout.read_bytes() == packed
        print(f"Controls: prebuilt bytes in RAM -> file open/write/close {statistics.median(emit):.3f} ms, "
              f"full --help subprocess {statistics.median(startup):.3f} ms, {len(packed):,} bytes",flush=True)

if __name__ == "__main__":
    main()
