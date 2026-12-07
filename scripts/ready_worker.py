"""Keep r2p ready for snapshot requests over stdin and stdout.

    python scripts/ready_worker.py path/to/r2p.exe

After {"event":"ready"}, send a UTF-8 JSON line such as:
    {"root":"C:/src/project","output":"C:/exports/snapshot.md"}

A successful request emits a "done" event, then a new "ready" event once
the next scanner is waiting. Each request scans the live worktree. Close
stdin to exit. Scanner diagnostics go to stderr.
"""
import argparse
import json
import math
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import threading


def request_bytes(line):
    request = json.loads(line)
    if not isinstance(request, dict) or set(request) != {"root", "output"}:
        raise ValueError('expected an object with "root" and "output" paths')
    paths = []
    for key in ("root", "output"):
        value = request[key]
        if not isinstance(value, str) or not value or "\0" in value:
            raise ValueError(f"{key} must be a nonempty path without a NUL character")
        encoded = os.path.abspath(value).encode("utf-16-le", errors="surrogatepass")
        if len(encoded) // 2 >= 32768:
            raise ValueError(f"{key} exceeds 32767 UTF-16 code units")
        paths.append(encoded)
    root, output = paths
    return struct.pack("<II", len(root) // 2, len(output) // 2) + root + output, request["output"]


def emit(event, **fields):
    print(json.dumps({"event": event, **fields}, separators=(",", ":")), flush=True)


def wait_ready(worker, timeout):
    # Windows anonymous pipes cannot be polled with select(). Read the fixed
    # handshake on a thread so a stalled or incompatible executable can time out.
    response = []
    reader = threading.Thread(target=lambda: response.append(worker.stdout.read(6)), daemon=True)
    reader.start()
    reader.join(timeout)
    if reader.is_alive():
        worker.kill()
        worker.wait()
        reader.join()
        raise RuntimeError("timed out waiting for the scanner to become ready")
    if response != [b"READY\n"]:
        raise RuntimeError("scanner did not send READY; use an r2p build supporting --standby")


def run_snapshot(worker, payload, timeout):
    try:
        worker.communicate(payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        worker.kill()
        worker.communicate()
        raise TimeoutError("snapshot timed out; output may be partial") from None
    if worker.returncode:
        raise RuntimeError(f"scanner exited with code {worker.returncode}")


def serve(executable, timeout):
    # An older r2p silently ignores an unknown option and snapshots its cwd.
    # Keep that fallback away from the caller's files. Request paths are absolute.
    with tempfile.TemporaryDirectory(prefix="r2p-standby-") as workdir:
        while True:
            with subprocess.Popen([executable, "--standby"], cwd=workdir,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as worker:
                try:
                    wait_ready(worker, timeout)
                    emit("ready")
                    for line in sys.stdin.buffer:
                        try:
                            payload, output = request_bytes(line)
                        except (ValueError, UnicodeError) as exc:
                            emit("error", message=str(exc))
                            continue
                        try:
                            run_snapshot(worker, payload, timeout)
                        except (TimeoutError, RuntimeError) as exc:
                            emit("error", output=output, message=str(exc))
                        else:
                            emit("done", output=output)
                        break
                    else:
                        return
                finally:
                    if worker.poll() is None:
                        worker.kill()
                    worker.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("executable", help="r2p executable with --standby support")
    parser.add_argument("--timeout", type=float, default=120, metavar="SECONDS",
                        help="limit for worker startup and for each scan (default 120)")
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive and finite")
    executable = shutil.which(args.executable) or args.executable
    try:
        serve(str(Path(executable).resolve(strict=True)), args.timeout)
    except KeyboardInterrupt:
        return 130
    except (OSError, RuntimeError) as exc:
        print(f"ready worker: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
