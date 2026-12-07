"""Compare complete r2p exports with a resident materialized Markdown snapshot."""
import argparse
from contextlib import ExitStack
from datetime import datetime
import hashlib
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import tempfile
import time

timestamp = re.compile(rb"(?m)^Generated: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\n")
fence = b"~" * 16


def milliseconds(start):
    return (time.perf_counter_ns() - start) / 1e6


def cpp_section(root, name):
    data = (root / name).read_bytes()
    return (b"## File: " + name.encode() + b"\n\n" + fence + b"cpp\n"
            + data + (b"\n" if data and not data.endswith(b"\n") else b"") + fence + b"\n\n")


class Pack:
    def __init__(self, root, snapshot, names):
        self.root = root
        raw = snapshot.read_bytes()
        self.bytes = memoryview(raw)
        self.offset = raw.index(b"## File: ")
        self.header = raw[:self.offset]
        assert len(timestamp.findall(self.header)) == 1
        self.ranges = {}
        pos = self.offset
        for name in names:
            section = cpp_section(root, name)
            end = pos + len(section)
            assert self.bytes[pos:end] == section, name
            self.ranges[name] = pos, end
            pos = end
        assert pos == len(raw)

    def export(self, edits, changed, output):
        for name in changed:
            edits[name] = cpp_section(self.root, name)
        tmp = output.with_suffix(".tmp")
        with tmp.open("wb") as writer:
            stamp = datetime.now().strftime("Generated: %Y-%m-%d %H:%M:%S\n").encode()
            writer.write(timestamp.sub(stamp, self.header, count=1))
            pos = self.offset
            for name in sorted(edits):
                lo, hi = self.ranges[name]
                if lo > pos:
                    writer.write(self.bytes[pos:lo])
                writer.write(edits[name])
                pos = hi
            writer.write(self.bytes[pos:])
        os.replace(tmp, output)


def metadata(root):
    found = {}
    with os.scandir(root) as dirs:
        for folder in dirs:
            with os.scandir(folder.path) as files:
                for file in files:
                    stat = file.stat(follow_symlinks=False)
                    found[folder.name + "/" + file.name] = (stat.st_size, stat.st_mtime_ns)
    return found


def digest(path):
    data, count = timestamp.subn(b"Generated: <time>\n", path.read_bytes(), count=1)
    assert count == 1
    return hashlib.sha256(data).digest()


class WindowsWatcher:
    """One overlapped subtree notification request stays armed while each edit runs."""
    def __init__(self, root):
        import ctypes as c
        from ctypes import wintypes as w
        if os.name != "nt":
            raise RuntimeError("--watch requires Windows")
        self.c = c
        self.w = w
        self.k = k = c.WinDLL("kernel32", use_last_error=True)

        class Overlapped(c.Structure):
            _fields_ = [("Internal", c.c_size_t), ("InternalHigh", c.c_size_t),
                        ("Offset", w.DWORD), ("OffsetHigh", w.DWORD), ("hEvent", w.HANDLE)]

        def bind(name, ret, args):
            fn = getattr(k, name)
            fn.argtypes = args
            fn.restype = ret

        p = c.c_void_p
        ovp = c.POINTER(Overlapped)
        dwp = c.POINTER(w.DWORD)
        bind("CreateFileW", w.HANDLE, [w.LPCWSTR, w.DWORD, w.DWORD, p, w.DWORD, w.DWORD, w.HANDLE])
        bind("CreateEventW", w.HANDLE, [p, w.BOOL, w.BOOL, w.LPCWSTR])
        bind("ReadDirectoryChangesW", w.BOOL, [w.HANDLE, p, w.DWORD, w.BOOL, w.DWORD, dwp, ovp, p])
        bind("GetOverlappedResult", w.BOOL, [w.HANDLE, ovp, dwp, w.BOOL])
        bind("CancelIoEx", w.BOOL, [w.HANDLE, ovp])
        bind("WaitForSingleObject", w.DWORD, [w.HANDLE, w.DWORD])
        bind("CloseHandle", w.BOOL, [w.HANDLE])
        bind("ResetEvent", w.BOOL, [w.HANDLE])
        self.handle = k.CreateFileW(str(root), 1, 7, None, 3, 0x42000000, None)
        if self.handle == p(-1).value:
            raise c.WinError(c.get_last_error())
        self.event = k.CreateEventW(None, True, False, None)
        if not self.event:
            err = c.get_last_error()
            k.CloseHandle(self.handle)
            raise c.WinError(err)
        self.over = Overlapped()
        self.buf = c.create_string_buffer(64 * 1024)
        self.active = False
        try:
            self.arm()
        except:
            self.close()
            raise

    def arm(self):
        c = self.c
        c.memset(c.byref(self.over), 0, c.sizeof(self.over))
        self.over.hEvent = self.event
        if not self.k.ResetEvent(self.event):
            raise c.WinError(c.get_last_error())
        ok = self.k.ReadDirectoryChangesW(self.handle, self.buf, len(self.buf), True,
                                          0x18, None, c.byref(self.over), None)
        if not ok and c.get_last_error() != 997:
            raise c.WinError(c.get_last_error())
        self.active = True

    def read_changed(self, root, known):
        import struct
        c = self.c
        for _ in range(32):
            wait = self.k.WaitForSingleObject(self.event, 10000)
            if wait != 0:
                raise RuntimeError(f"ReadDirectoryChangesW wait returned {wait}; no event captured")
            n = self.w.DWORD()
            if not self.k.GetOverlappedResult(self.handle, c.byref(self.over), c.byref(n), False):
                raise c.WinError(c.get_last_error())
            self.active = False
            if not n.value:
                raise ValueError("ReadDirectoryChangesW overflow")
            data = self.buf.raw[:n.value]
            self.arm()
            paths = set()
            pos = 0
            while True:
                nxt, action, size = struct.unpack_from("<III", data, pos)
                if action != 3 or not size or size % 2 or pos + 12 + size > len(data):
                    raise ValueError(f"Unexpected notification ({action}, {size})")
                name = data[pos + 12:pos + 12 + size].decode("utf-16-le").replace("\\", "/")
                if name not in known:
                    raise ValueError(f"Unexpected notification for {name}")
                paths.add(name)
                if not nxt:
                    break
                if nxt < size + 12:
                    raise ValueError("Invalid notification offset")
                pos += nxt
            changed = []
            for name in sorted(paths):
                s = (root / name).stat()
                stamp = (s.st_size, s.st_mtime_ns)
                if stamp != known[name]:
                    known[name] = stamp
                    changed.append(name)
            if changed:
                return changed
        raise RuntimeError("Too many stale notification batches")

    def close(self):
        c = self.c
        if self.active:
            self.k.CancelIoEx(self.handle, c.byref(self.over))
            n = self.w.DWORD()
            self.k.GetOverlappedResult(self.handle, c.byref(self.over), c.byref(n), True)
        self.k.CloseHandle(self.handle)
        self.k.CloseHandle(self.event)


def run(exe, base, count, include_scan, with_watch, stack):
    root = base / "corpus"
    names = []
    for i in range(4096):
        name = f"pkg{i % 64:02}/source{i:04}.cpp"
        path = root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(b"int f() { return 0; }\n" * (1 + i % 64))
        names.append(name)
    names.sort()
    paths = {key: base / (key + ".md") for key in ("full", "named", "scan", "watch")}

    def full_render(output):
        tmp = output.with_suffix(".tmp")
        subprocess.run([exe, "-r", root, "-o", tmp], stdout=subprocess.PIPE,
                       check=True, timeout=120)
        os.replace(tmp, output)

    start = time.perf_counter_ns()
    full_render(paths["full"])
    bootstrap_full_ms = milliseconds(start)
    start = time.perf_counter_ns()
    pack = Pack(root, paths["full"], names)
    bootstrap_index_ms = milliseconds(start)
    keys = ["full", "named"]
    if include_scan:
        keys.append("scan")
    if with_watch:
        keys.append("watch")
    start = time.perf_counter_ns()
    previous = metadata(root) if include_scan or with_watch else {}
    watched = previous.copy()
    if with_watch:
        watcher = WindowsWatcher(root)
        stack.callback(watcher.close)
    setup_ms = milliseconds(start)
    edits = {key: {} for key in keys}
    timings = {key: [] for key in keys}
    # Latin-square rotation alternates order; repeating reversals balances cache effects.
    orders = []
    for order in (keys, keys[::-1]):
        for i in range(len(keys)):
            orders.append(order[i:] + order[:i])
    warmups = len(orders)
    for i in range(warmups + count):
        name = names[i % 4]
        with (root / name).open("ab") as source:
            source.write(b"x")
        for key in orders[i % len(orders)]:
            start = time.perf_counter_ns()
            if key == "full":
                full_render(paths[key])
            elif key == "named":
                pack.export(edits[key], [name], paths[key])
            elif key == "watch":
                changed = watcher.read_changed(root, watched)
                assert changed == [name]
                pack.export(edits[key], changed, paths[key])
            else:
                now = metadata(root)
                changed = [n for n in now if now[n] != previous[n]]
                assert changed == [name]
                pack.export(edits[key], changed, paths[key])
                previous = now
            result = milliseconds(start)
            if i >= warmups:
                timings[key].append(result)
        assert len({digest(paths[key]) for key in keys}) == 1, f"Mismatch after edit {i + 1}"
    print(f"files={len(names)} edits={count} warmups={warmups} bytes={paths['full'].stat().st_size}")
    print(f"bootstrap full={bootstrap_full_ms:.3f} ms; fixture index and verify={bootstrap_index_ms:.3f} ms")
    print(f"initial size/mtime index + watcher setup (as enabled)={setup_ms:.3f} ms")
    for key in keys:
        times = timings[key]
        print(f"{key}: median={median(times):.3f} ms min={min(times):.3f} ms "
              f"max={max(times):.3f} ms speedup={median(timings['full']) / median(times):.2f}x")
    if with_watch:
        close_to_publish, reference_times = [], []
        for i in range(count):
            name = names[i % 4]
            with (root / name).open("ab") as source:
                source.write(b"y")
            started = time.perf_counter_ns()
            changed = watcher.read_changed(root, watched)
            assert changed == [name]
            pack.export(edits["watch"], changed, paths["watch"])
            close_to_publish.append(milliseconds(started))
            started = time.perf_counter_ns()
            full_render(paths["full"])
            reference_times.append(milliseconds(started))
            assert digest(paths["full"]) == digest(paths["watch"])
        watch_ms, ref_ms = median(close_to_publish), median(reference_times)
        print(f"Immediately after source close -> notification and full file published: "
              f"{watch_ms:.3f} ms; reference full export {ref_ms:.3f} ms; {ref_ms/watch_ms:.2f}x; "
              f"all {count} additional output hashes matched.")
    print(f"Output SHA-256 matched on all {count + warmups} edits after header timestamp normalization.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path, help="compiled r2p executable")
    parser.add_argument("--edits", type=int, default=24)
    parser.add_argument("--with-scan", action="store_true", help="time a full size/mtime walk as well")
    parser.add_argument("--watch", action="store_true", help="also time real Windows directory notifications")
    args = parser.parse_args()
    if args.edits < 1 or not args.exe.is_file():
        parser.error("provide an existing executable and a positive edit count")
    with tempfile.TemporaryDirectory(prefix="r2p-pack-") as tmp, ExitStack() as stack:
        run(args.exe.resolve(), Path(tmp).resolve(), args.edits, args.with_scan, args.watch, stack)
