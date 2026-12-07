"""Live Markdown snapshots for a stable local Windows directory.

Run: python live_snapshot.py indexed.exe --root project --output sibling.md
The renderer must support R2P_LAYOUT_PATH. The output and private scratch files
must be outside the root. Keep the process running and stop it with Ctrl+C.
READY and UPDATED lines identify completed atomic publications.

Caches up to 128 MiB of original output and 32 MiB of edited sections in RAM.
Larger snapshots replay ranges from the last published file with a 2 MiB buffer.
For edits over 8 MiB, structural, attribute/security, or lost notifications, the
native renderer rebuilds the snapshot. A local worktree with ordinary files is
the intended input. Notifications for writes through outside hard-link aliases,
transient sharing violations, network filesystems, and changes concurrent with
scanning do not provide point-in-time consistency. An existing hard-linked or
reparse-point output is rejected. Restart to explicitly rescan.

The watcher can use fast atomic rename for a new plain output it creates.
It assumes exclusive ownership: do not change the output or its metadata during
publication. Pre-create the destination to use Windows metadata-preserving
replacement throughout. Set R2P_LIVE_PROFILE=1 to trace publication mode.
"""

import argparse
from contextlib import ExitStack, contextmanager
import ctypes
from functools import lru_cache
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

CACHE_LIMIT = 128 * 1024**2
EDIT_LIMIT = 8 * 1024**2
OVERLAY_LIMIT = 32 * 1024**2
FENCE = b"~" * 16
STAMP = re.compile(rb"\nGenerated: (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\n")
RECORD = struct.Struct("<IBBHQQ")
REPARSE = 0x400
# Match should_skip_dir_name() in the native scanner; only parents are filtered.
SKIPPED_DIRS = frozenset({
    ".git", "node_modules", "dist", "build", "out", "target", ".next", ".cache",
    ".turbo", ".parcel-cache", ".svelte-kit", "coverage", ".idea", ".vs",
    "__pycache__", ".venv", "venv", ".nuxt", ".output", ".terraform",
    ".mypy_cache", ".pytest_cache", ".tox",
})


class Rescan(Exception):
    """A full scan is required before the next publication."""


class Overlapped(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t),
                ("Offset", wintypes.DWORD), ("OffsetHigh", wintypes.DWORD), ("hEvent", wintypes.HANDLE)]


@lru_cache(maxsize=1)
def windows_api():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    d, h, p, b = wintypes.DWORD, wintypes.HANDLE, ctypes.c_void_p, wintypes.BOOL
    specs = {
        "CreateFileW": (h, [wintypes.LPCWSTR, d, d, p, d, d, h]),
        "GetFileInformationByHandleEx": (b, [h, ctypes.c_int, p, d]),
        "SetFileTime": (b, [h, p, p, p]),
        "ReplaceFileW": (b, [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, d, p, p]),
        "CreateEventW": (h, [p, b, b, wintypes.LPCWSTR]),
        "ReadDirectoryChangesW": (b, [h, p, d, b, d, ctypes.POINTER(d), ctypes.POINTER(Overlapped), p]),
        "GetOverlappedResult": (b, [h, ctypes.POINTER(Overlapped), ctypes.POINTER(d), b]),
        "CancelIoEx": (b, [h, ctypes.POINTER(Overlapped)]),
        "WaitForMultipleObjects": (d, [d, ctypes.POINTER(h), b, d]),
        "WaitForSingleObject": (d, [h, d]),
        "CloseHandle": (b, [h]),
        "ResetEvent": (b, [h]),
    }
    for name, (ret, args) in specs.items():
        fn = getattr(k, name)
        fn.argtypes, fn.restype = args, ret
    return k


class Subscription:
    def __init__(self, k, root, flags):
        self.k, self.flags = k, flags
        self.handle = k.CreateFileW(str(root), 1, 7, None, 3, 0x42000000, None)
        if self.handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        self.event = k.CreateEventW(None, True, False, None)
        if not self.event:
            err = ctypes.get_last_error()
            k.CloseHandle(self.handle)
            raise ctypes.WinError(err)
        self.buf = ctypes.create_string_buffer(64 * 1024)
        self.ov = Overlapped()
        self.active = False
        try:
            self.arm()
        except BaseException:
            self.close()
            raise

    def arm(self):
        ctypes.memset(ctypes.byref(self.ov), 0, ctypes.sizeof(self.ov))
        self.ov.hEvent = self.event
        if not self.k.ResetEvent(self.event):
            raise ctypes.WinError(ctypes.get_last_error())
        ok = self.k.ReadDirectoryChangesW(self.handle, self.buf, len(self.buf), True, self.flags,
                                          None, ctypes.byref(self.ov), None)
        if not ok and ctypes.get_last_error() != 997:
            raise ctypes.WinError(ctypes.get_last_error())
        self.active = True

    def receive(self):
        n = wintypes.DWORD()
        ok = self.k.GetOverlappedResult(self.handle, ctypes.byref(self.ov), ctypes.byref(n), False)
        err = ctypes.get_last_error() if not ok else 0
        self.active = False
        if err and err != 1022:  # ERROR_NOTIFY_ENUM_DIR, treat as notification loss
            raise ctypes.WinError(err)
        data = self.buf[:n.value] if ok else b""
        self.arm()
        if not data:
            raise Rescan
        names = set()
        offset = 0
        while True:
            if len(data) - offset < 12:
                raise Rescan
            nxt, action, size = struct.unpack_from("<III", data, offset)
            if action not in (1, 2, 3, 4, 5) or size % 2 or not size or offset + 12 + size > len(data):
                raise Rescan
            try:
                name = data[offset + 12:offset + 12 + size].decode("utf-16-le").replace("\\", "/")
            except UnicodeDecodeError:
                raise Rescan
            # Filter individual records so a rename crossing the boundary
            # retains its visible side. A file named .git is still visible.
            if not any(part.isascii() and part.lower() in SKIPPED_DIRS
                       for part in name.split("/")[:-1]):
                if self.flags == 0x18 and action != 3:
                    raise Rescan
                names.add(name)
            if not nxt:
                return names
            if nxt < size + 12:
                raise Rescan
            offset += nxt

    def close(self):
        if self.active:
            self.k.CancelIoEx(self.handle, ctypes.byref(self.ov))
            n = wintypes.DWORD()
            self.k.GetOverlappedResult(self.handle, ctypes.byref(self.ov), ctypes.byref(n), True)
        self.k.CloseHandle(self.handle)
        self.k.CloseHandle(self.event)


def read_exact(f, n):
    data = f.read(n)
    if len(data) != n:
        raise ValueError("Incomplete native layout")
    return data


@dataclass(frozen=True)
class Entry:
    start: int
    end: int
    binary: bool
    lang: bytes


def decode_layout(layout, rendered):
    with layout.open("rb") as f:
        if read_exact(f, 8) != b"R2PLAY01":
            raise ValueError("Unsupported native layout")
        header, count = struct.unpack("<QQ", read_exact(f, 16))
        size = rendered.stat().st_size
        if header > size:
            raise ValueError("Invalid native header length")
        if layout.stat().st_size > CACHE_LIMIT or count > 1_000_000:
            return None
        raw = rendered.read_bytes() if size <= CACHE_LIMIT else None
        if raw is not None:
            stamp = STAMP.search(raw, 0, header)
        else:
            with rendered.open("rb") as base:
                stamp = STAMP.search(base.read(min(header, 256 * 1024)))
        if not stamp:
            raise ValueError("Missing timestamp in native header")
        pos = header
        entries = {}
        for _ in range(count):
            n, binary, langlen, reserved, input_size, length = RECORD.unpack(read_exact(f, RECORD.size))
            if not 0 < n <= 131072 or binary > 1 or reserved or length > size - pos:
                raise ValueError("Invalid native entry")
            name = read_exact(f, n).decode("utf-8")
            lang = read_exact(f, langlen)
            path = PureWindowsPath(name)
            if name in entries or path.anchor or ".." in path.parts or "\x00" in name or "\\" in name:
                raise ValueError("Invalid native relative path")
            entries[name] = Entry(pos, pos + length, bool(binary), lang)
            pos += length
        if pos != size or f.read(1):
            raise ValueError("Native layout size mismatch")
    if raw is None:
        return DiskPack(stamp.span(1), entries)
    return Pack(raw, stamp.span(1), entries)


def section(root, name, e):
    path = root / name
    try:
        for parent in path.parents:
            if parent == root:
                break
            if getattr(parent.lstat(), "st_file_attributes", 0) & REPARSE:
                raise Rescan
        if path.resolve(strict=True) != path:
            raise Rescan
        s = path.lstat()
        if (not stat.S_ISREG(s.st_mode) or getattr(s, "st_file_attributes", 0) & REPARSE
                or s.st_nlink != 1):
            raise Rescan
        heading = b"## File: " + name.encode("utf-8") + b"\n\n"
        if e.binary:
            return heading + b"_Binary file skipped (" + str(s.st_size).encode() + b" bytes)._\n\n"
        if s.st_size > EDIT_LIMIT:
            raise Rescan
        if s.st_size:
            with path.open("rb") as f:
                opened = os.fstat(f.fileno())
                if (opened.st_ino, opened.st_dev) != (s.st_ino, s.st_dev):
                    raise Rescan
                data = f.read(s.st_size + 1)
                if len(data) != s.st_size or os.fstat(f.fileno()).st_mtime_ns != opened.st_mtime_ns:
                    raise Rescan
            if b"\0" in data[:8192]:
                return heading + b"_Binary file skipped (" + str(len(data)).encode() + b" bytes)._\n\n"
        else:
            data = b""
    except OSError as exc:
        raise Rescan from exc
    return heading + FENCE + e.lang + b"\n" + data + (b"\n" if data and data[-1] != 10 else b"") + FENCE + b"\n\n"


class Pack:
    def __init__(self, raw, stamp, entries):
        self.raw, self.stamp, self.entries = memoryview(raw), stamp, entries
        self.edits = {}

    def commit(self, edits):
        self.edits = edits

    def stage(self, root, names, tmp, published, expected, reserved=False):
        if len(names) > 512:
            raise Rescan
        edits = self.edits.copy()
        changed = False
        total = sum(map(len, edits.values()))
        for name in names:
            if name not in self.entries:
                raise Rescan
            e = self.entries[name]
            current = section(root, name, e)
            original = self.raw[e.start:e.end]
            if current == edits.get(name, original):
                continue
            changed = True
            total -= len(edits.pop(name, b""))
            if current != original:
                edits[name] = current
                total += len(current)
            if total > OVERLAY_LIMIT or len(edits) > 8192:
                raise Rescan
        if not changed:
            return None
        lo, hi = self.stamp
        with tmp.open("r+b" if reserved else "xb") as f:
            f.write(self.raw[:lo])
            f.write(datetime.now().strftime("%Y-%m-%d %H:%M:%S").encode("ascii"))
            pos = hi
            for name in sorted(edits, key=lambda n: self.entries[n].start):
                e = self.entries[name]
                f.write(self.raw[pos:e.start])
                f.write(edits[name])
                pos = e.end
            f.write(self.raw[pos:])
        return edits


def copy_to(reader, writer, end, buf):
    """Transfer [current position, end) with a bounded reusable input buffer."""
    remaining = end - reader.tell()
    if remaining < 0:
        raise Rescan
    while remaining:
        n = reader.readinto(buf[:min(len(buf), remaining)])
        if not n:
            raise Rescan
        writer.write(buf[:n])
        remaining -= n


class DiskPack:
    def __init__(self, stamp, entries):
        self.stamp, self.entries = stamp, entries

    def stage(self, root, names, tmp, published, expected, reserved=False):
        if len(names) > 512:
            raise Rescan
        replacements = {}
        used = 0
        with published.open("rb") as original:
            if signature(os.fstat(original.fileno())) != expected:
                raise Rescan
            for name in names:
                if name not in self.entries:
                    raise Rescan
                e = self.entries[name]
                data = section(root, name, e)
                if len(data) == e.end - e.start:
                    original.seek(e.start)
                    if original.read(len(data)) == data:
                        continue
                used += len(data)
                if used > OVERLAY_LIMIT:
                    raise Rescan
                replacements[name] = data
            if not replacements:
                return None

            buf = memoryview(bytearray(2 * 1024**2))
            with tmp.open("r+b" if reserved else "xb") as out:
                original.seek(0)
                copy_to(original, out, self.stamp[0], buf)
                out.write(datetime.now().strftime("%Y-%m-%d %H:%M:%S").encode("ascii"))
                original.seek(self.stamp[1])
                for name in sorted(replacements, key=lambda n: self.entries[n].start):
                    e = self.entries[name]
                    copy_to(original, out, e.start, buf)
                    out.write(replacements[name])
                    original.seek(e.end)
                copy_to(original, out, expected[2], buf)
            if signature(os.fstat(original.fileno())) != expected:
                raise Rescan
        return {name: len(data) for name, data in replacements.items()}

    def commit(self, new_lengths):
        # The native index is in snapshot order. Shift following offsets only
        # after the new output has been atomically published.
        shift = 0
        for name, e in self.entries.items():
            length = new_lengths.get(name)
            if shift or length is not None:
                if length is None:
                    length = e.end - e.start
                start = e.start + shift
                self.entries[name] = Entry(start, start + length, e.binary, e.lang)
                shift = start + length - e.end


def signature(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns


def check_output(path):
    try:
        s = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or getattr(s, "st_file_attributes", 0) & REPARSE:
        raise ValueError("Output must be an ordinary file with a single hard link")


def same_snapshot(a, b):
    if a.stat().st_size != b.stat().st_size:
        return False
    with a.open("rb") as left, b.open("rb") as right:
        for _ in range(3):  # title, blank, root
            if left.readline() != right.readline():
                return False
        if not (STAMP.fullmatch(b"\n" + left.readline()) and STAMP.fullmatch(b"\n" + right.readline())):
            return False
        while True:
            x, y = left.read(1024**2), right.read(1024**2)
            if x != y:
                return False
            if not x:
                return True


@contextmanager
def adjacent_temp(parent):
    fd, name = tempfile.mkstemp(prefix=".r2p-", suffix=".tmp", dir=parent)
    os.close(fd)
    path = Path(name)
    try:
        yield path
    finally:
        path.unlink(missing_ok=True)


@dataclass(frozen=True)
class FileMetadata:
    identity: bytes
    size: int
    created: int
    written: int
    changed: int
    attributes: int
    security: bytes


@lru_cache(maxsize=1)
def kernel_object_security():
    fn = ctypes.WinDLL("advapi32", use_last_error=True).GetKernelObjectSecurity
    fn.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                   ctypes.POINTER(wintypes.DWORD)]
    fn.restype = wintypes.BOOL
    return fn


def plain_metadata(path, set_creation=None):
    """Return a comparable record only for a single-link file with one unnamed stream."""
    if os.name != "nt":
        return None
    k = windows_api()
    # READ_CONTROL, FILE_READ_ATTRIBUTES; open the actual entry, including a reparse point.
    access = 0x20080 | (0x100 if set_creation is not None else 0)
    h = k.CreateFileW(str(path), access, 7, None, 3, 0x00200000, None)
    if h == ctypes.c_void_p(-1).value:
        return None
    try:
        if set_creation is not None:
            created = ctypes.c_int64(set_creation)
            if not k.SetFileTime(h, ctypes.byref(created), None, None):
                return None
        buf = ctypes.create_string_buffer(4096)

        def info(cls, size):
            return k.GetFileInformationByHandleEx(h, cls, buf, size)

        if not info(0, 40):                        # FILE_BASIC_INFO
            return None
        created, _, written, changed, attrs = struct.unpack_from("<qqqqI", buf)
        if not created or not changed or attrs not in (0x20, 0x80):
            return None
        if not info(1, 24):                        # FILE_STANDARD_INFO
            return None
        _, size, links, deleting, is_dir = struct.unpack_from("<qqIBB", buf)
        if links != 1 or deleting or is_dir:
            return None
        if not info(18, 24):                       # FILE_ID_INFO
            return None
        identity = buf[:24]
        if not any(identity[8:]):
            return None
        if not info(7, len(buf)):                  # FILE_STREAM_INFO
            return None
        nxt, length = struct.unpack_from("<II", buf)
        if nxt or length != 14 or buf[24:38] != "::$DATA".encode("utf-16-le"):
            return None
        needed = wintypes.DWORD()
        # Owner, group, DACL and mandatory integrity label; fail closed on unavailable data.
        if not kernel_object_security()(h, 0x17, buf, len(buf), ctypes.byref(needed)):
            return None
        if not 20 <= needed.value <= len(buf):
            return None
        return FileMetadata(identity, size, created, written, changed, attrs, buf[:needed.value])
    finally:
        k.CloseHandle(h)


def publish_file(tmp, output):
    # A reader may briefly hold a Windows handle without delete sharing.
    deadline = time.monotonic() + 1
    while True:
        check_output(output)
        try:
            if output.exists():
                # Preserve the existing destination's ACL and attributes.
                if not windows_api().ReplaceFileW(str(output), str(tmp), None, 0, None, None):
                    raise ctypes.WinError(ctypes.get_last_error())
            elif tmp.parent == output.parent:
                # This new file inherits its security descriptor from the destination directory.
                # Rename fails if another writer created the target after our existence check.
                os.rename(tmp, output)
                return True
            else:
                # The prior output disappeared during an update. Recreate it with the
                # destination's inherited security, not the private staging directory's.
                with adjacent_temp(output.parent) as fresh:
                    with tmp.open("rb") as src, fresh.open("wb") as dst:
                        shutil.copyfileobj(src, dst, 1024**2)
                    publish_file(fresh, output)
                tmp.unlink()
            return False
        except FileNotFoundError:
            if output.exists() or not tmp.exists() or time.monotonic() >= deadline:
                raise
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in (5, 32, 33) or time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


class Snapshot:
    def __init__(self, exe, root, output, staging=None):
        self.exe, self.root, self.output = exe, root, output
        self.staging = staging
        self.pack = None
        self.ready = False
        self.published = None
        self.managed = None
        self.profile = bool(os.environ.get("R2P_LIVE_PROFILE"))

    def remember(self, metadata):
        if self.profile and (self.managed is None) != (metadata is None):
            print("[live] publication=" + ("managed" if metadata else "strict"), file=sys.stderr, flush=True)
        self.managed = metadata

    def output_stage(self, scratch, stack, initial=False):
        if self.managed is not None:
            if plain_metadata(self.output) == self.managed:
                tmp = stack.enter_context(adjacent_temp(self.output.parent))
                fresh = plain_metadata(tmp, set_creation=self.managed.created)
                if (fresh is not None and fresh.security == self.managed.security and
                        fresh.attributes == self.managed.attributes):
                    return tmp, True
            self.remember(None)
        if initial and not self.output.exists():
            return stack.enter_context(adjacent_temp(self.output.parent)), False
        return scratch / "snapshot.tmp", False

    def publish(self, tmp, managed, initial):
        # Every lookup failure takes the preserving path. A pre-existing target
        # stays there for this watcher session, even if it appears plain.
        if managed:
            target = plain_metadata(self.output)
            fresh = plain_metadata(tmp)
            if (target == self.managed and target is not None and fresh is not None and
                    target.security == fresh.security and target.attributes == fresh.attributes and
                    target.created == fresh.created):
                try:
                    os.replace(tmp, self.output)
                except PermissionError:
                    pass  # share retry and metadata merge via ReplaceFileW
                else:
                    current = plain_metadata(self.output)
                    self.remember(current if current and current.identity == fresh.identity and
                                  current.security == fresh.security and current.size == fresh.size and
                                  current.created == fresh.created and current.attributes == fresh.attributes else None)
                    return
            self.remember(None)
        initial_plain = plain_metadata(tmp) if initial else None
        created = publish_file(tmp, self.output)
        if initial and created and initial_plain:
            current = plain_metadata(self.output)
            if (current and current.identity == initial_plain.identity and
                    current.security == initial_plain.security and current.attributes == initial_plain.attributes):
                self.remember(current)

    @contextmanager
    def stage_directory(self):
        if self.staging is None:
            with tempfile.TemporaryDirectory(prefix=".r2p-", dir=self.output.parent) as path:
                yield Path(path)
        else:
            try:
                yield self.staging
            except BaseException:
                # A short copy or failed publication can leave a partial file.
                # The next full render requires fresh output and layout paths.
                for name in ("snapshot.tmp", "layout.bin"):
                    (self.staging / name).unlink(missing_ok=True)
                raise

    def rebuild(self):
        check_output(self.output)
        with self.stage_directory() as scratch, ExitStack() as stack:
            initial = not self.ready and not self.output.exists()
            tmp, managed = self.output_stage(scratch, stack, initial=not self.output.exists())
            layout = scratch / "layout.bin"
            env = {**os.environ, "R2P_LAYOUT_PATH": str(layout)}
            subprocess.run([self.exe, "-r", self.root, "-o", tmp], env=env,
                           stdout=subprocess.DEVNULL, check=True)
            if not layout.is_file():
                raise RuntimeError("The executable did not produce R2P_LAYOUT_PATH; use the indexed build")
            pack = decode_layout(layout, tmp)
            layout.unlink()
            check_output(self.output)
            publish = not self.ready or not self.output.exists() or not same_snapshot(tmp, self.output)
            if publish:
                self.publish(tmp, managed, initial)
            else:
                tmp.unlink()
            self.pack = pack
            self.published = signature(self.output.stat())
            self.ready = True
            return publish

    def update(self, names):
        check_output(self.output)
        if (self.pack is None or names is None or not self.output.exists() or
                signature(self.output.stat()) != self.published):
            return self.rebuild()
        try:
            with self.stage_directory() as scratch, ExitStack() as stack:
                tmp, managed = self.output_stage(scratch, stack)
                try:
                    edits = self.pack.stage(self.root, names, tmp, self.output, self.published, managed)
                except FileNotFoundError as exc:
                    raise Rescan from exc
                if edits is None:
                    return False
                check_output(self.output)
                if not self.output.exists() or signature(self.output.stat()) != self.published:
                    raise Rescan
                self.publish(tmp, managed, False)
                self.published = signature(self.output.stat())
                self.pack.commit(edits)
                return True
        except Rescan:
            return self.rebuild()


def run(exe, root, output):
    if os.name != "nt":
        raise RuntimeError("The watcher requires Windows")
    if not root.is_dir() or not output.parent.is_dir() or not exe.is_file():
        raise ValueError("Executable, source directory and output parent must exist")
    if exe == output or (output.exists() and exe.samefile(output)):
        raise ValueError("Output cannot be the renderer executable")
    if output.is_relative_to(root):
        raise ValueError("Place the output outside the watched tree")
    check_output(output)
    k = windows_api()
    with ExitStack() as stack:
        staging = stack.enter_context(tempfile.TemporaryDirectory(prefix=".r2p-", dir=output.parent))
        snapshot = Snapshot(exe, root, output, staging=Path(staging))
        # Separate subscriptions distinguish ACL/attribute/name changes from data writes.
        structure = Subscription(k, root, 0x147)
        stack.callback(structure.close)
        content = Subscription(k, root, 0x18)
        stack.callback(content.close)
        handles = (wintypes.HANDLE * 2)(structure.event, content.event)
        snapshot.rebuild()
        print("READY", flush=True)
        while True:
            wait = k.WaitForMultipleObjects(2, handles, False, 500)
            if wait == 258:  # finite timeout allows Ctrl+C
                continue
            if wait not in (0, 1):
                raise ctypes.WinError(ctypes.get_last_error())
            rebuild = False
            names = set()
            for sub in (structure, content):
                state = k.WaitForSingleObject(sub.event, 0)
                if state == 258:
                    continue
                if state != 0:
                    raise ctypes.WinError(ctypes.get_last_error())
                try:
                    visible = sub.receive()
                    if visible and sub is structure:
                        rebuild = True
                    names.update(visible)
                except Rescan:
                    rebuild = True
            if (rebuild or names) and snapshot.update(None if rebuild else names):
                print("UPDATED", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("exe", type=Path)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    dest = args.output.parent.resolve() / args.output.name
    try:
        run(args.exe.resolve(), args.root.resolve(), dest)
    except KeyboardInterrupt:
        pass
