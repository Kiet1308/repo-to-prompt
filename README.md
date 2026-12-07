# r2p

`r2p` is a fast Windows x64 command-line tool that converts a repository into a single Markdown snapshot. It is designed for LLM prompts, code reviews, debugging sessions, documentation handoffs, and any workflow where you want one clean text file instead of a full project archive.

The generated output includes:

- a repository header
- an optional file list
- every detected text file wrapped in language-aware fenced blocks
- placeholders for binary files instead of raw bytes

## Highlights

- Windows-native directory traversal and file I/O
- Multithreaded enumeration, processing, and ordered writing
- Deterministic lexicographic file ordering
- Automatic binary detection by extension and null-byte probing
- Streamed handling for large files to keep memory usage under control
- Automatic omission of giant file lists for very large repositories

## Requirements

- Windows x64
- A CPU with **AVX2, BMI, BMI2, LZCNT, and POPCNT** support
- MinGW-w64 `g++` 15+ recommended for the provided PowerShell build script
- CMake 3.20+ if you want to use the CMake build flow

## Download

A prebuilt binary is included in this repository:

- `dist/r2p.exe`
- `dist/r2p.exe.sha256`

The included GitHub Actions workflow can also build fresh Windows artifacts automatically and attach release assets when you push a version tag such as `v10.0.0`.

## Usage

Basic example:

```powershell
.\dist\r2p.exe -r D:\MyRepo -o D:\MyRepo\repo.md
```

Show help:

```powershell
.\dist\r2p.exe --help
```

### CLI options

| Option | Description |
| --- | --- |
| `-r`, `--root <path>` | Repository root to scan. Defaults to the current directory. |
| `-o`, `--output <file>` | Output Markdown path. Defaults to `<root>\repo.md`. |
| `--inflight-mb <N>` | Memory budget for buffered in-flight work. |
| `--stream-large-mb <N>` | Stream files at or above this size instead of buffering them fully. |
| `--threads <N>` | Override the number of file-processing threads. |
| `--full-file-list` | Always include the complete file list in the header. |
| `--no-file-list` | Never include the file list in the header. |

### Example commands

Create a snapshot of the current repository:

```powershell
.\dist\r2p.exe
```

Write to a custom file:

```powershell
.\dist\r2p.exe -r D:\RepoToPrompt -o D:\Exports\repo-snapshot.md
```

Force the full file list:

```powershell
.\dist\r2p.exe -r D:\RepoToPrompt --full-file-list
```

Reduce the streaming threshold:

```powershell
.\dist\r2p.exe -r D:\RepoToPrompt --stream-large-mb 4
```

## Output format

Each file is emitted in a simple, prompt-friendly structure:

```md
# Repository Snapshot

Root: D:/MyRepo
Generated: 2026-04-21 14:00:00

Total files: 42

## File List

- src/main.cpp
- README.md

## File: src/main.cpp

~~~~~~~~~~~~~~~~cpp
// file contents
~~~~~~~~~~~~~~~~
```

Binary files are not dumped into the output. Instead, `r2p` inserts a short placeholder such as `_Binary file skipped (331264 bytes)._`

## Current behavior

- The output file order is deterministic and lexicographically sorted by relative path.
- Large repositories automatically omit the header file list when it would become too large.
  - Current threshold: more than **20,000 files** or more than **8 MiB** of file-list text.
- Large files are streamed to the output instead of fully buffered when they exceed the selected threshold.
- Common generated or dependency directories are skipped, including:
  - `.git`
  - `node_modules`
  - `dist`
  - `build`
  - `out`
  - `target`
  - `.next`
  - `.cache`
  - `.venv`
  - `venv`
  - `coverage`
  - `__pycache__`

## Repeated snapshots on Windows

The Windows artifact includes two optional Python helpers. Both take the path to the newly built `r2p.exe` and require Python 3.9 or newer.

To keep one local worktree exported while editing, run:

```powershell
py live_snapshot.py .\r2p.exe --root D:\Code\my-project --output D:\Exports\my-project.md
```

Choose a new output filename for the fastest publication. The watcher manages that generated file, and multiple readers may open it. A file that already exists when the watcher starts uses Windows metadata-preserving replacement. Keep other writers away from the output and its security settings during publication.

The destination folder must exist outside the watched tree. `READY` means the first full Markdown file has been published. `UPDATED` means a replacement is available. Press Ctrl+C to stop. The watcher indexes the exact byte ranges written by the native renderer and reuses unchanged sections. Structural or security changes and notification overflow trigger a fresh native scan. Writes through an outside hard-link alias and changes to sharing locks may require an explicit restart to refresh.

To keep a worker ready for independent, full scans of different folders, run:

```powershell
py ready_worker.py .\r2p.exe
```

Send one JSON object per line when the worker reports readiness. Paths can use forward slashes on Windows.

```json
{"root":"D:/Code/my-project","output":"D:/Exports/my-project.md"}
```

The scanner learns the root from that request and reads the current working tree. Startup happens before the request. Each completed request produces a full snapshot.

## Build from source

### Option 1: PowerShell release script

This is the simplest way to produce the distributable executable and checksum:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

That script writes:

- `dist/r2p.exe`
- `dist/r2p.exe.sha256`

### Option 2: CMake

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

The executable will be written to:

```text
build/dist/r2p.exe
```

## Verify the bundled binary

```powershell
certutil -hashfile .\dist\r2p.exe SHA256
Get-Content .\dist\r2p.exe.sha256
```

## Repository layout

```text
.
├── .github/workflows/windows-build.yml
├── dist/
│   ├── r2p.exe
│   └── r2p.exe.sha256
├── scripts/build-release.ps1
├── CMakeLists.txt
└── main.cpp
```

## Notes

- This project targets **Windows only**.
- The checked-in binary is intended for convenience. Rebuilding from source is recommended when you change compiler flags or upgrade toolchains.
- Licensed under the **MIT License**. See `LICENSE`.
