#!/usr/bin/env python3
"""Command line interface for SHC runtime extraction via /proc."""

from __future__ import annotations

import argparse
import errno
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

from shc_decryptor import __version__


DEFAULT_DELAYS = (0.01, 0.02, 0.03, 0.04, 0.05, 0.07, 0.10, 0.15, 0.25, 0.40)
MAX_FD_READ_BYTES = 4 * 1024 * 1024
PREFERRED_FDS = (0, 3, 255)
SHELL_TOKENS = (
    b"echo",
    b"printf",
    b"export",
    b"if ",
    b"then",
    b"else",
    b"case ",
    b"while ",
    b"for ",
    b"done",
    b"fi",
    b"function",
    b"trap ",
    b"return",
    b"exit ",
    b"set ",
    b"unset ",
    b"readonly ",
    b"local ",
    b"eval ",
)


class DecodeError(RuntimeError):
    """Raised when an SHC payload cannot be recovered."""


class CaptureResult(NamedTuple):
    """Recovered script plus the /proc source it came from."""

    source: str
    data: bytes


def log(verbose: bool, message: str) -> None:
    if verbose:
        print(f"[*] {message}", file=sys.stderr)


def is_linux_proc_available() -> bool:
    return Path("/proc").is_dir()


def read_cmdline(pid: int) -> bytes:
    return Path(f"/proc/{pid}/cmdline").read_bytes()


def script_score(data: bytes) -> int:
    if not data:
        return -999
    if data.startswith(b"\x7fELF"):
        return -999

    score = 0
    lowered = data.lower()
    printable = sum(b in b"\n\r\t" or 32 <= b <= 126 for b in data)
    ratio = printable / max(1, len(data))
    shell_hits = sum(token in lowered for token in SHELL_TOKENS)

    if data.startswith(b"#!"):
        score += 220
    if b"\n" in data:
        score += 40
    if b"\0" in data:
        score -= 220
    if ratio < 0.82:
        score -= 180
    else:
        score += int(ratio * 100)

    for token in SHELL_TOKENS + (
        b"#!/bin/sh",
        b"#!/system/bin/sh",
        b"#!/usr/bin/env sh",
        b"#!/bin/bash",
    ):
        if token in lowered:
            score += 35

    if lowered.count(b"\n") >= 2:
        score += 25
    if not data.startswith(b"#!") and shell_hits < 2:
        score -= 220

    return score


def looks_like_shell(data: bytes) -> bool:
    if not data or b"\0" in data:
        return False
    if data.startswith(b"#!"):
        return True
    lowered = data.lower()
    shell_hits = sum(token in lowered for token in SHELL_TOKENS)
    return shell_hits >= 2 and script_score(data) >= 170


def normalize_script(data: bytes) -> bytes | None:
    script = data.strip(b"\0\r\n\t ")
    if not script:
        return None
    if script.startswith(b"#!"):
        return script
    if looks_like_shell(script):
        return b"#!/bin/sh\n" + script
    return None


def iter_script_candidates(raw: bytes) -> list[bytes]:
    candidates: list[bytes] = []
    if not raw:
        return candidates

    candidates.append(raw)
    if b"\0" in raw:
        candidates.extend(part for part in raw.split(b"\0") if part)

    pos = raw.find(b"#!")
    while pos >= 0:
        end = raw.find(b"\0", pos)
        if end < 0:
            end = len(raw)
        candidates.append(raw[pos:end])
        pos = raw.find(b"#!", pos + 2)

    return candidates


def extract_best_script(raw: bytes) -> bytes | None:
    best: tuple[int, bytes] | None = None
    for candidate in iter_script_candidates(raw):
        script = normalize_script(candidate)
        if not script:
            continue
        score = script_score(script)
        if best is None or score > best[0]:
            best = (score, script)
    if best is None or best[0] < 170:
        return None
    return best[1]


def extract_script_from_cmdline(raw: bytes) -> bytes | None:
    """Extract the decrypted shell source from a /proc/<pid>/cmdline blob."""
    script = extract_best_script(raw)
    if script:
        return script

    # Fallback for binaries that pass the script as the argument after "-c"
    # without preserving the shebang.
    args = [part for part in raw.split(b"\0") if part]
    for i, arg in enumerate(args[:-1]):
        if arg == b"-c":
            script = normalize_script(args[i + 1])
            if script:
                return script

    return None


def ordered_fd_entries(fd_dir: Path) -> list[tuple[int, Path]]:
    entries: list[tuple[int, Path]] = []
    for child in fd_dir.iterdir():
        if not child.name.isdigit():
            continue
        fd_number = int(child.name)
        try:
            priority = PREFERRED_FDS.index(fd_number)
        except ValueError:
            priority = len(PREFERRED_FDS) + fd_number
        entries.append((priority, child))
    entries.sort(key=lambda item: item[0])
    return entries


def read_fd_target(fd_path: Path) -> str:
    try:
        return os.readlink(fd_path)
    except OSError:
        return "unknown"


def read_proc_fd(fd_path: Path, max_bytes: int) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK

    fd = os.open(str(fd_path), flags)
    try:
        mode = os.fstat(fd).st_mode
        if stat.S_ISREG(mode):
            try:
                os.lseek(fd, 0, os.SEEK_SET)
            except OSError:
                pass

        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            size = min(65536, remaining)
            try:
                chunk = os.read(fd, size)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                raise
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
            if len(chunk) < size and not stat.S_ISREG(mode):
                break
        return b"".join(chunks)
    finally:
        os.close(fd)


def capture_from_fds(pid: int, verbose: bool) -> CaptureResult | None:
    fd_dir = Path(f"/proc/{pid}/fd")
    if not fd_dir.is_dir():
        return None

    for _, fd_path in ordered_fd_entries(fd_dir):
        fd_number = fd_path.name
        target = read_fd_target(fd_path)
        try:
            raw = read_proc_fd(fd_path, MAX_FD_READ_BYTES)
        except OSError as exc:
            log(verbose, f"skipping /proc/{pid}/fd/{fd_number} ({target}): {exc}")
            continue

        if not raw:
            log(verbose, f"/proc/{pid}/fd/{fd_number} ({target}) is empty")
            continue

        log(verbose, f"captured {len(raw)} bytes from /proc/{pid}/fd/{fd_number} ({target})")
        script = extract_best_script(raw)
        if script:
            return CaptureResult(f"fd/{fd_number}", script)

    return None


def capture_from_proc(pid: int, verbose: bool) -> CaptureResult | None:
    try:
        raw = read_cmdline(pid)
    except OSError as exc:
        log(verbose, f"failed to read /proc/{pid}/cmdline: {exc}")
    else:
        log(verbose, f"captured {len(raw)} bytes from /proc/{pid}/cmdline")
        script = extract_script_from_cmdline(raw)
        if script:
            return CaptureResult("cmdline", script)

    return capture_from_fds(pid, verbose)
    lowered = data.lower()
    hits = 0
    for token in (b"echo", b"printf", b"export", b"if ", b"then", b"case ", b"while ", b"for "):
        if token in lowered:
            hits += 1
    return hits >= 1 and b"\n" in data


def terminate_process(proc: subprocess.Popen[bytes], verbose: bool) -> None:
    try:
        os.kill(proc.pid, signal.SIGCONT)
    except OSError:
        pass

    if proc.poll() is None:
        try:
            os.kill(proc.pid, signal.SIGTERM)
        except OSError:
            pass

    try:
        proc.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        log(verbose, f"process {proc.pid} did not exit after SIGTERM; killing")
        try:
            os.kill(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass


def run_once(executable: Path, delay: float, verbose: bool) -> CaptureResult | None:
    log(verbose, f"starting {executable} with delay {delay:.3f}s")
    proc = subprocess.Popen(
        [str(executable)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        time.sleep(delay)
        if proc.poll() is not None:
            log(verbose, f"process exited before /proc capture at {delay:.3f}s")
            return None

        try:
            os.kill(proc.pid, signal.SIGSTOP)
        except OSError:
            return None

        return capture_from_proc(proc.pid, verbose)
    finally:
        terminate_process(proc, verbose)


def decrypt_shc(path: Path, delay: float | None, verbose: bool) -> tuple[bytes, float, str]:
    if not is_linux_proc_available():
        raise DecodeError("/proc is not available on this system")

    if not path.is_file():
        raise DecodeError(f"{path} is not a file")

    delays = (delay,) if delay is not None else DEFAULT_DELAYS
    with tempfile.TemporaryDirectory(prefix="shc-decryptor-") as temp_dir:
        run_path = Path(temp_dir) / path.name
        original_bytes = path.read_bytes()
        shutil.copy2(path, run_path)
        run_path.chmod(0o700)

        for item in delays:
            # Some SHC samples remove their temporary executable while running.
            # Restore a fresh copy before each attempt so later delays still work.
            if not run_path.exists():
                run_path.write_bytes(original_bytes)
                run_path.chmod(0o700)
            capture = run_once(run_path, item, verbose)
            if capture:
                return capture.data, item, capture.source

    raise DecodeError("could not recover SHC script from /proc cmdline or file descriptors")


def output_path_for(input_path: Path, output_dir: Path | None) -> Path:
    name = input_path.name + ".dec.sh"
    if output_dir is None:
        return input_path.with_name(name)
    return output_dir / name


def write_output(path: Path, data: bytes, force: bool) -> None:
    if path.exists() and not force:
        raise DecodeError(f"output already exists: {path} (use --force to overwrite)")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.rstrip() + b"\n")
    path.chmod(0o700)


def collect_inputs(args: argparse.Namespace) -> list[Path]:
    files: list[Path] = []

    if args.recursive:
        for directory in args.recursive:
            root = Path(directory)
            if not root.is_dir():
                raise DecodeError(f"{root} is not a directory")
            files.extend(path for path in root.rglob("*") if path.is_file())

    if args.files:
        files.extend(Path(item) for item in args.files)

    if args.positional:
        files.extend(Path(item) for item in args.positional)

    seen: set[Path] = set()
    unique: list[Path] = []
    for path in files:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shc-decryptor",
        description="Decrypt SHC-packed shell scripts by capturing runtime shell code from /proc.",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=(
            "Examples:\n"
            "  shc-decryptor -f ./module\n"
            "  shc-decryptor -v -d 0.05 -f /system/bin/encrypted_script\n"
            "  shc-decryptor -r ./samples -o ./decoded\n"
            "  shc-decryptor --stdout ./module\n\n"
            "It tries /proc/<pid>/cmdline first, then /proc/<pid>/fd/*.\n"
            "Warning: SHC recovery executes the input binary. Run only files you trust."
        ),
    )
    parser.add_argument("positional", nargs="*", help="SHC executable file(s)")
    parser.add_argument("-f", "--file", dest="files", nargs="+", help="SHC executable file(s)")
    parser.add_argument("-r", "--recursive", nargs="+", help="recursively process directories")
    parser.add_argument("-o", "--output", help="directory for decoded .dec.sh files")
    parser.add_argument("-d", "--execve-delay", type=float, help="single delay before pausing the process and reading /proc")
    parser.add_argument("--stdout", action="store_true", help="print decoded script to stdout instead of writing files")
    parser.add_argument("--force", action="store_true", help="overwrite existing decoded output files")
    parser.add_argument("-v", "--verbose", action="store_true", help="print detailed capture steps")
    parser.add_argument("--version", action="version", version=f"shc-decryptor {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.execve_delay is not None and args.execve_delay < 0:
        parser.error("--execve-delay must be zero or greater")

    try:
        inputs = collect_inputs(args)
    except DecodeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not inputs:
        parser.print_usage(sys.stderr)
        print("error: input file required; use -f, -r, or positional files", file=sys.stderr)
        return 2

    output_dir = Path(args.output) if args.output else None
    if args.stdout and len(inputs) > 1:
        print("error: --stdout can only be used with one input", file=sys.stderr)
        return 2

    failures = 0
    for item in inputs:
        try:
            script, used_delay, source = decrypt_shc(item, args.execve_delay, args.verbose)
            if args.stdout:
                sys.stdout.buffer.write(script.rstrip() + b"\n")
            else:
                out = output_path_for(item, output_dir)
                write_output(out, script, args.force)
                print(f"{item} -> {out} ({source}, delay {used_delay:.3f}s)")
        except DecodeError as exc:
            failures += 1
            print(f"error: {item}: {exc}", file=sys.stderr)
        except KeyboardInterrupt:
            print("interrupted", file=sys.stderr)
            return 130

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
