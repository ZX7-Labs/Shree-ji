#!/usr/bin/env python3
"""Encrypt exact private native stdout/stderr before ephemeral runner cleanup.

Only ciphertext leaves the trusted runner. This script never prints raw
error text, private paths, source identifiers, failed test names, or log lines.
A usable recipient is mandatory; missing/mismatched custody refuses upload.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

# Names owned by the existing, source-bound routine native workflow only.
ALLOWED = frozenset(
    ["CHECK.log", "INTEGRATION.log", "CLIPPY.log", "LINUX.log",
     "LINUX_CENSUS.log", "FORMAT.log"]
    + [f"{prefix}_{variant}.log" for prefix in ("TEST", "CENSUS")
       for variant in ("default", "linux", "root-ffi", "all", "release-default", "release-all")]
)
MAX_FILE = 32 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024


class Refusal(Exception):
    """Fail closed without exposing source-derived details."""


def _execute(command: list[str], *, input_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(command, input=input_bytes, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=False)
    if proc.returncode:
        raise Refusal("public-independent evidence preflight failed")
    return proc.stdout


def _temp_file(directory: Path) -> Path:
    descriptor, name = tempfile.mkstemp(prefix=".native-evidence-", dir=directory)
    os.close(descriptor)
    return Path(name)


def _check_inputs(logs: Path, runner: Path, output: Path, proof: str) -> tuple[int, int, int, int]:
    if not re.fullmatch(r"[0-9a-f]{64}", proof):
        raise Refusal("invalid source proof")
    if not runner.is_dir() or not stat.S_ISDIR(os.lstat(runner).st_mode):
        raise Refusal("invalid runner temp")
    if (logs.parent != runner or
            not re.fullmatch(r"las-native\.[A-Za-z0-9]+", logs.name)):
        raise Refusal("outside source-owned log directory")
    meta = os.lstat(logs)
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid()
            or stat.S_IMODE(meta.st_mode) & 0o077):
        raise Refusal("log directory identity or private mode invalid")
    if output.parent != runner or output.suffix != ".cms" or output.exists() or output.is_symlink():
        raise Refusal("output is not fresh trusted ciphertext destination")
    # Preserve the exact preflight directory identity for the later held-fd
    # read. O_NOFOLLOW alone does not reject a replaced *real* directory.
    return (meta.st_dev, meta.st_ino, meta.st_uid, stat.S_IMODE(meta.st_mode))


def _open_logs(logs: Path, expected_directory: tuple[int, int, int, int]) -> list[tuple[str, bytes]]:
    directory_fd = os.open(logs, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    records: list[tuple[str, bytes]] = []
    used = 0
    try:
        opened = os.fstat(directory_fd)
        if (not stat.S_ISDIR(opened.st_mode)
                or (opened.st_dev, opened.st_ino, opened.st_uid,
                    stat.S_IMODE(opened.st_mode)) != expected_directory):
            raise Refusal("native log directory rebound after private preflight")
        for name in sorted(ALLOWED):
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                             dir_fd=directory_fd)
            except FileNotFoundError:
                continue
            try:
                meta = os.fstat(fd)
                if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                        or meta.st_nlink != 1 or meta.st_size > MAX_FILE
                        or used + meta.st_size > MAX_TOTAL):
                    raise Refusal("log identity, owner, size or link contract invalid")
                # Read through held fd; validate read bytes do not exceed the bound.
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    body = stream.read(MAX_FILE + 1)
                if len(body) > MAX_FILE or len(body) != meta.st_size:
                    raise Refusal("log exceeded bound or changed during capture")
                updated = os.fstat(fd)
                if ((updated.st_dev, updated.st_ino, updated.st_size,
                     updated.st_mtime_ns, updated.st_ctime_ns)
                        != (meta.st_dev, meta.st_ino, meta.st_size,
                            meta.st_mtime_ns, meta.st_ctime_ns)):
                    raise Refusal("log was changed during capture")
                used += len(body)
                records.append((name, body))
            finally:
                os.close(fd)
    finally:
        os.close(directory_fd)
    if not records:
        raise Refusal("no original phase logs to encrypt")
    return records


def _add_bytes(tar: tarfile.TarFile, name: str, body: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(body)
    info.mtime = 0
    info.mode = 0o600
    info.uid = 0
    info.gid = 0
    tar.addfile(info, io.BytesIO(body))


def pack_encrypt(logs: Path, runner: Path, output: Path, proof: str,
                 recipient: str, recipient_sha256: str) -> str:
    validated_log_directory = _check_inputs(logs, runner, output, proof)
    if not recipient or not re.fullmatch(r"[0-9a-f]{64}", recipient_sha256):
        raise Refusal("approved evidence recipient unavailable")
    temps: list[Path] = []
    try:
        cert = _temp_file(runner)
        temps.append(cert)
        cert.write_text(recipient, encoding="ascii")
        der = _execute(["openssl", "x509", "-in", str(cert), "-outform", "DER"])
        if hashlib.sha256(der).hexdigest() != recipient_sha256:
            raise Refusal("recipient certificate is not pinned")
        _execute(["openssl", "x509", "-in", str(cert), "-noout", "-checkend", "21600"])
        _execute(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"])

        records = _open_logs(logs, validated_log_directory)
        archive = _temp_file(runner)
        temps.append(archive)
        receipt = {
            "schema": "las-private-native-failure-evidence-v1",
            "source_proof": proof,
            "sha256": {name: hashlib.sha256(body).hexdigest() for name, body in records},
            "bytes": {name: len(body) for name, body in records},
        }
        body = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
        with tarfile.open(archive, "w:gz", compresslevel=6) as bundle:
            _add_bytes(bundle, "receipt.json", body)
            for name, data in records:
                _add_bytes(bundle, name, data)
        cipher = _temp_file(runner)
        temps.append(cipher)
        _execute(["openssl", "cms", "-encrypt", "-binary", "-aes-256-gcm",
                  "-outform", "DER", "-in", str(archive), "-out", str(cipher), str(cert)])
        if cipher.stat().st_size < 100:
            raise Refusal("encrypted evidence missing")
        # Atomic no-replace: do not overwrite another ciphertext on collision.
        os.link(cipher, output, follow_symlinks=False)
        return hashlib.sha256(output.read_bytes()).hexdigest()
    finally:
        for p in temps:
            try:
                p.unlink()
            except FileNotFoundError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--logs-dir", type=Path, required=True)
    parser.add_argument("--runner-temp", type=Path, required=True)
    parser.add_argument("--source-proof", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        digest = pack_encrypt(args.logs_dir, args.runner_temp, args.output,
                              args.source_proof,
                              os.environ.get("LAS_NATIVE_RECIPIENT_PEM", ""),
                              os.environ.get("LAS_NATIVE_RECIPIENT_SHA256", ""))
    except Exception:
        # Raw private paths/messages must NEVER escape through Python tracebacks.
        print("LAS_NATIVE_ENCRYPTED_DIAGNOSTIC=REFUSED", file=sys.stderr)
        return 2
    print("LAS_NATIVE_ENCRYPTED_DIAGNOSTIC=READY")
    print("LAS_NATIVE_ENCRYPTED_DIAGNOSTIC_SHA256=" + digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
