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
import shutil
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
    if (not stat.S_ISDIR(meta.st_mode)
            or stat.S_IMODE(meta.st_mode) & 0o077):
        raise Refusal("log directory identity or private mode invalid")
    protected = output.parent != runner
    if protected:
        # Root-only evidence spool. The real public uploader is unprivileged;
        # an independently privileged *new inode* must be ciphertext-only and
        # immutable to same-UID native children before the upload path is shown.
        root = Path("/var/tmp")
        if (os.geteuid() != 0 or output.parent.parent != root
                or output.name != "native.cms"
                or not re.fullmatch(r"las-native-evidence-[a-zA-Z0-9_]+", output.parent.name)):
            raise Refusal("protected owner spool is not authorized")
        anchor = os.lstat(root)
        spool = os.lstat(output.parent)
        if (not stat.S_ISDIR(anchor.st_mode) or anchor.st_uid != 0
                or not (anchor.st_mode & stat.S_ISVTX)
                or not stat.S_ISDIR(spool.st_mode) or spool.st_uid != 0
                or stat.S_IMODE(spool.st_mode) != 0o700):
            raise Refusal("protected spool ancestry/ownership invalid")
    if (output.suffix != ".cms" or output.exists() or output.is_symlink()
            or not protected and output.parent != runner):
        raise Refusal("output is not fresh trusted ciphertext destination")
    # Source runner is unprivileged even when the protected encryption
    # helper is root-owned. Do not require the input logs to be root-owned:
    # instead bind each log to the preflight log-directory owner via fd.
    source_owner = os.lstat(runner).st_uid if protected else os.geteuid()
    if meta.st_uid != source_owner:
        raise Refusal("runner log owner changed")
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
                if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != expected_directory[2]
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
        cert = _temp_file(output.parent)
        temps.append(cert)
        cert.write_text(recipient, encoding="ascii")
        der = _execute(["openssl", "x509", "-in", str(cert), "-outform", "DER"])
        if hashlib.sha256(der).hexdigest() != recipient_sha256:
            raise Refusal("recipient certificate is not pinned")
        _execute(["openssl", "x509", "-in", str(cert), "-noout", "-checkend", "21600"])
        _execute(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"])

        records = _open_logs(logs, validated_log_directory)
        archive = _temp_file(output.parent)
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
        cipher = _temp_file(output.parent)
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


def pack_encrypt_protected(logs: Path, runner: Path, proof: str,
                           recipient: str, recipient_sha256: str) -> tuple[Path, str]:
    """Seal original logs inside a fresh root-owned sticky-parent spool.

    Public native checkout and test code MUST NOT share this spool's UID or
    its owner-created inode. The public upload worker can only read ciphertext.
    Root-compromised host processes remain outside this assurance claim.
    """
    if os.geteuid() != 0:
        raise Refusal("protected native evidence requires separate privileged owner")
    spool = Path(tempfile.mkdtemp(prefix="las-native-evidence-", dir="/var/tmp"))
    output = spool / "native.cms"
    try:
        digest = pack_encrypt(logs, runner, output, proof, recipient, recipient_sha256)
        fd = os.open(output, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1):
                raise Refusal("protected ciphertext inode not owned by operator")
            os.fchmod(fd, 0o444)
            os.fsync(fd)
        finally:
            os.close(fd)
        # The enclosing /var/tmp sticky parent is root-owned, as validated by
        # _check_inputs. The unprivileged runner may read the file but cannot
        # rename this root-owned directory or replace the root-owned inode.
        # Upload-artifact enumerates the exact pathname through a glob.
        # Root-owned 0755 permits traversal/listing, not runner UID writes.
        os.chmod(spool, 0o755)
        directory_fd = os.open(spool, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        if hashlib.sha256(output.read_bytes()).hexdigest() != digest:
            raise Refusal("protected ciphertext changed before publication")
        return output, digest
    except BaseException:
        # Spool is a fresh root-owned directory below a root-owned sticky
        # parent; it cannot be pathname-rebound by the unprivileged runner.
        shutil.rmtree(spool)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--logs-dir", type=Path, required=True)
    parser.add_argument("--runner-temp", type=Path, required=True)
    parser.add_argument("--source-proof", required=True)
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument("--output", type=Path)
    destination.add_argument("--protected-spool", action="store_true")
    args = parser.parse_args()
    protected_path = None
    try:
        if args.protected_spool:
            protected_path, digest = pack_encrypt_protected(
                args.logs_dir, args.runner_temp, args.source_proof,
                os.environ.get("LAS_NATIVE_RECIPIENT_PEM", ""),
                os.environ.get("LAS_NATIVE_RECIPIENT_SHA256", ""))
        else:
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
    if protected_path is not None:
        print("LAS_NATIVE_ENCRYPTED_DIAGNOSTIC_PATH=" + str(protected_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
