#!/usr/bin/env python3
"""Create verified, bounded PostgreSQL Coordinator state snapshots."""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


class BackupError(RuntimeError):
    pass


_BACKUP_NAME = re.compile(r"^coordinator-(\d{8}T\d{6}Z)-(\d+)-([0-9a-f]{8})$")
_STAGING_NAME = re.compile(r"^\.staging-[A-Za-z0-9_-]{8}$")
_MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024


def _required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise BackupError(f"required environment variable {name} is missing")
    return value


def _backup_keep() -> int:
    raw = os.environ.get("MINI_TUNNEL_BACKUP_KEEP", "14")
    if not re.fullmatch(r"[1-9][0-9]{0,3}", raw):
        raise BackupError("MINI_TUNNEL_BACKUP_KEEP must be an integer from 1 through 1000")
    keep = int(raw)
    if keep > 1000:
        raise BackupError("MINI_TUNNEL_BACKUP_KEEP must be an integer from 1 through 1000")
    return keep


def _secure_backup_directory(path: Path) -> None:
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.lstat()
    except OSError as error:
        raise BackupError("unable to prepare backup directory") from error
    if not stat.S_ISDIR(info.st_mode) or path.is_symlink():
        raise BackupError("backup path must be a real directory, not a symlink")
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise BackupError("backup directory must be owned by the service user with mode 0700")


def _open_lock(directory: Path) -> int:
    path = directory / ".backup.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            os.close(descriptor)
            raise BackupError("backup lock must be an owner-only regular file")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise BackupError("another Coordinator backup is already running") from error
        return descriptor
    except OSError as error:
        raise BackupError("unable to lock the backup directory") from error


def _clean_stale_staging_directories(directory: Path) -> None:
    with os.scandir(directory) as entries:
        for entry in entries:
            if not _STAGING_NAME.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False):
                continue
            info = entry.stat(follow_symlinks=False)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise BackupError("a stale staging directory has unsafe ownership or permissions")
            shutil.rmtree(entry.path)


def _run_cli(binary: Path, arguments: list[str], *, label: str) -> None:
    try:
        result = subprocess.run(
            [str(binary), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=540,
            text=True,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BackupError(f"Coordinator {label} command could not complete") from error
    if result.returncode:
        # CLI output is suppressed: it may contain paths or database diagnostics.
        raise BackupError(f"Coordinator {label} command failed (exit {result.returncode})")


def _validate_snapshot(path: Path) -> None:
    try:
        info = path.lstat()
    except OSError as error:
        raise BackupError("Coordinator export did not create a readable snapshot") from error
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        raise BackupError("Coordinator export must create a regular file owned by the service user")
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise BackupError("Coordinator export must create the snapshot with mode 0600")
    if not 0 < info.st_size <= _MAX_SNAPSHOT_BYTES:
        raise BackupError("Coordinator export created an empty or oversized snapshot")


def _remove_snapshot_lock(path: Path) -> None:
    lock_path = path.with_name(f"{path.name}.lock")
    try:
        info = lock_path.lstat()
    except FileNotFoundError:
        return
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise BackupError("Coordinator snapshot lock has unsafe ownership or permissions")
    lock_path.unlink()


def _write_checksum(snapshot: Path) -> None:
    digest = hashlib.sha256()
    with snapshot.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    checksum_path = snapshot.with_name(f"{snapshot.name}.sha256")
    payload = f"{digest.hexdigest()}  {snapshot.name}\n".encode("ascii")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(checksum_path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(descriptor)
    snapshot_fd = os.open(snapshot, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(snapshot_fd)
    finally:
        os.close(snapshot_fd)


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _prune_backups(directory: Path, keep: int) -> None:
    backups: list[tuple[str, Path]] = []
    with os.scandir(directory) as entries:
        for entry in entries:
            match = _BACKUP_NAME.fullmatch(entry.name)
            if match is None or not entry.is_dir(follow_symlinks=False):
                continue
            info = entry.stat(follow_symlinks=False)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise BackupError("a managed backup directory has unsafe ownership or permissions")
            backups.append((entry.name, Path(entry.path)))
    backups.sort(reverse=True)
    for _name, path in backups[keep:]:
        shutil.rmtree(path)
    if len(backups) > keep:
        _fsync_directory(directory)


def create_backup() -> Path:
    _required_env("MINI_TUNNEL_COORDINATOR_DATABASE_URL")
    keep = _backup_keep()
    binary = Path(os.environ.get("MINI_TUNNEL_BIN", "/usr/local/bin/mini-tunnel"))
    try:
        binary_info = binary.lstat()
    except OSError as error:
        raise BackupError("configured mini-tunnel binary is unavailable") from error
    if not stat.S_ISREG(binary_info.st_mode) or not os.access(binary, os.X_OK):
        raise BackupError("configured mini-tunnel binary must be an executable regular file")

    directory = Path(
        os.environ.get("MINI_TUNNEL_BACKUP_DIR", "/var/lib/mini-tunnel/postgres-backups")
    )
    if not directory.is_absolute():
        raise BackupError("MINI_TUNNEL_BACKUP_DIR must be an absolute path")
    _secure_backup_directory(directory)
    lock_fd = _open_lock(directory)
    staging: Path | None = None
    try:
        _clean_stale_staging_directories(directory)
        staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=directory))
        os.chmod(staging, 0o700)
        snapshot = staging / "coordinator-state.json"
        _run_cli(
            binary,
            ["coordinator", "export-state-from-postgres", "--output", str(snapshot)],
            label="snapshot export",
        )
        _validate_snapshot(snapshot)
        _run_cli(
            binary,
            ["coordinator", "verify-state", "--state-file", str(snapshot)],
            label="snapshot verification",
        )
        _remove_snapshot_lock(snapshot)
        _write_checksum(snapshot)
        _fsync_directory(staging)

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        final_name = f"coordinator-{timestamp}-{os.getpid()}-{secrets.token_hex(4)}"
        final_path = directory / final_name
        os.rename(staging, final_path)
        staging = None
        _fsync_directory(directory)
        _prune_backups(directory, keep)
        print(f"Coordinator state backup created: {final_path}")
        return final_path
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
        os.close(lock_fd)


def main() -> int:
    try:
        create_backup()
    except BackupError as error:
        print(f"Coordinator backup failed: {error}", file=sys.stderr)
        return 1
    except OSError:
        print("Coordinator backup failed: filesystem operation error", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
