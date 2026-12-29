#!/usr/bin/env python3
"""Safely replace one installed macOS peer binary and roll back on failed health checks."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Sequence

from upgrade_peer import (
    UpgradeError,
    SemanticVersion,
    _compare_semver,
    _parse_semver_output,
    _source_commit,
)


@dataclass(frozen=True)
class MacUpgradeConfig:
    instance: str
    binary: Path
    binary_path: Path
    plist_path: Path
    state_dir: Path
    backup_dir: Path = Path("/usr/local/libexec/mini-tunnel/backups")
    health_timeout_seconds: float = 120.0
    poll_interval_seconds: float = 1.0
    require_root_ownership: bool = True

    @property
    def label(self) -> str:
        return f"net.ilovn.mini-tunnel.{self.instance}"


Runner = Callable[..., subprocess.CompletedProcess]
Probe = Callable[[str], bool]


def _run(command: Sequence[str], *, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(command), check=False, capture_output=True, text=True, timeout=timeout)


def _checked(runner: Runner, command: Sequence[str], *, timeout: float = 15.0) -> subprocess.CompletedProcess:
    result = runner(command, timeout=timeout)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise UpgradeError(f"command failed ({result.returncode}): {command[0]} {detail}")
    return result


def _http_probe(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            return response.status == 200
    except Exception:
        return False


def _copy_exclusive(source: Path, destination: Path, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(destination, flags, mode)
    try:
        with os.fdopen(descriptor, "wb") as output, source.open("rb") as input_file:
            shutil.copyfileobj(input_file, output)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    os.chmod(destination, mode)


def _safe_path(path: Path, *, label: str, require_root: bool, directory: bool = False) -> os.stat_result:
    if path.is_symlink():
        raise UpgradeError(f"{label} must not be a symlink")
    try:
        metadata = os.stat(path, follow_symlinks=False)
    except OSError as error:
        raise UpgradeError(f"{label} is missing or unreadable") from error
    if directory and not path.is_dir():
        raise UpgradeError(f"{label} must be a directory")
    if not directory and not path.is_file():
        raise UpgradeError(f"{label} must be a regular file")
    if require_root and metadata.st_uid != 0:
        raise UpgradeError(f"{label} must be owned by root")
    if metadata.st_mode & 0o022:
        raise UpgradeError(f"{label} must not be group/world writable")
    return metadata


def _service_metadata(config: MacUpgradeConfig) -> tuple[str, os.stat_result]:
    _safe_path(config.binary, label="candidate binary", require_root=False)
    if not os.access(config.binary, os.X_OK):
        raise UpgradeError("candidate binary must be executable")
    target_stat = _safe_path(config.binary_path, label="installed peer binary", require_root=config.require_root_ownership)
    parent_stat = _safe_path(config.binary_path.parent, label="installed binary directory", require_root=config.require_root_ownership, directory=True)
    if parent_stat.st_mode & 0o022:
        raise UpgradeError("installed binary directory must not be group/world writable")
    _safe_path(config.state_dir, label="peer state directory", require_root=config.require_root_ownership, directory=True)
    marker = config.state_dir / "install.json"
    identity = config.state_dir / "device.key"
    _safe_path(marker, label="peer install marker", require_root=config.require_root_ownership)
    _safe_path(identity, label="peer identity key", require_root=config.require_root_ownership)
    _safe_path(config.plist_path.parent, label="LaunchDaemon directory", require_root=config.require_root_ownership, directory=True)
    _safe_path(config.plist_path, label="LaunchDaemon plist", require_root=config.require_root_ownership)
    try:
        with config.plist_path.open("rb") as plist_file:
            document = plistlib.load(plist_file)
        with marker.open(encoding="utf-8") as marker_file:
            marker_value = json.load(marker_file)
    except (OSError, ValueError, plistlib.InvalidFileException) as error:
        raise UpgradeError("installed LaunchDaemon or peer marker is invalid") from error
    if not isinstance(document, dict) or not isinstance(marker_value, dict):
        raise UpgradeError("installed LaunchDaemon or peer marker is invalid")
    arguments = document.get("ProgramArguments")
    environment = document.get("EnvironmentVariables")
    network_id = marker_value.get("network_id")
    coordinator_url = marker_value.get("coordinator_url")
    if (
        document.get("Label") != config.label
        or not isinstance(arguments, list)
        or not arguments
        or arguments[0] != str(config.binary_path)
        or not all(command in arguments for command in ("peer", "tunnel", "mesh"))
        or "--network-id" not in arguments
        or arguments[arguments.index("--network-id") + 1 : arguments.index("--network-id") + 2] != [network_id]
        or not isinstance(environment, dict)
        or environment.get("MINI_TUNNEL_STATE_DIR") != str(config.state_dir)
        or not isinstance(network_id, str)
        or not re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            network_id,
        )
        or coordinator_url != environment.get("MINI_TUNNEL_COORDINATOR_URL")
        or not isinstance(coordinator_url, str)
    ):
        raise UpgradeError("installed LaunchDaemon does not match this peer instance")
    status_listen = environment.get("MINI_TUNNEL_STATUS_LISTEN", "127.0.0.1:42003")
    if not isinstance(status_listen, str) or not re.fullmatch(r"(?:127\.0\.0\.1|\[::1\]):[0-9]{1,5}", status_listen):
        raise UpgradeError("peer status listener must use loopback")
    port = int(status_listen.rsplit(":", 1)[1])
    if not 1 <= port <= 65535:
        raise UpgradeError("peer status listener port is invalid")
    return f"http://{status_listen}/status", target_stat


def _version(binary: Path, runner: Runner, *, label: str) -> SemanticVersion:
    result = _checked(runner, [str(binary), "--version"], timeout=5.0)
    try:
        return _parse_semver_output(result.stdout)
    except UpgradeError as error:
        raise UpgradeError(f"{label} binary returned invalid version output") from error


def _preflight(config: MacUpgradeConfig, runner: Runner) -> tuple[str, SemanticVersion, SemanticVersion, bool]:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", config.instance):
        raise UpgradeError("invalid instance name")
    if not 0 < config.health_timeout_seconds <= 300 or config.poll_interval_seconds <= 0:
        raise UpgradeError("health timeout must be between 0 and 300 seconds")
    status_url, _ = _service_metadata(config)
    if config.binary.resolve(strict=True) == config.binary_path.resolve(strict=True):
        raise UpgradeError("candidate binary is already the installed target")
    _checked(runner, ["launchctl", "print", f"system/{config.label}"])
    _checked(runner, [str(config.binary), "--help"], timeout=5.0)
    candidate = _version(config.binary, runner, label="candidate")
    installed = _version(config.binary_path, runner, label="installed")
    order = _compare_semver(candidate, installed)
    if order < 0:
        raise UpgradeError(f"refusing downgrade from {installed.value} to {candidate.value}")
    already_current = False
    if order == 0:
        candidate_commit = _source_commit(candidate)
        installed_commit = _source_commit(installed)
        if candidate_commit and installed_commit and candidate_commit != installed_commit:
            raise UpgradeError("refusing equal SemVer upgrade from a different source commit")
        if candidate_commit and candidate_commit == installed_commit:
            already_current = True
        elif not candidate_commit and not installed_commit:
            already_current = config.binary.read_bytes() == config.binary_path.read_bytes()
            if not already_current:
                raise UpgradeError("cannot establish source revision for equal SemVer versions; no changes made")
        elif candidate.value == installed.value:
            already_current = True
        if not candidate_commit or not installed_commit:
            if not already_current:
                raise UpgradeError("cannot establish source revision for equal SemVer versions; no changes made")
    return status_url, candidate, installed, already_current


def upgrade(
    config: MacUpgradeConfig,
    runner: Runner = _run,
    probe: Probe = _http_probe,
    sleep: Callable[[float], None] = time.sleep,
    on_versions: Callable[[SemanticVersion, SemanticVersion], None] | None = None,
) -> Path | None:
    status_url, candidate_version, installed_version, already_current = _preflight(config, runner)
    if on_versions is not None:
        on_versions(installed_version, candidate_version)
    if already_current:
        return None
    lock_path = config.state_dir / ".upgrade.lock"
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    backup_path: Path | None = None
    booted_out = False
    replaced = False
    try:
        lock_metadata = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_metadata.st_mode):
            raise UpgradeError("upgrade lock must be a regular file")
        if (config.require_root_ownership and lock_metadata.st_uid != 0) or lock_metadata.st_mode & 0o077:
            raise UpgradeError("upgrade lock must be root-owned and mode 0600")
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if config.backup_dir.is_symlink():
            raise UpgradeError("upgrade backup directory must not be a symlink")
        config.backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backup_metadata = os.stat(config.backup_dir, follow_symlinks=False)
        if (config.require_root_ownership and backup_metadata.st_uid != 0) or backup_metadata.st_mode & 0o077:
            raise UpgradeError("upgrade backup directory must be root-owned and mode 0700")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_version = re.sub(r"[^A-Za-z0-9.+-]", "_", candidate_version.value)
        backup_path = config.backup_dir / f"{config.instance}-{safe_version}-{stamp}-{os.getpid()}.mini-tunnel"
        _copy_exclusive(config.binary_path, backup_path, 0o700)
        _checked(runner, ["launchctl", "bootout", f"system/{config.label}"])
        booted_out = True
        descriptor, staging_name = tempfile.mkstemp(prefix=".mini-tunnel-upgrade.", dir=config.binary_path.parent)
        staging = Path(staging_name)
        try:
            with os.fdopen(descriptor, "wb") as staging_file, config.binary.open("rb") as source:
                shutil.copyfileobj(source, staging_file)
                staging_file.flush()
                os.fsync(staging_file.fileno())
            os.chmod(staging, 0o755)
            if config.require_root_ownership:
                os.chown(staging, 0, 0)
            os.replace(staging, config.binary_path)
        finally:
            staging.unlink(missing_ok=True)
        replaced = True
        _checked(runner, ["launchctl", "bootstrap", "system", str(config.plist_path)])
        booted_out = False
        deadline = time.monotonic() + config.health_timeout_seconds
        while time.monotonic() < deadline:
            if probe(status_url):
                return backup_path
            sleep(config.poll_interval_seconds)
        raise UpgradeError("upgraded peer did not pass its status health check")
    except BaseException:
        if replaced and backup_path is not None:
            try:
                runner(["launchctl", "bootout", f"system/{config.label}"], timeout=15.0)
                descriptor, rollback_name = tempfile.mkstemp(prefix=f".{config.binary_path.name}.rollback.", dir=config.binary_path.parent)
                os.close(descriptor)
                rollback_tmp = Path(rollback_name)
                shutil.copyfile(backup_path, rollback_tmp)
                os.chmod(rollback_tmp, 0o755)
                if config.require_root_ownership:
                    os.chown(rollback_tmp, 0, 0)
                os.replace(rollback_tmp, config.binary_path)
                _checked(runner, ["launchctl", "bootstrap", "system", str(config.plist_path)], timeout=15.0)
            except Exception as rollback_error:
                raise UpgradeError(f"upgrade failed and automatic rollback needs attention; backup: {backup_path}") from rollback_error
        elif booted_out:
            try:
                _checked(runner, ["launchctl", "bootstrap", "system", str(config.plist_path)], timeout=15.0)
            except Exception as rollback_error:
                raise UpgradeError("upgrade stopped the service but could not reload the existing binary") from rollback_error
        raise
    finally:
        os.close(lock_fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--instance", required=True)
    args = parser.parse_args()
    if sys.platform != "darwin":
        raise SystemExit("macOS peer upgrades require macOS")
    if os.geteuid() != 0:
        raise SystemExit("run as root (for example, sudo python3 deploy/upgrade_peer_macos.py ...)")
    config = MacUpgradeConfig(
        instance=args.instance,
        binary=args.binary,
        binary_path=Path(f"/usr/local/libexec/mini-tunnel/{args.instance}/mini-tunnel"),
        plist_path=Path(f"/Library/LaunchDaemons/net.ilovn.mini-tunnel.{args.instance}.plist"),
        state_dir=Path(f"/var/db/mini-tunnel/{args.instance}"),
    )
    def report_versions(installed: SemanticVersion, candidate: SemanticVersion) -> None:
        print(f"Peer {args.instance} version: {installed.value} -> {candidate.value}")

    try:
        backup = upgrade(config, on_versions=report_versions)
    except (UpgradeError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if backup is None:
        print(f"Peer {args.instance} is already running the selected build; no changes made")
    else:
        print(f"Peer {args.instance} upgraded and healthy; previous binary backup: {backup}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
