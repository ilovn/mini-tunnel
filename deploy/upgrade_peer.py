#!/usr/bin/env python3
"""Safely upgrade one or all active systemd peers and roll back on failed health checks."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import pwd
import re
import shutil
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Sequence


class UpgradeError(RuntimeError):
    pass


class UpgradeInterrupted(UpgradeError):
    pass


@dataclass(frozen=True)
class UpgradeConfig:
    instance: str
    binary: Path
    binary_path: Path = Path("/usr/local/bin/mini-tunnel")
    config_dir: Path = Path("/etc/mini-tunnel")
    backup_dir: Path = Path("/usr/local/lib/mini-tunnel/backups")
    staging_dir: Path = Path("/usr/local/lib/mini-tunnel/upgrade-staging")
    lock_dir: Path = Path("/run/mini-tunnel")
    health_timeout_seconds: float = 120.0
    poll_interval_seconds: float = 1.0
    require_root_ownership: bool = True

    pm2_command: tuple[str, ...] = ()
    pm2_user: str = "mini-tunnel"

    def restart_command(self) -> list[str]:
        if self.pm2_command:
            return [*self.pm2_command, "restart", f"mini-tunnel-peer-{self.instance}"]
        return ["systemctl", "restart", self.service]

    @property
    def service(self) -> str:
        return f"mini-tunnel-peer@{self.instance}.service"

    @property
    def service_config(self) -> Path:
        prefix = "peer-pm2" if self.pm2_command else "peer"
        return self.config_dir / f"{prefix}-{self.instance}.env"


Runner = Callable[..., subprocess.CompletedProcess]


@dataclass(frozen=True)
class SemanticVersion:
    major: str
    minor: str
    patch: str
    prerelease: tuple[str, ...] | None
    build: tuple[str, ...] | None
    value: str


_SEMVER_OUTPUT = re.compile(
    r"^mini-tunnel (?P<version>"
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r")$"
)


def _parse_semver_output(output: str) -> SemanticVersion:
    match = _SEMVER_OUTPUT.fullmatch(output.strip())
    if match is None:
        raise UpgradeError("binary returned an invalid mini-tunnel SemVer version")
    value = match.group("version")
    version_without_build, build_separator, build_text = value.partition("+")
    core, separator, prerelease_text = version_without_build.partition("-")
    major, minor, patch = core.split(".")
    prerelease = tuple(prerelease_text.split(".")) if separator else None
    build = tuple(build_text.split(".")) if build_separator else None
    if prerelease and any(
        identifier.isdigit() and len(identifier) > 1 and identifier.startswith("0")
        for identifier in prerelease
    ):
        raise UpgradeError("binary returned an invalid mini-tunnel SemVer version")
    return SemanticVersion(major, minor, patch, prerelease, build, value)


def _compare_semver(candidate: SemanticVersion, installed: SemanticVersion) -> int:
    candidate_core = (candidate.major, candidate.minor, candidate.patch)
    installed_core = (installed.major, installed.minor, installed.patch)
    for candidate_component, installed_component in zip(candidate_core, installed_core):
        comparison = _compare_numeric_identifier(candidate_component, installed_component)
        if comparison:
            return comparison
    if candidate.prerelease is None:
        return 0 if installed.prerelease is None else 1
    if installed.prerelease is None:
        return -1
    for candidate_id, installed_id in zip(candidate.prerelease, installed.prerelease):
        candidate_numeric = candidate_id.isdigit()
        installed_numeric = installed_id.isdigit()
        if candidate_numeric and installed_numeric:
            comparison = _compare_numeric_identifier(candidate_id, installed_id)
            if comparison:
                return comparison
        elif candidate_numeric != installed_numeric:
            return -1 if candidate_numeric else 1
        elif candidate_id != installed_id:
            return (candidate_id > installed_id) - (candidate_id < installed_id)
    return (len(candidate.prerelease) > len(installed.prerelease)) - (
        len(candidate.prerelease) < len(installed.prerelease)
    )


def _compare_numeric_identifier(left: str, right: str) -> int:
    if len(left) != len(right):
        return (len(left) > len(right)) - (len(left) < len(right))
    return (left > right) - (left < right)


def _source_commit(version: SemanticVersion) -> str | None:
    if version.build is None:
        return None
    for index, identifier in enumerate(version.build[:-1]):
        if identifier == "commit" and re.fullmatch(
            r"(?:[0-9a-f]{40}|[0-9a-f]{64})", version.build[index + 1]
        ):
            return version.build[index + 1]
    return None


def _read_binary_version(path: Path, runner: Runner, *, label: str, user: str) -> SemanticVersion:
    result = _checked(
        runner,
        ["runuser", "-u", user, "--", str(path), "--version"],
        timeout=5.0,
    )
    try:
        return _parse_semver_output(result.stdout)
    except UpgradeError as error:
        raise UpgradeError(f"{label} binary returned invalid version output") from error


def _run(command: Sequence[str], *, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(command),
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _checked(
    runner: Runner, command: Sequence[str], *, timeout: float = 15.0
) -> subprocess.CompletedProcess[str]:
    result = runner(command, timeout=timeout)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise UpgradeError(f"command failed ({result.returncode}): {command[0]} {detail}")
    return result


def _read_status_url(path: Path) -> str:
    value: str | None = None
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"\s*MINI_TUNNEL_STATUS_LISTEN=([^\s#]+)\s*", raw_line)
        if match:
            value = match.group(1).strip("\"'")
    if value is None:
        value = "127.0.0.1:42003"
    match = re.fullmatch(r"(?:127\.0\.0\.1|\[::1\]):([0-9]{1,5})", value)
    if match and 1 <= int(match.group(1)) <= 65535:
        return f"http://{value}"
    raise UpgradeError("peer status listener must be a loopback host and port")


def _pm2_config(config: UpgradeConfig) -> UpgradeConfig:
    _validate_instance(config.instance)
    path = config.config_dir / f"peer-pm2-{config.instance}.env"
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
        raise UpgradeError("PM2 configuration must be a root-owned regular file")
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        if key in {"PM2_USER", "PM2_BIN", "PM2_PATH"}:
            parts = shlex.split(value)
            if len(parts) != 1:
                raise UpgradeError(f"invalid PM2 setting: {key}")
            values[key] = parts[0]
    try:
        user = values["PM2_USER"]
        home = pwd.getpwnam(user).pw_dir
        binary = values["PM2_BIN"]
        search_path = values["PM2_PATH"]
    except KeyError as error:
        raise UpgradeError(f"missing PM2 account or setting: {error}") from error
    if not Path(binary).is_absolute():
        raise UpgradeError("PM2 CLI path must be absolute")
    command = (
        "runuser", "-u", user, "--", "env", "-i", f"HOME={home}",
        f"USER={user}", f"LOGNAME={user}", f"PATH={search_path}",
        f"PM2_HOME={home}/.pm2", binary,
    )
    return replace(config, pm2_command=command, pm2_user=user,
                   binary_path=Path("/opt/mini-tunnel/pm2") / config.instance / "mini-tunnel")


def _active(config: UpgradeConfig, runner: Runner) -> bool:
    if not config.pm2_command:
        return runner(["systemctl", "is-active", "--quiet", config.service], timeout=5.0).returncode == 0
    result = runner(
        [*config.pm2_command, "pid", f"mini-tunnel-peer-{config.instance}"], timeout=5.0
    )
    pid = result.stdout.strip()
    if result.returncode or not re.fullmatch(r"[1-9][0-9]*", pid):
        return False
    try:
        return os.path.samestat(Path(f"/proc/{pid}/exe").stat(), config.binary_path.stat())
    except OSError:
        return False


def _preflight(config: UpgradeConfig, runner: Runner) -> tuple[str, os.stat_result]:
    _validate_instance(config.instance)
    if not 0 < config.health_timeout_seconds <= 300 or config.poll_interval_seconds <= 0:
        raise UpgradeError("health timeout must be between 0 and 300 seconds")
    source = config.binary
    if source.is_symlink() or not source.is_file() or not os.access(source, os.X_OK):
        raise UpgradeError("candidate binary must be an executable regular file, not a symlink")
    target = config.binary_path
    if target.is_symlink() or not target.is_file():
        raise UpgradeError("installed peer binary must be an existing regular file, not a symlink")
    if source.resolve(strict=True) == target.resolve(strict=True):
        raise UpgradeError("candidate binary is already the installed target")
    parent_stat = os.stat(target.parent, follow_symlinks=False)
    if (config.require_root_ownership and parent_stat.st_uid != 0) or parent_stat.st_mode & 0o022:
        raise UpgradeError("installed peer binary directory must be root-owned and not group/world-writable")
    target_stat = os.stat(target, follow_symlinks=False)
    if (config.require_root_ownership and target_stat.st_uid != 0) or target_stat.st_mode & 0o022:
        raise UpgradeError("installed peer binary must be root-owned and not group/world-writable")
    service_config = config.service_config
    if service_config.is_symlink() or not service_config.is_file():
        raise UpgradeError(f"peer instance is not installed: missing {service_config}")
    config_dir_stat = os.stat(config.config_dir, follow_symlinks=False)
    if (config.require_root_ownership and config_dir_stat.st_uid != 0) or config_dir_stat.st_mode & 0o022:
        raise UpgradeError("peer config directory must be root-owned and not group/world-writable")
    config_stat = os.stat(service_config, follow_symlinks=False)
    if (config.require_root_ownership and config_stat.st_uid != 0) or config_stat.st_mode & 0o022:
        raise UpgradeError("peer instance config must be root-owned and not group/world-writable")
    _read_status_url(service_config)
    if config.pm2_command:
        if not _active(config, runner):
            raise UpgradeError("PM2 peer is not running the installed binary")
    else:
        _checked(runner, ["systemctl", "is-active", "--quiet", config.service])
    _checked(runner, ["runuser", "-u", config.pm2_user, "--", str(source), "--help"])
    candidate_version = _read_binary_version(source, runner, label="candidate", user=config.pm2_user)
    installed_version = _read_binary_version(target, runner, label="installed", user=config.pm2_user)
    version_order = _compare_semver(candidate_version, installed_version)
    if version_order < 0:
        raise UpgradeError(
            f"refusing downgrade from {installed_version.value} to {candidate_version.value}"
        )
    if version_order == 0:
        candidate_commit = _source_commit(candidate_version)
        installed_commit = _source_commit(installed_version)
        if candidate_commit is None or installed_commit is None:
            raise UpgradeError(
                "cannot establish source revision for equal SemVer versions; "
                "install a newer SemVer version or use explicit manual recovery"
            )
        if candidate_commit != installed_commit:
            raise UpgradeError(
                "refusing equal SemVer upgrade from a different source commit "
                f"({installed_commit} to {candidate_commit}); bump the package SemVer"
            )
    return _read_status_url(service_config), target_stat


def _validate_instance(instance: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", instance):
        raise UpgradeError("invalid instance name")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_fsynced(source: Path, destination: Path, mode: int, uid: int, gid: int) -> None:
    with source.open("rb") as input_file, destination.open("xb") as output_file:
        shutil.copyfileobj(input_file, output_file)
        output_file.flush()
        os.fsync(output_file.fileno())
    os.chmod(destination, stat.S_IMODE(mode))
    os.chown(destination, uid, gid)


def _atomic_install(source: Path, target: Path, original: os.stat_result, *,
                    capability_runner: Runner | None = None) -> None:
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{target.name}.upgrade-", dir=target.parent)
    os.close(descriptor)
    temporary = Path(temporary_name)
    temporary.unlink()
    try:
        _copy_fsynced(source, temporary, original.st_mode, original.st_uid, original.st_gid)
        if capability_runner is not None:
            _checked(capability_runner, ["setcap", "cap_net_admin+ep", str(temporary)])
        os.replace(temporary, target)
        directory_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def _wait_healthy(
    config: UpgradeConfig,
    status_url: str,
    runner: Runner,
    *,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    deadline = monotonic() + config.health_timeout_seconds
    last_error = "service has not become healthy"
    while monotonic() < deadline:
        if _active(config, runner):
            try:
                result = _checked(
                    runner,
                    [
                        "runuser",
                        "-u",
                        config.pm2_user,
                        "--",
                        str(config.binary_path),
                        "peer",
                        "status",
                        "--url",
                        status_url,
                    ],
                    timeout=4.0,
                )
                status = json.loads(result.stdout)
                if isinstance(status, list) and all(isinstance(peer, dict) for peer in status):
                    return
                last_error = "peer status endpoint returned an unexpected JSON shape"
            except (UpgradeError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
                last_error = str(error)
        sleep(config.poll_interval_seconds)
    raise UpgradeError(f"peer service health check timed out: {last_error}")


def _backup_current(config: UpgradeConfig, original: os.stat_result) -> tuple[Path, Path]:
    backup_dir = config.backup_dir / config.instance
    if backup_dir.is_symlink():
        raise UpgradeError(f"refusing symlink backup directory: {backup_dir}")
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup_stat = os.stat(backup_dir, follow_symlinks=False)
    if (config.require_root_ownership and backup_stat.st_uid != 0) or backup_stat.st_mode & 0o077:
        raise UpgradeError(f"backup directory must be root-owned and private: {backup_dir}")
    os.chmod(backup_dir, 0o700)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    backup = backup_dir / f"mini-tunnel-{timestamp}-{_sha256(config.binary_path)[:12]}"
    _copy_fsynced(config.binary_path, backup, original.st_mode, original.st_uid, original.st_gid)
    candidate_backup = backup_dir / f"candidate-{timestamp}-{_sha256(config.binary)[:12]}"
    _copy_fsynced(config.binary, candidate_backup, original.st_mode, original.st_uid, original.st_gid)
    directory_fd = os.open(backup_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return backup, candidate_backup


def _stage_candidate(config: UpgradeConfig) -> Path:
    source = config.binary
    if source.is_symlink() or not source.is_file() or not os.access(source, os.X_OK):
        raise UpgradeError("candidate binary must be an executable regular file, not a symlink")
    if config.staging_dir.is_symlink():
        raise UpgradeError("candidate staging directory must not be a symlink")
    config.staging_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    staging_stat = os.stat(config.staging_dir, follow_symlinks=False)
    if (config.require_root_ownership and staging_stat.st_uid != 0) or staging_stat.st_mode & 0o022:
        raise UpgradeError("candidate staging directory must be root-owned and not group/world-writable")
    os.chmod(config.staging_dir, 0o755)
    source_fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    source_stat = os.fstat(source_fd)
    if not stat.S_ISREG(source_stat.st_mode) or not source_stat.st_mode & 0o111:
        os.close(source_fd)
        raise UpgradeError("candidate binary changed or is not an executable regular file")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".mini-tunnel-{config.instance}-", dir=config.staging_dir
    )
    candidate = Path(temporary_name)
    try:
        with os.fdopen(source_fd, "rb") as input_file, os.fdopen(descriptor, "wb") as output_file:
            shutil.copyfileobj(input_file, output_file)
            output_file.flush()
            os.fchown(
                output_file.fileno(),
                0 if config.require_root_ownership else os.getuid(),
                0 if config.require_root_ownership else os.getgid(),
            )
            os.fchmod(output_file.fileno(), 0o755)
            os.fsync(output_file.fileno())
        directory_fd = os.open(config.staging_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return candidate
    except BaseException:
        candidate.unlink(missing_ok=True)
        raise


def upgrade(
    config: UpgradeConfig,
    runner: Runner = _run,
    *,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Path:
    _validate_instance(config.instance)
    if not 0 < config.health_timeout_seconds <= 300 or config.poll_interval_seconds <= 0:
        raise UpgradeError("health timeout must be between 0 and 300 seconds")
    if config.lock_dir.is_symlink():
        raise UpgradeError("upgrade lock directory must not be a symlink")
    config.lock_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    lock_dir_stat = os.stat(config.lock_dir, follow_symlinks=False)
    if (config.require_root_ownership and lock_dir_stat.st_uid != 0) or lock_dir_stat.st_mode & 0o022:
        raise UpgradeError("upgrade lock directory must be root-owned and not group/world-writable")
    lock_path = config.lock_dir / "peer-install-upgrade.lock"
    descriptor = os.open(
        lock_path,
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        lock_stat = os.fstat(descriptor)
        if config.require_root_ownership and lock_stat.st_uid != 0:
            raise UpgradeError("upgrade lock must be root-owned")
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise UpgradeError("another upgrade or install is running on this host") from error
        if not config.service_config.exists():
            raise UpgradeError(f"peer instance is not installed: missing {config.service_config}")
        other_configs = sorted(
            path.name for path in config.config_dir.glob("peer-*.env")
            if path != config.service_config and not path.name.startswith("peer-pm2-")
        )
        if other_configs and not config.pm2_command:
            raise UpgradeError(
                "cannot upgrade one instance while other instances share the installed binary: "
                + ", ".join(other_configs)
            )
        candidate = _stage_candidate(config)
        staged_config = replace(config, binary=candidate)
        try:
            return _upgrade_locked(staged_config, runner, monotonic=monotonic, sleep=sleep)
        finally:
            candidate.unlink(missing_ok=True)
    finally:
        os.close(descriptor)


def active_instances(config_dir: Path, runner: Runner = _run) -> list[tuple[str, str]]:
    """Return active systemd peer instances and their validated loopback status URLs."""
    if config_dir.is_symlink() or not config_dir.is_dir():
        raise UpgradeError("peer config directory must be a real directory")
    result = _checked(
        runner,
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--state=active",
            "--no-legend",
            "--plain",
            "--no-pager",
            "mini-tunnel-peer@*.service",
        ],
    )
    instances: set[str] = set()
    for line in result.stdout.splitlines():
        unit = line.split(maxsplit=1)[0] if line.split() else ""
        match = re.fullmatch(r"mini-tunnel-peer@([A-Za-z0-9_-]{1,48})\.service", unit)
        if match:
            instances.add(match.group(1))
    if not instances:
        raise UpgradeError("no active mini-tunnel-peer systemd instances were found")

    targets: list[tuple[str, str]] = []
    for instance in sorted(instances):
        config_path = config_dir / f"peer-{instance}.env"
        if config_path.is_symlink() or not config_path.is_file():
            raise UpgradeError(f"active peer instance {instance} has no safe config file")
        targets.append((instance, _read_status_url(config_path)))
    return targets


def dry_run_all(config: UpgradeConfig, runner: Runner = _run) -> list[tuple[str, str]]:
    """Inspect the exact active systemd target set without staging or mutating files."""
    if config.lock_dir.is_symlink():
        raise UpgradeError("upgrade lock directory must not be a symlink")
    lock_path = config.lock_dir / "peer-install-upgrade.lock"
    if lock_path.is_symlink():
        raise UpgradeError("upgrade lock must not be a symlink")
    if lock_path.exists():
        descriptor = os.open(lock_path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise UpgradeError("another upgrade or install is running on this host") from error
        finally:
            os.close(descriptor)
    targets = active_instances(config.config_dir, runner)
    for instance, _status_url in targets:
        _checked(runner, ["systemctl", "is-active", "--quiet", f"mini-tunnel-peer@{instance}.service"])
    return targets


def upgrade_all(
    config: UpgradeConfig,
    runner: Runner = _run,
    *,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[list[str], Path]:
    """Replace the shared peer binary once, then restart active instances serially."""
    if not 0 < config.health_timeout_seconds <= 300 or config.poll_interval_seconds <= 0:
        raise UpgradeError("health timeout must be between 0 and 300 seconds")
    if config.lock_dir.is_symlink():
        raise UpgradeError("upgrade lock directory must not be a symlink")
    config.lock_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    lock_dir_stat = os.stat(config.lock_dir, follow_symlinks=False)
    if (config.require_root_ownership and lock_dir_stat.st_uid != 0) or lock_dir_stat.st_mode & 0o022:
        raise UpgradeError("upgrade lock directory must be root-owned and not group/world-writable")
    lock_path = config.lock_dir / "peer-install-upgrade.lock"
    descriptor = os.open(
        lock_path,
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    candidate: Path | None = None
    try:
        lock_stat = os.fstat(descriptor)
        if config.require_root_ownership and lock_stat.st_uid != 0:
            raise UpgradeError("upgrade lock must be root-owned")
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise UpgradeError("another upgrade or install is running on this host") from error

        targets = active_instances(config.config_dir, runner)
        per_instance: list[tuple[UpgradeConfig, str]] = []
        for instance, status_url in targets:
            per_instance_config = UpgradeConfig(
                instance=instance,
                binary=config.binary,
                binary_path=config.binary_path,
                config_dir=config.config_dir,
                backup_dir=config.backup_dir,
                staging_dir=config.staging_dir,
                lock_dir=config.lock_dir,
                health_timeout_seconds=config.health_timeout_seconds,
                poll_interval_seconds=config.poll_interval_seconds,
                require_root_ownership=config.require_root_ownership,
            )
            per_instance.append((per_instance_config, status_url))

        candidate = _stage_candidate(per_instance[0][0])
        staged_configs = [
            (
                UpgradeConfig(
                    instance=instance_config.instance,
                    binary=candidate,
                    binary_path=instance_config.binary_path,
                    config_dir=instance_config.config_dir,
                    backup_dir=instance_config.backup_dir,
                    staging_dir=instance_config.staging_dir,
                    lock_dir=instance_config.lock_dir,
                    health_timeout_seconds=instance_config.health_timeout_seconds,
                    poll_interval_seconds=instance_config.poll_interval_seconds,
                    require_root_ownership=instance_config.require_root_ownership,
                ),
                status_url,
            )
            for instance_config, status_url in per_instance
        ]
        original: os.stat_result | None = None
        for staged_config, expected_status_url in staged_configs:
            status_url, current_stat = _preflight(staged_config, runner)
            if status_url != expected_status_url:
                raise UpgradeError(f"status config changed during preflight for {staged_config.instance}")
            if original is None:
                original = current_stat
            elif (current_stat.st_dev, current_stat.st_ino) != (original.st_dev, original.st_ino):
                raise UpgradeError("peer instances do not share one installed binary")
        assert original is not None
        backup, candidate_backup = _backup_current(staged_configs[0][0], original)
        original_digest = _sha256(config.binary_path)
        touched: list[tuple[UpgradeConfig, str]] = []
        old_handlers: dict[int, object] = {}

        def interrupted(signum: int, _frame: object) -> None:
            raise UpgradeInterrupted(f"received signal {signum}")

        for signum in (signal.SIGINT, signal.SIGTERM):
            old_handlers[signum] = signal.signal(signum, interrupted)
        replaced = False
        try:
            _atomic_install(candidate, config.binary_path, original)
            replaced = True
            for staged_config, status_url in staged_configs:
                touched.append((staged_config, status_url))
                _checked(
                    runner,
                    ["systemctl", "restart", staged_config.service],
                    timeout=60.0,
                )
                _wait_healthy(
                    staged_config,
                    status_url,
                    runner,
                    monotonic=monotonic,
                    sleep=sleep,
                )
            candidate_backup.unlink(missing_ok=True)
            return [instance_config.instance for instance_config, _ in staged_configs], backup
        except BaseException as error:
            if not replaced:
                try:
                    replaced = _sha256(config.binary_path) != original_digest
                except OSError:
                    replaced = True
            if not replaced:
                candidate_backup.unlink(missing_ok=True)
                raise
            try:
                _atomic_install(backup, config.binary_path, original)
                rollback_errors: list[str] = []
                for staged_config, status_url in touched:
                    try:
                        _checked(
                            runner,
                            ["systemctl", "restart", staged_config.service],
                            timeout=60.0,
                        )
                        _wait_healthy(
                            staged_config,
                            status_url,
                            runner,
                            monotonic=monotonic,
                            sleep=sleep,
                        )
                    except BaseException as rollback_error:
                        rollback_errors.append(f"{staged_config.instance}: {rollback_error}")
                if rollback_errors:
                    raise UpgradeError("; ".join(rollback_errors))
                candidate_backup.unlink(missing_ok=True)
            except BaseException as rollback_error:
                raise UpgradeError(
                    f"batch upgrade failed ({error}); automatic rollback also failed ({rollback_error}); "
                    f"old binary backup retained at {backup}, candidate retained at {candidate_backup}, "
                    f"and active file at {config.binary_path} must be inspected"
                ) from error
            raise UpgradeError(
                f"batch upgrade failed and was rolled back to the previous binary ({backup}): {error}"
            ) from error
        finally:
            for signum, handler in old_handlers.items():
                signal.signal(signum, handler)
    finally:
        if candidate is not None:
            candidate.unlink(missing_ok=True)
        os.close(descriptor)


def _upgrade_locked(
    config: UpgradeConfig,
    runner: Runner,
    *,
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
) -> Path:
    status_url, original = _preflight(config, runner)
    backup, candidate_backup = _backup_current(config, original)
    original_digest = _sha256(config.binary_path)
    old_handlers: dict[int, object] = {}

    def interrupted(signum: int, _frame: object) -> None:
        raise UpgradeInterrupted(f"received signal {signum}")

    for signum in (signal.SIGINT, signal.SIGTERM):
        old_handlers[signum] = signal.signal(signum, interrupted)
    install_options = ({"capability_runner": runner}
                       if config.pm2_command and config.pm2_user != "root" else {})
    replaced = False
    try:
        _atomic_install(config.binary, config.binary_path, original, **install_options)
        replaced = True
        _checked(runner, config.restart_command(), timeout=60.0)
        _wait_healthy(config, status_url, runner, monotonic=monotonic, sleep=sleep)
        candidate_backup.unlink(missing_ok=True)
        return backup
    except BaseException as error:
        if not replaced:
            try:
                replaced = _sha256(config.binary_path) != original_digest
            except OSError:
                replaced = True
            if not replaced:
                candidate_backup.unlink(missing_ok=True)
                raise
        try:
            _atomic_install(backup, config.binary_path, original, **install_options)
            _checked(runner, config.restart_command(), timeout=60.0)
            _wait_healthy(config, status_url, runner, monotonic=monotonic, sleep=sleep)
            candidate_backup.unlink(missing_ok=True)
        except BaseException as rollback_error:
            raise UpgradeError(
                f"upgrade failed ({error}); automatic rollback also failed ({rollback_error}); "
                f"old binary backup retained at {backup}, candidate retained at {candidate_backup}, "
                f"and active file at {config.binary_path} must be inspected"
            ) from error
        raise UpgradeError(f"upgrade failed and was rolled back to the previous binary ({backup}): {error}") from error
    finally:
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="prebuilt candidate already verified by deploy/download-peer.sh")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--instance", help="one existing systemd peer instance name")
    target.add_argument("--all-instances", action="store_true", help="upgrade all active systemd peer instances sharing the binary")
    parser.add_argument("--manager", choices=("systemd", "pm2"), default="systemd")
    parser.add_argument("--dry-run", action="store_true", help="list batch targets and actions without downloading or changing files")
    parser.add_argument("--health-timeout", type=float, default=120.0, help="seconds to wait for loopback status (default: 120)")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.manager == "pm2" and not args.instance:
        print("error: PM2 upgrades require --instance", file=sys.stderr)
        return 2
    if args.dry_run and not args.all_instances:
        print("error: --dry-run requires --all-instances", file=sys.stderr)
        return 2
    if not args.dry_run and args.binary is None:
        print("error: --binary is required unless --dry-run is used", file=sys.stderr)
        return 2
    if not args.dry_run and not args.all_instances and args.instance is None:
        print("error: provide --instance or --all-instances", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("error: run as root, for example with sudo", file=sys.stderr)
        return 2
    config = UpgradeConfig(
        instance=args.instance or "batch",
        binary=args.binary or Path("/dev/null"),
        health_timeout_seconds=args.health_timeout,
    )
    if args.dry_run:
        try:
            targets = dry_run_all(config)
        except (UpgradeError, OSError, subprocess.TimeoutExpired) as error:
            print(f"error: {error}", file=sys.stderr)
            return 1
        print(f"Dry run: shared binary {config.binary_path} would be replaced once.")
        print("Instances would be restarted and health-checked serially:")
        for instance, status_url in targets:
            print(f"  {instance}: {status_url}")
        print("Any failure would restore the previous binary and restart touched instances.")
        return 0
    try:
        if args.manager == "pm2":
            config = _pm2_config(config)
        if args.all_instances:
            instances, backup = upgrade_all(config)
        else:
            instances = [config.instance]
            backup = upgrade(config)
    except (UpgradeError, OSError, subprocess.TimeoutExpired) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(
        f"upgrade successful for {', '.join(instances)}; "
        f"previous binary retained at {backup}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
