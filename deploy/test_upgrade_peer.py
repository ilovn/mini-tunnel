from __future__ import annotations

import fcntl
import json
import os
import signal
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import upgrade_peer
from upgrade_peer import (
    UpgradeConfig,
    UpgradeError,
    _compare_semver,
    _parse_semver_output,
    upgrade,
    upgrade_all,
    dry_run_all,
)


class UpgradePeerTests(unittest.TestCase):
    def test_default_upgrade_lock_uses_private_runtime_directory(self) -> None:
        config = UpgradeConfig(instance="office", binary=Path("/tmp/candidate"))
        self.assertEqual(config.lock_dir, Path("/run/mini-tunnel"))

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="mini-tunnel-upgrade-test-")
        self.root = Path(self.temp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.target = self.bin_dir / "mini-tunnel"
        self.target.write_text("old-binary", encoding="ascii")
        self.target.chmod(0o755)
        self.candidate = self.root / "downloaded-mini-tunnel"
        self.candidate.write_text("new-binary", encoding="ascii")
        self.candidate.chmod(0o755)
        self.config_dir = self.root / "etc"
        self.config_dir.mkdir()
        self.env_file = self.config_dir / "peer-office.env"
        self.env_file.write_text(
            "NETWORK_ID=00000000-0000-0000-0000-000000000000\n"
            "MINI_TUNNEL_STATUS_LISTEN=127.0.0.1:42123\n",
            encoding="ascii",
        )
        self.env_file.chmod(0o640)
        self.backup_dir = self.root / "backups"
        self.staging_dir = self.root / "staging"
        self.lock_dir = self.root / "locks"
        self.commands: list[list[str]] = []
        self.restarts = 0
        self.restart_failures: set[int] = set()
        self.active_instances = ["office"]
        self.restart_services: list[str] = []
        self.fail_new_health = False
        self.interrupt_on_restart = False
        self.installed_version = "0.3.0"
        self.candidate_version = "0.3.0"
        self.installed_build_id = "100"
        self.candidate_build_id = "100"
        self.installed_commit = "a" * 40
        self.candidate_commit = "a" * 40

        def runner(command: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            del timeout
            self.commands.append(command)
            if command[:2] == ["systemctl", "list-units"]:
                output = "".join(
                    f"mini-tunnel-peer@{instance}.service loaded active running Peer\n"
                    for instance in self.active_instances
                )
                return subprocess.CompletedProcess(command, 0, output, "")
            if command[:3] == ["systemctl", "is-active", "--quiet"]:
                return subprocess.CompletedProcess(command, 0, "active\n", "")
            if command[:2] == ["systemctl", "restart"]:
                self.restarts += 1
                self.restart_services.append(command[2])
                if self.interrupt_on_restart and self.restarts == 1:
                    os.kill(os.getpid(), signal.SIGTERM)
                if self.restarts in self.restart_failures:
                    return subprocess.CompletedProcess(command, 1, "", "restart failed")
                return subprocess.CompletedProcess(command, 0, "", "")
            if command[-1:] == ["--version"]:
                version = (
                    self.installed_version
                    if command[-2] == str(self.target)
                    else self.candidate_version
                )
                build_id = (
                    self.installed_build_id
                    if command[-2] == str(self.target)
                    else self.candidate_build_id
                )
                commit = (
                    self.installed_commit
                    if command[-2] == str(self.target)
                    else self.candidate_commit
                )
                return subprocess.CompletedProcess(
                    command, 0, f"mini-tunnel {version}+run.{build_id}.commit.{commit}\n", ""
                )
            if command[-1:] == ["--help"]:
                return subprocess.CompletedProcess(command, 0, "help", "")
            if command[-3:-1] == ["status", "--url"]:
                if self.fail_new_health and self.target.read_text(encoding="ascii") == "new-binary":
                    return subprocess.CompletedProcess(command, 1, "", "health failed")
                return subprocess.CompletedProcess(command, 0, json.dumps([]), "")
            raise AssertionError(f"unexpected command: {command}")

        self.runner = runner
        self.config = UpgradeConfig(
            instance="office",
            binary=self.candidate,
            binary_path=self.target,
            config_dir=self.config_dir,
            backup_dir=self.backup_dir,
            staging_dir=self.staging_dir,
            lock_dir=self.lock_dir,
            health_timeout_seconds=0.01,
            poll_interval_seconds=0.001,
            require_root_ownership=False,
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def run_upgrade(self) -> Path:
        return upgrade(self.config, self.runner, sleep=lambda _delay: None)

    def test_pm2_rollback_restores_binary_and_network_config(self) -> None:
        pm2_env = self.config_dir / "peer-pm2-office.env"
        original_env = self.env_file.read_bytes()
        pm2_env.write_bytes(original_env)
        config = replace(self.config, pm2_command=("pm2",), pm2_user="testpeer")
        self.fail_new_health = True
        capability_targets = []

        def runner(command: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            if command[-1:] == ["--version"]:
                self.assertEqual(command[:4], ["runuser", "-u", "testpeer", "--"])
            if command == ["pm2", "restart", "mini-tunnel-peer-office"]:
                self.restarts += 1
                return subprocess.CompletedProcess(command, 0, "", "")
            if command[:2] == ["setcap", "cap_net_admin+ep"]:
                capability_targets.append(Path(command[2]).read_text(encoding="ascii"))
                return subprocess.CompletedProcess(command, 0, "", "")
            return self.runner(command, timeout=timeout)

        with patch.object(upgrade_peer, "_active", return_value=True):
            with self.assertRaisesRegex(UpgradeError, "was rolled back"):
                upgrade(config, runner, sleep=lambda _delay: None)
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(pm2_env.read_bytes(), original_env)
        self.assertEqual(capability_targets, ["new-binary", "old-binary"])
        self.assertEqual(self.restarts, 2)

    def add_batch_instance(self, instance: str) -> None:
        config = self.config_dir / f"peer-{instance}.env"
        config.write_text(
            "NETWORK_ID=00000000-0000-0000-0000-000000000000\n"
            f"MINI_TUNNEL_STATUS_LISTEN=127.0.0.1:{42123 + len(self.active_instances)}\n",
            encoding="ascii",
        )
        config.chmod(0o640)
        self.active_instances.append(instance)

    def test_success_installs_candidate_and_preserves_previous_binary(self) -> None:
        self.installed_version = "0.3.0"
        self.candidate_version = "0.3.0"
        backup = self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "new-binary")
        self.assertEqual(backup.read_text(encoding="ascii"), "old-binary")
        self.assertFalse(any(backup.parent.glob("candidate-*")))
        self.assertEqual(self.restarts, 1)
        self.assertTrue(self.env_file.exists())
        user_commands = [command for command in self.commands if command[0] == "runuser"]
        self.assertTrue(user_commands)
        self.assertTrue(all(command[1:4] == ["-u", "mini-tunnel", "--"] for command in user_commands))

    def test_refuses_downgrade_before_backup_or_restart(self) -> None:
        self.installed_version = "0.3.1"
        self.candidate_version = "0.3.0"
        with self.assertRaisesRegex(
            UpgradeError, r"refusing downgrade from 0.3.1\+run\.100\.commit\.a{40}"
        ):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)
        self.assertFalse(self.backup_dir.exists())

    def test_newer_version_is_accepted(self) -> None:
        self.installed_version = "0.3.0"
        self.candidate_version = "0.3.1"
        self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "new-binary")
        self.assertEqual(self.restarts, 1)

    def test_newer_build_of_same_semver_is_accepted(self) -> None:
        self.installed_version = self.candidate_version = "0.3.1"
        self.installed_build_id = "100"
        self.candidate_build_id = "101"
        self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "new-binary")

    def test_higher_run_id_cannot_upgrade_from_a_different_source_commit(self) -> None:
        self.installed_version = self.candidate_version = "0.3.1"
        self.installed_build_id = "100"
        self.candidate_build_id = "200"
        self.installed_commit = "a" * 40
        self.candidate_commit = "b" * 40
        with self.assertRaisesRegex(UpgradeError, "different source commit"):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)
        self.assertFalse(self.backup_dir.exists())

    def test_older_build_id_from_same_source_is_accepted(self) -> None:
        self.installed_version = self.candidate_version = "0.3.1"
        self.installed_build_id = "200"
        self.candidate_build_id = "100"
        self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "new-binary")

    def test_equal_semver_without_source_commits_fails_closed(self) -> None:
        self.installed_version = self.candidate_version = "0.3.1"
        original = self.runner

        def no_build_id(
            command: list[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            if command[-1:] == ["--version"]:
                version = (
                    self.installed_version
                    if command[-2] == str(self.target)
                    else self.candidate_version
                )
                return subprocess.CompletedProcess(command, 0, f"mini-tunnel {version}\n", "")
            return original(command, timeout=timeout)

        self.runner = no_build_id
        with self.assertRaisesRegex(UpgradeError, "cannot establish source revision"):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)
        self.assertFalse(self.backup_dir.exists())

    def test_equal_semver_with_malformed_source_commits_fails_closed(self) -> None:
        self.installed_version = self.candidate_version = "0.3.1"
        original = self.runner

        def malformed_commit(
            command: list[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            if command[-1:] == ["--version"]:
                version = (
                    self.installed_version
                    if command[-2] == str(self.target)
                    else self.candidate_version
                )
                return subprocess.CompletedProcess(
                    command, 0, f"mini-tunnel {version}+run.100.commit.not-a-sha\n", ""
                )
            return original(command, timeout=timeout)

        self.runner = malformed_commit
        with self.assertRaisesRegex(UpgradeError, "cannot establish source revision"):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)
        self.assertFalse(self.backup_dir.exists())

    def test_invalid_candidate_version_fails_closed_before_backup(self) -> None:
        self.candidate_version = "0.3.0-01"
        with self.assertRaisesRegex(UpgradeError, "candidate binary returned invalid version"):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)
        self.assertFalse(self.backup_dir.exists())

    def test_invalid_installed_version_fails_closed_before_backup(self) -> None:
        self.installed_version = "v0.3.0"
        with self.assertRaisesRegex(UpgradeError, "installed binary returned invalid version"):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)
        self.assertFalse(self.backup_dir.exists())

    def test_unavailable_candidate_version_fails_closed_before_backup(self) -> None:
        original = self.runner

        def unavailable_candidate(
            command: list[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            if command[-1:] == ["--version"] and command[-2] != str(self.target):
                return subprocess.CompletedProcess(command, 1, "", "version unavailable")
            return original(command, timeout=timeout)

        self.runner = unavailable_candidate
        with self.assertRaisesRegex(UpgradeError, "command failed"):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)
        self.assertFalse(self.backup_dir.exists())

    def test_semver_prerelease_precedence(self) -> None:
        def compare(candidate: str, installed: str) -> int:
            return _compare_semver(
                _parse_semver_output(f"mini-tunnel {candidate}"),
                _parse_semver_output(f"mini-tunnel {installed}"),
            )

        self.assertLess(compare("1.0.0-0", "1.0.0-alpha"), 0)
        self.assertLess(compare("1.0.0-alpha.1", "1.0.0-alpha.beta"), 0)
        self.assertLess(compare("1.0.0-beta.2", "1.0.0-beta.11"), 0)
        self.assertLess(compare("1.0.0-rc.1", "1.0.0"), 0)
        self.assertEqual(compare("1.0.0+build.2", "1.0.0+build.1"), 0)
        self.assertLess(compare("1.0.0-alpha", "1.0.0-alpha.1"), 0)
        self.assertGreater(compare("99999999999999999999.0.0", "9.0.0"), 0)
        self.assertGreater(compare("1.0.0-99999999999999999999", "1.0.0-9"), 0)

    def test_failed_health_check_restores_previous_binary(self) -> None:
        self.fail_new_health = True
        with self.assertRaisesRegex(UpgradeError, "was rolled back"):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 2)
        self.assertTrue(any(self.backup_dir.rglob("mini-tunnel-20*")))
        self.assertFalse(any(self.backup_dir.rglob("candidate-*")))

    def test_restart_failure_restores_previous_binary(self) -> None:
        self.restart_failures.add(1)
        with self.assertRaisesRegex(UpgradeError, "was rolled back"):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 2)

    def test_failure_after_atomic_replace_still_rolls_back(self) -> None:
        original_install = upgrade_peer._atomic_install

        def replace_then_fail(source: Path, target: Path, metadata: os.stat_result) -> None:
            original_install(source, target, metadata)
            if source.read_text(encoding="ascii") == "new-binary":
                raise OSError("simulated directory fsync failure after replacement")

        with patch("upgrade_peer._atomic_install", side_effect=replace_then_fail):
            with self.assertRaisesRegex(UpgradeError, "was rolled back"):
                self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 1)

    def test_interruption_during_restart_restores_previous_binary(self) -> None:
        prior_handler = signal.getsignal(signal.SIGTERM)
        self.interrupt_on_restart = True
        with self.assertRaisesRegex(UpgradeError, "was rolled back"):
            self.run_upgrade()
        self.assertIs(signal.getsignal(signal.SIGTERM), prior_handler)
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 2)

    def test_rollback_failure_preserves_old_and_candidate_binaries(self) -> None:
        self.fail_new_health = True
        self.restart_failures.update({1, 2})
        with self.assertRaisesRegex(UpgradeError, "automatic rollback also failed") as error:
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertIn("candidate retained at", str(error.exception))
        self.assertTrue(any(self.backup_dir.rglob("mini-tunnel-20*")))
        self.assertTrue(any(self.backup_dir.rglob("candidate-*")))

    def test_refuses_stopped_or_unknown_instance_before_replacing(self) -> None:
        self.config = UpgradeConfig(**{**self.config.__dict__, "instance": "missing"})
        with self.assertRaisesRegex(UpgradeError, "not installed"):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)

    def test_rejects_invalid_instance_candidate_and_non_loopback_status(self) -> None:
        invalid = UpgradeConfig(**{**self.config.__dict__, "instance": "../office"})
        with self.assertRaisesRegex(UpgradeError, "invalid instance"):
            upgrade(invalid, self.runner)

        non_executable = self.root / "not-executable"
        non_executable.write_text("x", encoding="ascii")
        non_executable.chmod(0o644)
        bad_candidate = UpgradeConfig(**{**self.config.__dict__, "binary": non_executable})
        with self.assertRaisesRegex(UpgradeError, "executable regular file"):
            upgrade(bad_candidate, self.runner)

        self.env_file.write_text("MINI_TUNNEL_STATUS_LISTEN=0.0.0.0:42123\n", encoding="ascii")
        with self.assertRaisesRegex(UpgradeError, "loopback"):
            self.run_upgrade()

    def test_refuses_inactive_service_without_creating_backups(self) -> None:
        original = self.runner

        def stopped_runner(command: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            if command[:3] == ["systemctl", "is-active", "--quiet"]:
                return subprocess.CompletedProcess(command, 3, "inactive\n", "")
            return original(command, timeout=timeout)

        with self.assertRaisesRegex(UpgradeError, "command failed"):
            upgrade(self.config, stopped_runner)
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertFalse(self.backup_dir.exists())

    def test_refuses_to_replace_binary_shared_by_multiple_instances(self) -> None:
        (self.config.config_dir / "peer-other.env").touch()
        with self.assertRaisesRegex(UpgradeError, "peer-other.env"):
            self.run_upgrade()
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)

    def test_batch_upgrade_stages_one_candidate_and_restarts_instances_serially(self) -> None:
        from unittest.mock import patch

        self.add_batch_instance("lab")
        with patch("upgrade_peer._stage_candidate", wraps=upgrade_peer._stage_candidate) as stage:
            instances, backup = upgrade_all(
                self.config,
                self.runner,
                sleep=lambda _delay: None,
            )
        self.assertEqual(instances, ["lab", "office"])
        self.assertEqual(stage.call_count, 1)
        self.assertEqual(self.restart_services, [
            "mini-tunnel-peer@lab.service",
            "mini-tunnel-peer@office.service",
        ])
        self.assertEqual(self.target.read_text(encoding="ascii"), "new-binary")
        self.assertEqual(backup.read_text(encoding="ascii"), "old-binary")
        self.assertFalse(any(backup.parent.glob("candidate-*")))

    def test_batch_upgrade_rolls_back_shared_binary_and_touched_instances(self) -> None:
        self.add_batch_instance("lab")
        self.restart_failures.add(2)
        with self.assertRaisesRegex(UpgradeError, "batch upgrade failed and was rolled back"):
            upgrade_all(self.config, self.runner, sleep=lambda _delay: None)
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restart_services, [
            "mini-tunnel-peer@lab.service",
            "mini-tunnel-peer@office.service",
            "mini-tunnel-peer@lab.service",
            "mini-tunnel-peer@office.service",
        ])

    def test_batch_rollback_failure_preserves_binary_backups(self) -> None:
        self.add_batch_instance("lab")
        self.restart_failures.update({2, 3})
        with self.assertRaisesRegex(UpgradeError, "automatic rollback also failed") as error:
            upgrade_all(self.config, self.runner, sleep=lambda _delay: None)
        self.assertIn("candidate retained at", str(error.exception))
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertTrue(any(self.backup_dir.rglob("mini-tunnel-20*")))
        self.assertTrue(any(self.backup_dir.rglob("candidate-*")))

    def test_batch_interruption_restores_binary_and_touched_instances(self) -> None:
        self.interrupt_on_restart = True
        with self.assertRaisesRegex(UpgradeError, "batch upgrade failed and was rolled back"):
            upgrade_all(self.config, self.runner, sleep=lambda _delay: None)
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restart_services, [
            "mini-tunnel-peer@office.service",
            "mini-tunnel-peer@office.service",
        ])

    def test_batch_dry_run_reports_active_targets_without_mutation(self) -> None:
        self.add_batch_instance("lab")
        (self.config_dir / "peer-pm2-worker.env").write_text("BINARY_PATH=/opt/pm2/mini-tunnel\n")
        targets = dry_run_all(self.config, self.runner)
        self.assertEqual(targets, [
            ("lab", "http://127.0.0.1:42124"),
            ("office", "http://127.0.0.1:42123"),
        ])
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)
        self.assertFalse(self.staging_dir.exists())

    def test_refuses_upgrade_while_shared_install_lock_is_held(self) -> None:
        self.lock_dir.mkdir(mode=0o755)
        lock_path = self.lock_dir / "peer-install-upgrade.lock"
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(UpgradeError, "another upgrade or install is running"):
                self.run_upgrade()
        finally:
            os.close(descriptor)
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.restarts, 0)


if __name__ == "__main__":
    unittest.main()
