from __future__ import annotations

import json
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from upgrade_peer_macos import MacUpgradeConfig, UpgradeError, upgrade


class MacUpgradeTests(unittest.TestCase):
    def test_upgrade_cli_help_starts_without_platform_mutation(self) -> None:
        script = Path(__file__).with_name("upgrade_peer_macos.py")
        result = subprocess.run(
            [sys.executable, str(script), "--help"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--instance", result.stdout)

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="mini-tunnel-mac-upgrade-")
        root = Path(self.temp.name)
        self.instance = "office"
        self.binary_dir = root / "libexec" / self.instance
        self.binary_dir.mkdir(parents=True)
        self.target = self.binary_dir / "mini-tunnel"
        self.target.write_text("old-binary", encoding="ascii")
        self.target.chmod(0o755)
        self.candidate = root / "download" / "mini-tunnel"
        self.candidate.parent.mkdir()
        self.candidate.write_text("new-binary", encoding="ascii")
        self.candidate.chmod(0o755)
        self.state_dir = root / "state" / self.instance
        self.state_dir.mkdir(parents=True)
        (self.state_dir / "device.key").write_text("identity", encoding="ascii")
        marker = self.state_dir / "install.json"
        marker.write_text(
            json.dumps(
                {
                    "network_id": "81af0d3b-be18-4b8f-976e-2b2a37ddfbc9",
                    "coordinator_url": "https://coord.example.net",
                }
            ),
            encoding="utf-8",
        )
        self.plist = root / f"net.ilovn.mini-tunnel.{self.instance}.plist"
        self.plist_bytes = plistlib.dumps(
            {
                "Label": f"net.ilovn.mini-tunnel.{self.instance}",
                "ProgramArguments": [
                    str(self.target), "peer", "tunnel", "mesh",
                    "--network-id", "81af0d3b-be18-4b8f-976e-2b2a37ddfbc9",
                ],
                "EnvironmentVariables": {
                    "MINI_TUNNEL_STATE_DIR": str(self.state_dir),
                    "MINI_TUNNEL_COORDINATOR_URL": "https://coord.example.net",
                    "MINI_TUNNEL_STATUS_LISTEN": "127.0.0.1:42003",
                },
            }
        )
        self.plist.write_bytes(self.plist_bytes)
        self.backup_dir = root / "backups"
        self.commands: list[list[str]] = []
        self.versions = {
            str(self.target): "0.3.0+run.100.commit." + "a" * 40,
            str(self.candidate): "0.3.1+run.101.commit." + "b" * 40,
        }
        self.fail_bootstrap = False

        def runner(command: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            self.commands.append(command)
            if command[-1:] == ["--version"]:
                return subprocess.CompletedProcess(command, 0, f"mini-tunnel {self.versions[command[0]]}\n", "")
            if command[-1:] == ["--help"]:
                return subprocess.CompletedProcess(command, 0, "help", "")
            if command[:2] == ["launchctl", "bootstrap"] and self.fail_bootstrap:
                self.fail_bootstrap = False
                return subprocess.CompletedProcess(command, 1, "", "launch failed")
            return subprocess.CompletedProcess(command, 0, "", "")

        self.runner = runner
        self.config = MacUpgradeConfig(
            instance=self.instance,
            binary=self.candidate,
            binary_path=self.target,
            plist_path=self.plist,
            state_dir=self.state_dir,
            backup_dir=self.backup_dir,
            health_timeout_seconds=0.01,
            poll_interval_seconds=0.001,
            require_root_ownership=False,
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_upgrade_replaces_only_binary_and_keeps_backup_state_and_plist(self) -> None:
        versions: list[tuple[str, str]] = []
        backup = upgrade(
            self.config,
            self.runner,
            probe=lambda _url: True,
            sleep=lambda _delay: None,
            on_versions=lambda installed, candidate: versions.append((installed.value, candidate.value)),
        )
        self.assertEqual(versions, [(
            "0.3.0+run.100.commit." + "a" * 40,
            "0.3.1+run.101.commit." + "b" * 40,
        )])
        self.assertEqual(self.target.read_text(encoding="ascii"), "new-binary")
        self.assertEqual(backup.read_text(encoding="ascii"), "old-binary")
        self.assertEqual((self.state_dir / "device.key").read_text(encoding="ascii"), "identity")
        self.assertEqual(self.plist.read_bytes(), self.plist_bytes)
        self.assertEqual(sum(command[:2] == ["launchctl", "bootout"] for command in self.commands), 1)
        self.assertEqual(sum(command[:2] == ["launchctl", "bootstrap"] for command in self.commands), 1)

    def test_health_failure_restores_previous_binary_and_reloads_service(self) -> None:
        with self.assertRaisesRegex(UpgradeError, "did not pass its status health check"):
            upgrade(self.config, self.runner, probe=lambda _url: False, sleep=lambda _delay: None)
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(sum(command[:2] == ["launchctl", "bootstrap"] for command in self.commands), 2)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o755)

    def test_launchd_start_failure_restores_previous_binary(self) -> None:
        self.fail_bootstrap = True
        with self.assertRaisesRegex(UpgradeError, "launch failed"):
            upgrade(self.config, self.runner, probe=lambda _url: True, sleep=lambda _delay: None)
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o755)
        self.assertEqual(sum(command[:2] == ["launchctl", "bootstrap"] for command in self.commands), 2)

    def test_downgrade_fails_before_backup_or_service_change(self) -> None:
        self.versions[str(self.candidate)] = "0.2.9+run.99.commit." + "c" * 40
        with self.assertRaisesRegex(UpgradeError, "refusing downgrade"):
            upgrade(self.config, self.runner, probe=lambda _url: True, sleep=lambda _delay: None)
        self.assertEqual(self.target.read_text(encoding="ascii"), "old-binary")
        self.assertFalse(self.backup_dir.exists())
        self.assertFalse(any(command[:2] == ["launchctl", "bootout"] for command in self.commands))

    def test_different_commit_at_equal_semver_fails_closed(self) -> None:
        self.versions[str(self.candidate)] = "0.3.0+run.101.commit." + "b" * 40
        with self.assertRaisesRegex(UpgradeError, "different source commit"):
            upgrade(self.config, self.runner, probe=lambda _url: True, sleep=lambda _delay: None)
        self.assertFalse(self.backup_dir.exists())

    def test_same_installed_build_is_a_friendly_noop(self) -> None:
        self.versions[str(self.candidate)] = self.versions[str(self.target)]
        result = upgrade(self.config, self.runner, probe=lambda _url: True, sleep=lambda _delay: None)
        self.assertIsNone(result)
        self.assertFalse(self.backup_dir.exists())
        self.assertFalse(any(command[:2] == ["launchctl", "bootout"] for command in self.commands))


if __name__ == "__main__":
    unittest.main()
