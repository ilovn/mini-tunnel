import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


DEPLOY = Path(__file__).resolve().parent


class PilotDeploymentScriptTests(unittest.TestCase):
    def test_issue_invite_saves_token_without_printing_it(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_ssh = fake_bin / "ssh"
            fake_ssh.write_text(
                "#!/bin/sh\n"
                "printf '%s\\n' 'Invite token (one device, expires in 300 seconds): test-secret'\n",
                encoding="utf-8",
            )
            fake_ssh.chmod(0o755)
            invite_path = root / "invite.token"
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}{os.pathsep}{env['PATH']}"

            result = subprocess.run(
                [
                    str(DEPLOY / "issue-pilot-invite.sh"),
                    "--ssh-target", "admin@example.net",
                    "--network-id", "11111111-1111-4111-8111-111111111111",
                    "--coordinator-url", "https://coordinator.example.net",
                    "--remote-binary", "/opt/mini-tunnel/mini-tunnel",
                    "--remote-admin-token-file", "/etc/mini-tunnel/admin.token",
                    str(invite_path),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("test-secret", result.stdout)
            self.assertEqual(invite_path.read_text(encoding="utf-8"), "test-secret")
            self.assertEqual(stat.S_IMODE(invite_path.stat().st_mode), 0o600)

    def test_quick_installer_passes_only_explicit_network_settings(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            deploy_dir = root / "deploy"
            binary_dir = root / "bin"
            deploy_dir.mkdir()
            binary_dir.mkdir()
            (root / "ARCH").write_text("x86_64\n", encoding="utf-8")
            binary = binary_dir / "mini-tunnel"
            binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            binary.chmod(0o755)
            shutil.copy2(DEPLOY / "quick-install-pilot.sh", deploy_dir)
            shutil.copy2(DEPLOY / "uninstall-peer.sh", deploy_dir)
            installer = deploy_dir / "install-peer.sh"
            installer.write_text(
                "#!/usr/bin/env bash\n"
                "printf '%s\\n' \"$@\" >\"$CAPTURE_FILE\"\n",
                encoding="utf-8",
            )
            installer.chmod(0o755)
            invite_path = root / "invite.token"
            invite_path.write_text("placeholder", encoding="utf-8")
            invite_path.chmod(0o600)
            capture_path = root / "installer-args.txt"
            env = os.environ.copy()
            env["CAPTURE_FILE"] = str(capture_path)

            result = subprocess.run(
                [
                    "bash",
                    str(deploy_dir / "quick-install-pilot.sh"),
                    "--network-id",
                    "11111111-1111-4111-8111-111111111111",
                    "--coordinator-url",
                    "https://coordinator.example.net",
                    "--relay-server",
                    "10.20.0.8:42001",
                    "--udp-relay-server",
                    "10.20.0.8:42003",
                    "--stun-server",
                    "192.0.2.10:3478",
                    "--invite-token-file",
                    str(invite_path),
                    "--instance",
                    "server-a",
                    "--validate-only",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            args = capture_path.read_text(encoding="utf-8")
            self.assertIn("11111111-1111-4111-8111-111111111111", args)
            self.assertIn("https://coordinator.example.net", args)
            self.assertIn("10.20.0.8:42001", args)
            self.assertIn("10.20.0.8:42003", args)
            self.assertIn("192.0.2.10:3478", args)
            self.assertIn("server-a", args)
            self.assertIn("--validate-only", args)
            self.assertNotIn("placeholder", args)

    def test_quick_installer_rejects_wrong_bundle_architecture(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            deploy_dir = root / "deploy"
            binary_dir = root / "bin"
            deploy_dir.mkdir()
            binary_dir.mkdir()
            (root / "ARCH").write_text("aarch64\n", encoding="utf-8")
            binary = binary_dir / "mini-tunnel"
            binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            binary.chmod(0o755)
            shutil.copy2(DEPLOY / "quick-install-pilot.sh", deploy_dir)
            shutil.copy2(DEPLOY / "uninstall-peer.sh", deploy_dir)
            installer = deploy_dir / "install-peer.sh"
            installer.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            installer.chmod(0o755)

            result = subprocess.run(
                ["bash", str(deploy_dir / "quick-install-pilot.sh"), "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            result = subprocess.run(
                [
                    "bash",
                    str(deploy_dir / "quick-install-pilot.sh"),
                    "--network-id",
                    "11111111-1111-4111-8111-111111111111",
                    "--coordinator-url",
                    "https://coordinator.example.net",
                    "--invite-token-file",
                    "/missing",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match host", result.stderr)


if __name__ == "__main__":
    unittest.main()
