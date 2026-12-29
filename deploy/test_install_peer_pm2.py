from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent
INSTALLER = ROOT / "install-peer-pm2.sh"
UNINSTALLER = ROOT / "uninstall-peer-pm2.sh"


class InstallPeerPm2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="mini-tunnel-pm2-test-")
        self.root = Path(self.temp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.home = self.root / "pm2-home"
        self.home.mkdir()
        self.root_home = self.root / "root-home"
        self.root_home.mkdir()
        self.binary = self.root / "mini-tunnel"
        self.binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.binary.chmod(0o755)
        self.invite = self.root / "invite.token"
        self.invite.write_text("one-use-token", encoding="utf-8")
        self.invite.chmod(0o600)
        self.write_command(
            "getent",
            f"#!/bin/sh\nif [ \"$2\" = root ]; then printf 'root:x:0:0::%s:/bin/sh\\n' '{self.root_home}'; else printf 'testpeer:x:12345:12345::%s:/bin/sh\\n' '{self.home}'; fi\n",
        )
        self.write_command("id", "#!/bin/sh\n[ \"$1\" = -gn ] && { echo testgroup; exit 0; }\nexit 1\n")
        self.write_command("pm2", "#!/bin/sh\nexit 0\n")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write_command(self, name: str, content: str) -> None:
        path = self.bin_dir / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def run_installer(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}{os.pathsep}{env.get('PATH', '')}"
        return subprocess.run(
            ["bash", str(INSTALLER), "--binary", str(self.binary), "--network-id",
             "00000000-0000-0000-0000-000000000000", "--coordinator-url",
             "https://coordinator.example", "--invite-token-file", str(self.invite),
             "--pm2-user", "testpeer", "--validate-only", *args],
            check=False, capture_output=True, text=True, env=env,
        )

    def test_validate_only_checks_pm2_inputs_without_systemd_or_file_changes(self) -> None:
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("manager=pm2 user=testpeer", result.stdout)

    def test_pm2_installer_is_executable_for_quick_install_wrapper(self) -> None:
        self.assertTrue(os.access(INSTALLER, os.X_OK), "quick-install-peer.sh executes this installer directly")

    def test_pm2_process_uses_persistent_working_directory(self) -> None:
        installer = INSTALLER.read_text(encoding="utf-8")
        self.assertIn('--cwd /usr/local/lib/mini-tunnel/pm2', installer)

    def test_accepts_existing_root_pm2_user_without_setcap_requirements(self) -> None:
        result = self.run_installer("--pm2-user", "root")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("manager=pm2 user=root", result.stdout)
        installer = INSTALLER.read_text(encoding="utf-8")
        self.assertIn('if [[ "$pm2_user" != root ]]; then', installer)
        self.assertIn('setcap cap_net_admin+ep "$binary_path"', installer)

    def test_rejects_unsafe_invite_permissions(self) -> None:
        self.invite.chmod(0o644)
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("chmod 600", result.stderr)

    def test_uninstaller_help_and_invalid_instance_are_non_destructive(self) -> None:
        help_result = subprocess.run(["bash", str(UNINSTALLER), "--help"], capture_output=True, text=True)
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        invalid_result = subprocess.run(
            ["bash", str(UNINSTALLER), "--instance", "../systemd"],
            check=False, capture_output=True, text=True,
        )
        self.assertNotEqual(invalid_result.returncode, 0)
        self.assertIn("valid --instance is required", invalid_result.stderr)


if __name__ == "__main__":
    unittest.main()
