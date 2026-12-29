from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "quick-upgrade-peer-macos.sh"


class QuickUpgradePeerMacTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="mini-tunnel-quick-upgrade-mac-test-")
        self.root = Path(self.temp.name)
        self.fake_deploy = self.root / "deploy"
        self.fake_deploy.mkdir()
        shutil.copy2(SCRIPT, self.fake_deploy / SCRIPT.name)
        (self.fake_deploy / SCRIPT.name).chmod(0o755)
        self.download_log = self.root / "download.json"
        self.upgrade_log = self.root / "upgrade.json"
        (self.fake_deploy / "download-peer.sh").write_text(
            f"""#!{sys.executable}
import json, pathlib, sys
args = sys.argv[1:]
pathlib.Path({str(self.download_log)!r}).write_text(json.dumps(args))
output = pathlib.Path(args[args.index('--output-dir') + 1])
output.mkdir(parents=True)
binary = output / 'mini-tunnel'
binary.write_text('verified-prebuilt', encoding='ascii')
binary.chmod(0o755)
""",
            encoding="utf-8",
        )
        fake_python = self.root / "python3"
        fake_python.write_text(
            f"""#!{sys.executable}
import json, os, pathlib, sys
args = sys.argv[1:]
binary = pathlib.Path(args[args.index('--binary') + 1])
assert binary.read_text(encoding='ascii') == 'verified-prebuilt'
assert 'GITHUB_TOKEN' not in os.environ and 'GH_TOKEN' not in os.environ
assert os.environ.get('PYTHONDONTWRITEBYTECODE') == '1'
pathlib.Path({str(self.upgrade_log)!r}).write_text(json.dumps(args))
""",
            encoding="utf-8",
        )
        fake_sudo = self.root / "sudo"
        fake_sudo.write_text("#!/bin/sh\nexec \"$@\"\n", encoding="utf-8")
        fake_uname = self.root / "uname"
        fake_uname.write_text("#!/bin/sh\necho Darwin\n", encoding="utf-8")
        for executable in (self.fake_deploy / "download-peer.sh", fake_python, fake_sudo, fake_uname):
            executable.chmod(0o755)
        self.fake_bin = self.root / "bin"
        self.fake_bin.mkdir()
        for name in ("python3", "sudo", "uname"):
            (self.fake_bin / name).symlink_to(self.root / name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def run_script(self, *args: str, **extra_env: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = f"{self.fake_bin}{os.pathsep}{env['PATH']}"
        env["TMPDIR"] = str(self.root)
        env.update(extra_env)
        return subprocess.run(
            [str(self.fake_deploy / SCRIPT.name), *args],
            check=False,
            capture_output=True,
            text=True,
            env=env,
        )

    def test_downloads_verified_macos_binary_and_forwards_instance(self) -> None:
        result = self.run_script("--release", "latest", "--arch", "aarch64", "--instance", "office")
        self.assertEqual(result.returncode, 0, result.stderr)
        download_args = json.loads(self.download_log.read_text(encoding="utf-8"))
        self.assertEqual(
            download_args[:],
            [
                "--platform", "macos", "--release", "latest", "--arch", "aarch64",
                "--repo", "ilovn/mini-tunnel", "--output-dir", download_args[-1],
            ],
        )
        upgrade_args = json.loads(self.upgrade_log.read_text(encoding="utf-8"))
        self.assertEqual(upgrade_args[-2:], ["--instance", "office"])
        self.assertTrue(upgrade_args[upgrade_args.index("--binary") + 1].endswith("/download/mini-tunnel"))

    def test_requires_instance_and_never_accepts_unverified_binary_override(self) -> None:
        result = self.run_script("--release", "v1.2.3")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.download_log.exists())
        result = self.run_script("--instance", "office", "--binary", "/tmp/unverified")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.download_log.exists())
        self.assertFalse(self.upgrade_log.exists())


if __name__ == "__main__":
    unittest.main()
