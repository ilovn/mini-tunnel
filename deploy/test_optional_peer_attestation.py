from __future__ import annotations

import os
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "verify-peer-attestation-optional.sh"


class OptionalPeerAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="mini-tunnel-optional-attestation-")
        self.root = Path(self.temp.name)
        self.deploy = self.root / "deploy"
        self.deploy.mkdir()
        shutil.copy2(SCRIPT, self.deploy / SCRIPT.name)
        self.arguments_file = self.root / "arguments.json"
        (self.deploy / "verify-peer-attestation.sh").write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "open(os.environ['ARGUMENTS_FILE'], 'w').write(json.dumps(sys.argv[1:]))\n"
            "raise SystemExit(int(os.environ.get('VERIFY_EXIT', '0')))\n",
            encoding="utf-8",
        )
        (self.deploy / "verify-peer-attestation.sh").chmod(0o755)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name in ("bash", "dirname", "python3"):
            executable = shutil.which(name)
            if executable:
                (self.bin / name).symlink_to(executable)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def run_helper(self, *, gh_mode: str = "missing", verify_exit: int = 0) -> subprocess.CompletedProcess[str]:
        gh = self.bin / "gh"
        gh.unlink(missing_ok=True)
        if gh_mode != "missing":
            gh.write_text(
                "#!/bin/sh\n"
                "[ \"$1 $2 $3\" = 'attestation verify --help' ] && "
                + ("exit 0\n" if gh_mode == "supported" else "exit 1\n"),
                encoding="utf-8",
            )
            gh.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = str(self.bin)
        env["ARGUMENTS_FILE"] = str(self.arguments_file)
        env["VERIFY_EXIT"] = str(verify_exit)
        return subprocess.run(
            ["bash", str(self.deploy / SCRIPT.name), "archive.tar.gz", "ilovn/mini-tunnel",
             "release.yml", "refs/tags/v1.2.3", "0" * 40],
            check=False, capture_output=True, text=True, env=env,
        )

    def test_missing_or_unsupported_gh_warns_and_succeeds(self) -> None:
        for mode in ("missing", "unsupported"):
            with self.subTest(mode=mode):
                result = self.run_helper(gh_mode=mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Sigstore provenance was not verified", result.stderr)
                self.assertFalse(self.arguments_file.exists())

    def test_release_downloader_uses_optional_wrapper_instead_of_gh_preflight(self) -> None:
        downloader = (ROOT / "download-peer.sh").read_text(encoding="utf-8")
        self.assertIn("verify-peer-attestation-optional.sh", downloader)
        self.assertNotIn('command -v gh >/dev/null || die', downloader)

    def test_supported_gh_runs_strict_verifier_and_preserves_failure(self) -> None:
        result = self.run_helper(gh_mode="supported", verify_exit=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(
            json.loads(self.arguments_file.read_text(encoding="utf-8")),
            ["archive.tar.gz", "ilovn/mini-tunnel", "release.yml", "refs/tags/v1.2.3", "0" * 40],
        )


if __name__ == "__main__":
    unittest.main()
