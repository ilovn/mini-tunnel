import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "deploy" / "install-server.sh"


class InstallServerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.binary = self.root / "mini-tunnel"
        self.binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.binary.chmod(0o755)

    def tearDown(self):
        self.temp.cleanup()

    def run_installer(self, *arguments):
        return subprocess.run(
            ["bash", str(INSTALLER), "--binary", str(self.binary), *arguments],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_validate_only_checks_both_roles_without_writing_files(self):
        result = self.run_installer("--role", "both", "--validate-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Inputs valid. No files changed. Role: both", result.stdout)
        self.assertEqual(list(self.root.iterdir()), [self.binary])

    def test_public_coordinator_listener_requires_tls_files(self):
        result = self.run_installer(
            "--role", "coordinator", "--coordinator-listen", "0.0.0.0:8443", "--validate-only"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("require --tls-cert and --tls-key", result.stderr)

    def test_public_coordinator_listener_accepts_existing_tls_files(self):
        cert = self.root / "fullchain.pem"
        key = self.root / "privkey.pem"
        cert.write_text("certificate", encoding="utf-8")
        key.write_text("private key", encoding="utf-8")
        result = self.run_installer(
            "--role", "coordinator",
            "--coordinator-listen", "0.0.0.0:8443",
            "--tls-cert", str(cert), "--tls-key", str(key),
            "--setup-origin", "https://ilovn.github.io", "--validate-only",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_relay_listeners_validate_ports_and_are_loopback_by_default(self):
        result = self.run_installer("--role", "relay", "--validate-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('relay_listen=127.0.0.1:42001', INSTALLER.read_text(encoding="utf-8"))
        invalid = self.run_installer(
            "--role", "relay", "--udp-relay-listen", "0.0.0.0:70000", "--validate-only"
        )
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn("invalid UDP Relay listen endpoint", invalid.stderr)
        hostname = self.run_installer(
            "--role", "relay", "--relay-listen", "relay.example.net:42001", "--validate-only"
        )
        self.assertNotEqual(hostname.returncode, 0)
        self.assertIn("invalid TCP Relay listen endpoint", hostname.stderr)

    def test_installer_uses_protected_credentials_and_refuses_service_overwrite(self):
        source = INSTALLER.read_text(encoding="utf-8")
        self.assertIn("LoadCredential=relay-ticket-key:", source)
        self.assertIn("refusing to overwrite it", source)
        self.assertIn("Paste the Coordinator Relay ticket key (input hidden)", source)
        self.assertIn("chmod 0600", source)
        self.assertIn('install -d -o mini-tunnel-server -g mini-tunnel-server -m 0750 "$state_dir"', source)
        self.assertNotIn("0.0.0.0:42001\n", source)

    def test_installer_is_executable(self):
        self.assertTrue(os.access(INSTALLER, os.X_OK))


if __name__ == "__main__":
    unittest.main()
