from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path


SCRIPT = Path(__file__).parent / "systemd" / "backup-coordinator-postgres.py"
SNAPSHOT = b'{"schema_version":1,"networks":[]}'
DATABASE_URL = "postgresql://backup-secret@example.invalid/mini_tunnel"


class CoordinatorPostgresBackupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="mini-tunnel-postgres-backup-")
        self.root = Path(self.temp.name)
        self.backup_dir = self.root / "backups"
        self.binary = self.root / "mini-tunnel"
        self.argv_log = self.root / "argv.jsonl"
        self._write_fake_cli()
        self.env = os.environ.copy()
        self.env.update(
            {
                "MINI_TUNNEL_COORDINATOR_DATABASE_URL": DATABASE_URL,
                "MINI_TUNNEL_BACKUP_DIR": str(self.backup_dir),
                "MINI_TUNNEL_BACKUP_KEEP": "14",
                "MINI_TUNNEL_BIN": str(self.binary),
                "FAKE_ARGV_LOG": str(self.argv_log),
            }
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _write_fake_cli(self) -> None:
        self.binary.write_text(
            """#!/usr/bin/env python3
import json
import os
import sys
import time
from pathlib import Path

Path(os.environ['FAKE_ARGV_LOG']).open('a').write(json.dumps(sys.argv[1:]) + '\\n')
command = sys.argv[2]
if command == 'export-state-from-postgres':
    if marker := os.environ.get('FAKE_EXPORT_MARKER'):
        Path(marker).write_text('started')
    time.sleep(float(os.environ.get('FAKE_EXPORT_DELAY', '0')))
    if os.environ.get('FAKE_EXPORT_FAIL'):
        print(os.environ['MINI_TUNNEL_COORDINATOR_DATABASE_URL'], file=sys.stderr)
        raise SystemExit(2)
    output = Path(sys.argv[sys.argv.index('--output') + 1])
    output.write_bytes(os.environ.get('FAKE_PAYLOAD', '{"schema_version":1,"networks":[]}').encode())
    output.chmod(int(os.environ.get('FAKE_MODE', '384')))
elif command == 'verify-state':
    if os.environ.get('FAKE_VERIFY_FAIL'):
        raise SystemExit(3)
    source = Path(sys.argv[sys.argv.index('--state-file') + 1])
    json.loads(source.read_text())
else:
    raise SystemExit(4)
""",
            encoding="utf-8",
        )
        self.binary.chmod(0o700)

    def run_backup(self, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            env=self.env if env is None else env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def published_backups(self) -> list[Path]:
        if not self.backup_dir.exists():
            return []
        return sorted(path for path in self.backup_dir.iterdir() if path.name.startswith("coordinator-"))

    def test_publishes_verified_owner_only_snapshot_and_checksum(self) -> None:
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("backup-secret", result.stdout + result.stderr)
        self.assertNotIn("backup-secret", " ".join(result.args))
        backups = self.published_backups()
        self.assertEqual(len(backups), 1)
        backup = backups[0]
        snapshot = backup / "coordinator-state.json"
        checksum = backup / "coordinator-state.json.sha256"
        self.assertEqual(
            {path.name for path in backup.iterdir()},
            {"coordinator-state.json", "coordinator-state.json.sha256"},
        )
        self.assertEqual(snapshot.read_bytes(), SNAPSHOT)
        self.assertEqual(checksum.read_text(encoding="ascii"), f"{hashlib.sha256(SNAPSHOT).hexdigest()}  coordinator-state.json\n")
        self.assertEqual(snapshot.stat().st_mode & 0o777, 0o600)
        self.assertEqual(checksum.stat().st_mode & 0o777, 0o600)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o700)
        argv = [json.loads(line) for line in self.argv_log.read_text().splitlines()]
        self.assertEqual([entry[1] for entry in argv], ["export-state-from-postgres", "verify-state"])
        self.assertTrue(all("backup-secret" not in " ".join(entry) for entry in argv))
        self.assertTrue(all(".staging-" in entry[-1] for entry in argv))

    def test_export_failure_is_sanitized_and_publishes_nothing(self) -> None:
        env = self.env | {"FAKE_EXPORT_FAIL": "1"}
        result = self.run_backup(env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("snapshot export command failed", result.stderr)
        self.assertNotIn("backup-secret", result.stdout + result.stderr)
        self.assertEqual(self.published_backups(), [])
        self.assertEqual(list(self.backup_dir.glob(".staging-*")), [])

    def test_verification_failure_is_not_published(self) -> None:
        result = self.run_backup(self.env | {"FAKE_VERIFY_FAIL": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("snapshot verification command failed", result.stderr)
        self.assertEqual(self.published_backups(), [])
        self.assertEqual(list(self.backup_dir.glob(".staging-*")), [])

    def test_invalid_state_and_unsafe_export_permissions_are_not_published(self) -> None:
        for override in (
            {"FAKE_PAYLOAD": "not-json"},
            {"FAKE_MODE": str(0o644)},
        ):
            with self.subTest(override=override):
                result = self.run_backup(self.env | override)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.published_backups(), [])
                self.assertEqual(list(self.backup_dir.glob(".staging-*")), [])

    def test_refuses_insecure_backup_directory(self) -> None:
        self.backup_dir.mkdir(mode=0o700)
        self.backup_dir.chmod(0o755)
        result = self.run_backup()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("mode 0700", result.stderr)
        self.assertEqual(self.published_backups(), [])

    def test_requires_database_url_without_echoing_any_value(self) -> None:
        env = self.env.copy()
        env.pop("MINI_TUNNEL_COORDINATOR_DATABASE_URL")
        result = self.run_backup(env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("required environment variable", result.stderr)
        self.assertNotIn("backup-secret", result.stdout + result.stderr)
        self.assertEqual(self.published_backups(), [])

    def test_removes_only_exact_stale_staging_directories(self) -> None:
        self.backup_dir.mkdir(mode=0o700)
        stale = self.backup_dir / ".staging-abcdefgh"
        stale.mkdir(mode=0o700)
        (stale / "partial").write_text("discard after a previous interrupted run")
        unrelated = self.backup_dir / ".staging-not-managed"
        unrelated.mkdir(mode=0o700)
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(stale.exists())
        self.assertTrue(unrelated.is_dir())
        self.assertEqual(len(self.published_backups()), 1)

    def test_retention_prunes_only_old_managed_backups(self) -> None:
        self.backup_dir.mkdir(mode=0o700)
        names = [
            "coordinator-20200101T000000Z-10-aaaaaaaa",
            "coordinator-20210101T000000Z-11-bbbbbbbb",
        ]
        for name in names:
            path = self.backup_dir / name
            path.mkdir(mode=0o700)
            (path / "coordinator-state.json").write_bytes(b"old")
        unrelated = self.backup_dir / "coordinator-not-a-managed-backup"
        unrelated.mkdir(mode=0o700)
        (unrelated / "keep").write_text("preserve")
        result = self.run_backup(self.env | {"MINI_TUNNEL_BACKUP_KEEP": "2"})
        self.assertEqual(result.returncode, 0, result.stderr)
        backups = self.published_backups()
        managed = [path for path in backups if path.name.startswith("coordinator-20")]
        self.assertEqual(len(managed), 2)
        self.assertFalse((self.backup_dir / names[0]).exists())
        self.assertTrue((self.backup_dir / names[1]).exists())
        self.assertEqual((unrelated / "keep").read_text(), "preserve")

    def test_concurrent_backup_is_rejected_by_directory_lock(self) -> None:
        marker = self.root / "export-started"
        env = self.env | {"FAKE_EXPORT_MARKER": str(marker), "FAKE_EXPORT_DELAY": "1.5"}
        first = subprocess.Popen(
            [sys.executable, str(SCRIPT)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        deadline = time.monotonic() + 5
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(marker.exists(), "first backup did not reach export")
        second = self.run_backup()
        first_stdout, first_stderr = first.communicate(timeout=10)
        self.assertEqual(first.returncode, 0, first_stderr)
        self.assertNotEqual(second.returncode, 0)
        self.assertIn("already running", second.stderr)
        self.assertEqual(len(self.published_backups()), 1)


if __name__ == "__main__":
    unittest.main()
