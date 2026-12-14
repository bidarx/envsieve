"""Unit and CLI tests for envsieve."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from envsieve.cli import main
from envsieve.dotenv import lint_env_file, sync_env_example
from envsieve.scanner import format_scan_sarif, scan_path


class TestEnvSieve(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_lint_clean_and_broken_env(self) -> None:
        clean = self.root / ".env.clean"
        clean.write_text('# comment\nPORT=8080\nAPP_NAME="My App"\n', encoding="utf-8")
        self.assertEqual(lint_env_file(clean), [])

        bad = self.root / ".env.bad"
        bad.write_text(
            "bad_name = hello world   \n"
            "PORT=8000\n"
            "PORT=9000\n"
            "BROKEN_LINE\n",
            encoding="utf-8",
        )
        issues = lint_env_file(bad)
        rules = {i.rule_id for i in issues}
        self.assertTrue({"ENV001", "ENV002", "ENV003", "ENV004", "ENV005", "ENV006"}.issubset(rules))

    def test_sync_detects_drift_and_writes_safe_example(self) -> None:
        env = self.root / ".env"
        ex = self.root / ".env.example"
        env.write_text("# App\nAPI_KEY=super_secret_123\nPORT=3000\n", encoding="utf-8")
        ex.write_text("PORT=\nOLD_KEY=\n", encoding="utf-8")

        drift = sync_env_example(env, ex, write=False)
        self.assertTrue(drift.has_drift)
        self.assertEqual(drift.missing_in_example, ["API_KEY"])
        self.assertEqual(drift.missing_in_env, ["OLD_KEY"])

        synced = sync_env_example(env, ex, write=True)
        self.assertTrue(synced.synced)
        self.assertFalse(synced.has_drift)
        ex_text = ex.read_text(encoding="utf-8")
        self.assertIn("API_KEY=", ex_text)
        self.assertNotIn("super_secret_123", ex_text)

    def test_scan_secrets_ignore_comment_and_sarif(self) -> None:
        src = self.root / "config.py"
        src.write_text(
            'KEY = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n'
            'IGNORED = "AKIAIOSFODNN7EXAMPLE"  # envsieve:ignore\n'
            'DB = "postgresql://admin:mysecretpass@db.example.com:5432/app"\n',
            encoding="utf-8",
        )
        findings = scan_path(self.root)
        rules = {f.rule_id for f in findings}
        self.assertEqual(rules, {"SEC001", "SEC010"})
        sarif = json.loads(format_scan_sarif(findings))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)
        self.assertNotIn("mysecretpass", json.dumps(sarif))

    def test_cli_exit_codes(self) -> None:
        env = self.root / ".env"
        env.write_text("PORT=8080\n", encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["lint", str(env)])
        self.assertEqual(code, 0)
        self.assertIn("PASS", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
