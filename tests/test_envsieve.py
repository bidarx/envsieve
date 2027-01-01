"""Unit and CLI tests for envsieve v0.2.0."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from envsieve.cli import main
from envsieve.dotenv import lint_env_file, sync_env_example
from envsieve.scanner import format_scan_sarif, install_pre_commit_hook, scan_path


class TestEnvSieve(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_lint_clean_and_broken_env_including_unclosed_quote(self) -> None:
        clean = self.root / ".env.clean"
        clean.write_text('# comment\nPORT=8080\nAPP_NAME="My App"\n', encoding="utf-8")
        self.assertEqual(lint_env_file(clean), [])

        bad = self.root / ".env.bad"
        bad.write_text(
            "bad_name = hello world   \n"
            "PORT=8000\n"
            "PORT=9000\n"
            "BROKEN_LINE\n"
            'UNCLOSED="missing end quote\n',
            encoding="utf-8",
        )
        issues = lint_env_file(bad)
        rules = {i.rule_id for i in issues}
        self.assertTrue({"ENV001", "ENV002", "ENV003", "ENV004", "ENV005", "ENV006", "ENV007"}.issubset(rules))

    def test_sort_check_is_opt_in_and_resets_between_sections(self) -> None:
        env = self.root / ".env"
        env.write_text(
            "PORT=8080 # local\nexport APP_NAME=demo\nURL=localhost\n"
            "\nDB_NAME=demo\nDB_PORT=5432\n"
            "# Cache\nCACHE_PORT=11211\nCACHE_HOST=localhost\n",
            encoding="utf-8",
        )
        self.assertEqual(lint_env_file(env), [])
        issues = lint_env_file(env, sort_check=True)
        self.assertEqual([(i.rule_id, i.line) for i in issues], [("ENV008", 2), ("ENV008", 9)])
        self.assertIn("APP_NAME", issues[0].message)
        self.assertIn("PORT", issues[0].message)

    def test_cli_sort_warnings_are_local_to_each_file_and_non_fatal(self) -> None:
        first = self.root / ".env.first"
        second = self.root / ".env.second"
        first.write_text("Z=1\n", encoding="utf-8")
        second.write_text("B=2\nA=3\n", encoding="utf-8")
        output = io.StringIO()
        with redirect_stdout(output):
            code = main(["lint", "--sort-check", "--format", "json", str(first), str(second)])
        self.assertEqual(code, 0)
        issue, = json.loads(output.getvalue())
        self.assertEqual((issue["rule_id"], issue["severity"]), ("ENV008", "warning"))
        self.assertEqual((issue["file_path"], issue["line"]), (str(second), 2))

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
        ex_text = ex.read_text(encoding="utf-8")
        self.assertIn("API_KEY=", ex_text)
        self.assertNotIn("super_secret_123", ex_text)

    def test_scan_false_positive_reduction_ignore_and_sarif(self) -> None:
        (self.root / ".envsieveignore").write_text("ignored_fixtures.txt\n", encoding="utf-8")
        (self.root / "ignored_fixtures.txt").write_text("sk-proj-abcdefghijklmnopqrstuvwxyz123456\n", encoding="utf-8")
        src = self.root / "config.py"
        src.write_text(
            'REAL = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n'
            'DOC_AWS = "AKIAIOSFODNN7EXAMPLE"\n'
            'PLACEHOLDER = "sk-proj-placeholder_example_key_123456"\n'
            'DB = "postgresql://admin:mysecretpass@db.example.com:5432/app"\n',
            encoding="utf-8",
        )
        findings = scan_path(self.root)
        rules = {f.rule_id for f in findings}
        self.assertEqual(rules, {"SEC001", "SEC010"})
        sarif_raw = format_scan_sarif(findings)
        self.assertNotIn("mysecretpass", sarif_raw)
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz123456", sarif_raw)

    def test_staged_scan_and_pre_commit_hook_installer(self) -> None:
        subprocess.run(["git", "init"], cwd=str(self.root), check=True, capture_output=True)
        leaked = self.root / "staged.py"
        leaked.write_text('TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"\n', encoding="utf-8")
        subprocess.run(["git", "add", "staged.py"], cwd=str(self.root), check=True, capture_output=True)

        staged_findings = scan_path(self.root, staged_only=True)
        self.assertEqual(len(staged_findings), 1)
        self.assertEqual(staged_findings[0].rule_id, "SEC003")

        hook = install_pre_commit_hook(self.root)
        self.assertTrue(hook.is_file())
        self.assertIn("envsieve scan --staged", hook.read_text(encoding="utf-8"))

    def test_cli_exit_codes(self) -> None:
        env = self.root / ".env"
        env.write_text("PORT=8080\n", encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["lint", str(env)])
        self.assertEqual(code, 0)
        self.assertIn("PASS", buf.getvalue())

    def test_quoted_inline_comment_single_quote_and_staged_index_blob(self) -> None:
        # Quoted value followed by inline comment must NOT falsely trigger ENV007
        quoted_comment = self.root / ".env.qc"
        quoted_comment.write_text('APP_NAME="My App" # production display name\n', encoding="utf-8")
        self.assertEqual(lint_env_file(quoted_comment), [])

        # Single dangling quote MUST trigger ENV007
        dangling = self.root / ".env.dangling"
        dangling.write_text('BAD="\n', encoding="utf-8")
        self.assertIn("ENV007", {i.rule_id for i in lint_env_file(dangling)})

        # Refuses to overwrite source .env when --env == --example
        with self.assertRaises(ValueError):
            sync_env_example(quoted_comment, quoted_comment, write=True)

        # Staged scan reads the Git index blob, even if working tree was later cleaned!
        repo = self.root / "staged_repo"
        repo.mkdir()
        subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
        secret_file = repo / "app.py"
        secret_file.write_text('TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"\n', encoding="utf-8")
        subprocess.run(["git", "add", "app.py"], cwd=str(repo), check=True, capture_output=True)
        # Clean working tree WITHOUT re-staging — secret is STILL in git index!
        secret_file.write_text('TOKEN = ""\n', encoding="utf-8")
        staged_hits = scan_path(repo, staged_only=True)
        self.assertEqual(len(staged_hits), 1)
        self.assertEqual(staged_hits[0].rule_id, "SEC003")


if __name__ == "__main__":
    unittest.main()
