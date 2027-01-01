"""Command-line interface for envsieve."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from envsieve import __version__
from envsieve.dotenv import lint_env_file, sync_env_example
from envsieve.scanner import format_scan_sarif, install_pre_commit_hook, scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envsieve",
        description="Zero-dependency .env linter, .env.example syncer, git pre-commit hook, and local secret scanner.",
    )
    parser.add_argument("--version", action="version", version=f"envsieve {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_lint = sub.add_parser("lint", help="Lint one or more .env files.")
    p_lint.add_argument("files", nargs="*", default=[".env"], help="Path(s) to .env files (default: .env).")
    p_lint.add_argument(
        "--sort-check", action="store_true", help="Warn about keys out of alphabetical order within sections."
    )
    p_lint.add_argument("--format", choices=("text", "json"), default="text")

    p_sync = sub.add_parser("sync", help="Check or sync .env.example against .env (without values).")
    p_sync.add_argument("--env", default=".env", help="Source .env path (default: .env).")
    p_sync.add_argument("--example", default=".env.example", help="Target .env.example path (default: .env.example).")
    p_sync.add_argument("--write", action="store_true", help="Write a secret-free .env.example from .env.")
    p_sync.add_argument("--format", choices=("text", "json"), default="text")

    p_scan = sub.add_parser("scan", help="Scan a directory, file, or git-staged files for leaked secrets.")
    p_scan.add_argument("path", nargs="?", default=".", help="Path to scan (default: .).")
    p_scan.add_argument("--staged", action="store_true", help="Scan only git-staged files (fast pre-commit mode).")
    p_scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")

    p_hook = sub.add_parser("install-hook", help="Install a local git pre-commit hook for envsieve scan --staged.")
    p_hook.add_argument("repo", nargs="?", default=".", help="Git repository root (default: .).")
    p_hook.add_argument("--force", action="store_true", help="Overwrite an existing pre-commit hook.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "lint":
        all_issues = []
        for f in args.files:
            all_issues.extend(lint_env_file(f, sort_check=args.sort_check))
        if args.format == "json":
            print(json.dumps([i.to_dict() for i in all_issues], indent=2))
        else:
            if not all_issues:
                print(f"PASS: {len(args.files)} .env file(s) clean.")
            else:
                for i in all_issues:
                    print(f"{i.severity.upper():<7} {i.rule_id} {i.file_path}:{i.line} — {i.message}")
        return 1 if any(i.severity == "error" for i in all_issues) else 0

    if args.command == "sync":
        try:
            rep = sync_env_example(args.env, args.example, write=args.write)
        except (FileNotFoundError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.format == "json":
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            if rep.synced:
                print(f"Synced secret-free template to {rep.example_file}")
            elif not rep.has_drift:
                print("IN SYNC: .env and .env.example define the same keys.")
            else:
                if rep.missing_in_example:
                    print(f"Missing in {rep.example_file}: {', '.join(rep.missing_in_example)}")
                if rep.missing_in_env:
                    print(f"Missing in {rep.env_file}: {', '.join(rep.missing_in_env)}")
        return 1 if rep.has_drift else 0

    if args.command == "scan":
        try:
            findings = scan_path(args.path, staged_only=args.staged)
        except (FileNotFoundError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.format == "json":
            print(json.dumps([f.to_dict() for f in findings], indent=2))
        elif args.format == "sarif":
            print(format_scan_sarif(findings))
        else:
            if not findings:
                print("PASS: No secrets detected.")
            else:
                for f in findings:
                    print(f"ERROR   {f.rule_id} {f.file_path}:{f.line} — {f.kind} ({f.masked_match})")
                print(f"\nFound {len(findings)} potential secret(s).")
        return 1 if findings else 0

    if args.command == "install-hook":
        try:
            dest = install_pre_commit_hook(args.repo, force=args.force)
        except (FileNotFoundError, FileExistsError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(f"Installed pre-commit hook at {dest}")
        return 0

    return 2
