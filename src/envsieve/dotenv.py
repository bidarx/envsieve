"""Dotenv parser, syntax linter, and safe .env.example sync utilities."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
VALID_KEY_CHARS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class LintIssue:
    rule_id: str
    severity: str
    file_path: str
    line: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SyncReport:
    env_file: str
    example_file: str
    missing_in_example: list[str] = field(default_factory=list)
    missing_in_env: list[str] = field(default_factory=list)
    synced: bool = False

    @property
    def has_drift(self) -> bool:
        return bool(self.missing_in_example or self.missing_in_env)

    def to_dict(self) -> dict[str, Any]:
        return {
            "env_file": self.env_file,
            "example_file": self.example_file,
            "has_drift": self.has_drift,
            "missing_in_example": self.missing_in_example,
            "missing_in_env": self.missing_in_env,
            "synced": self.synced,
        }


def parse_env_keys(path: Path) -> list[str]:
    """Return ordered list of keys defined in a .env file."""
    keys: list[str] = []
    if not path.is_file():
        return keys
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].strip()
        if "=" not in stripped:
            continue
        key = stripped.split("=", 1)[0].strip()
        if key:
            keys.append(key)
    return keys


def lint_env_file(file_path: str | Path, *, sort_check: bool = False) -> list[LintIssue]:
    """Lint a .env file, optionally checking alphabetical key order within sections."""
    path = Path(file_path)
    pstr = str(path)
    if not path.is_file():
        return [LintIssue("ENV001", "error", pstr, 0, f"File not found: {pstr}")]

    issues: list[LintIssue] = []
    seen_keys: dict[str, int] = {}
    previous_key: str | None = None

    for idx, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        if raw.endswith((" ", "\t")):
            issues.append(LintIssue("ENV006", "warning", pstr, idx, "Trailing whitespace detected."))

        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            previous_key = None
            continue

        body = stripped[7:].lstrip() if stripped.startswith("export ") else stripped
        if "=" not in body:
            issues.append(LintIssue("ENV001", "error", pstr, idx, "Missing '=' separator in assignment."))
            continue

        raw_key, raw_val = body.split("=", 1)
        if raw_key != raw_key.strip() or (raw_val.startswith(" ") and not raw_val.strip().startswith(('"', "'"))):
            issues.append(
                LintIssue("ENV004", "warning", pstr, idx, "Avoid spaces around '=' in .env assignments.")
            )

        key = raw_key.strip()
        val = raw_val.strip()

        if not VALID_KEY_CHARS_RE.match(key):
            issues.append(LintIssue("ENV001", "error", pstr, idx, f"Invalid variable name '{key}'."))
            continue

        if sort_check:
            if previous_key is not None and key.casefold() < previous_key.casefold():
                issues.append(
                    LintIssue(
                        "ENV008",
                        "warning",
                        pstr,
                        idx,
                        f"Key '{key}' should come before '{previous_key}' in this section.",
                    )
                )
            previous_key = key

        if key in seen_keys:
            issues.append(
                LintIssue(
                    "ENV002",
                    "error",
                    pstr,
                    idx,
                    f"Duplicate key '{key}' (previously defined on line {seen_keys[key]}).",
                )
            )
        else:
            seen_keys[key] = idx

        if not KEY_RE.match(key):
            issues.append(
                LintIssue("ENV003", "warning", pstr, idx, f"Key '{key}' should be UPPER_SNAKE_CASE.")
            )

        if val.startswith(('"', "'")):
            q = val[0]
            # Strip trailing inline comment outside closing quote: KEY="val" # note
            closed = False
            escaped = False
            for i in range(1, len(val)):
                ch = val[i]
                if escaped:
                    escaped = False
                    continue
                if ch == "\\" and q == '"':
                    escaped = True
                    continue
                if ch == q:
                    remainder = val[i + 1 :].strip()
                    if not remainder or remainder.startswith("#"):
                        closed = True
                    break
            if not closed:
                issues.append(
                    LintIssue("ENV007", "error", pstr, idx, f"Unclosed quote in value for '{key}'.")
                )
        elif val:
            # Ignore inline comments after unquoted value
            uncommented = val.split(" #", 1)[0].strip()
            if " " in uncommented:
                issues.append(
                    LintIssue(
                        "ENV005",
                        "warning",
                        pstr,
                        idx,
                        f"Value for '{key}' contains spaces and should be quoted.",
                    )
                )

    return issues


def render_safe_example(env_path: Path) -> str:
    """Generate a secret-free .env.example template preserving comments and blank lines."""
    out_lines: list[str] = []
    for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(raw.rstrip())
            continue
        prefix = "export " if stripped.startswith("export ") else ""
        body = stripped[7:].lstrip() if prefix else stripped
        if "=" in body:
            key = body.split("=", 1)[0].strip()
            if key:
                out_lines.append(f"{prefix}{key}=")
    return "\n".join(out_lines) + "\n"


def sync_env_example(
    env_path: str | Path,
    example_path: str | Path,
    *,
    write: bool = False,
) -> SyncReport:
    """Compare .env and .env.example; optionally write a safe .env.example."""
    ep = Path(env_path)
    ex = Path(example_path)
    if not ep.is_file():
        raise FileNotFoundError(f"Env file not found: {ep}")

    env_keys = list(dict.fromkeys(parse_env_keys(ep)))
    ex_keys = list(dict.fromkeys(parse_env_keys(ex))) if ex.is_file() else []

    missing_in_example = [k for k in env_keys if k not in ex_keys]
    missing_in_env = [k for k in ex_keys if k not in env_keys]

    report = SyncReport(
        env_file=str(ep),
        example_file=str(ex),
        missing_in_example=missing_in_example,
        missing_in_env=missing_in_env,
        synced=False,
    )

    if write:
        if ep.resolve() == ex.resolve():
            raise ValueError("Refusing to overwrite source .env file with empty template.")
        ex.write_text(render_safe_example(ep), encoding="utf-8")
        report.synced = True
        report.missing_in_example = []
        report.missing_in_env = []

    return report
