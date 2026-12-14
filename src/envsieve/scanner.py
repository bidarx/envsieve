"""Local workspace secret leak scanner with masked reporting and SARIF 2.1.0 output."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from envsieve import __version__

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    "target",
}

SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".zip", ".tar", ".gz",
    ".exe", ".dll", ".so", ".dylib", ".pyc", ".pdf", ".mp4", ".mp3", ".glb",
    ".lock",
}

SCAN_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("SEC001", "OpenAI API Key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("SEC002", "Anthropic API Key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("SEC003", "GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("SEC004", "GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("SEC005", "AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC006", "Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("SEC007", "Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("SEC008", "Stripe Live Key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("SEC009", "Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "SEC010",
        "Database URL With Credentials",
        re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:[^@\s/]{6,}@[^\s]+"),
    ),
)


@dataclass(frozen=True)
class SecretFinding:
    rule_id: str
    kind: str
    file_path: str
    line: int
    masked_match: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def mask_match(text: str) -> str:
    s = text.strip()
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}...{s[-4:]}"


def scan_path(target: str | Path, max_file_bytes: int = 1_000_000) -> list[SecretFinding]:
    """Recursively scan a file or directory for leaked secrets."""
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan path not found: {root}")

    files = [root] if root.is_file() else sorted(root.rglob("*"))
    findings: list[SecretFinding] = []

    for path in files:
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in SKIP_EXTS:
            continue
        try:
            if path.stat().st_size > max_file_bytes:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue

        text = raw.decode("utf-8", errors="replace")
        rel = str(path.relative_to(root)) if root.is_dir() else str(path)

        for line_no, line in enumerate(text.splitlines(), start=1):
            if "envsieve:ignore" in line:
                continue
            for rule_id, kind, pattern in SCAN_RULES:
                for match in pattern.finditer(line):
                    findings.append(
                        SecretFinding(
                            rule_id=rule_id,
                            kind=kind,
                            file_path=rel,
                            line=line_no,
                            masked_match=mask_match(match.group(0)),
                        )
                    )

    return findings


def format_scan_sarif(findings: list[SecretFinding]) -> str:
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "envsieve",
                        "version": __version__,
                        "informationUri": "https://github.com/bidarx/envsieve",
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": "error",
                        "message": {"text": f"Potential {f.kind} detected ({f.masked_match})."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                                    "region": {"startLine": f.line},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }
    return json.dumps(sarif, indent=2)
