<p align="center">
  <img src="assets/logo.svg" alt="envsieve logo" width="96" height="96">
</p>

# envsieve

> Zero-dependency `.env` linter, `.env.example` drift syncer, git pre-commit hook, and local secret leak scanner CLI.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies: None](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#installation)

<p align="center">
  <img src="assets/demo.gif" alt="envsieve terminal demo" width="760">
</p>

**Product Site:** https://bidarx.github.io/envsieve/

**envsieve** keeps `.env` files clean, keeps `.env.example` in sync without leaking values, and blocks accidental secret commits locally or in CI—using only the Python 3.10+ standard library.

> **Secret Safety:** `envsieve` never prints raw matched secret values in text, JSON, or SARIF output—every finding is masked (`abcd...wxyz`).

## Features

- **`envsieve lint`**: Checks `.env` syntax, duplicate keys, `UPPER_SNAKE_CASE`, spaces around `=`, unquoted spaces, trailing whitespace, and unclosed quotes (`ENV001`–`ENV007`).
- **`envsieve sync`**: Reports missing keys between `.env` and `.env.example`, and with `--write` regenerates a secret-free `.env.example` preserving comments.
- **`envsieve scan [--staged]`**: Scans directories or git-staged files (`SEC001`–`SEC010`) with false-positive filtering (docs examples, placeholders, `.envsieveignore`, `# envsieve:ignore`) and **SARIF 2.1.0** export.
- **`envsieve install-hook`**: Installs a local `.git/hooks/pre-commit` hook in one command (also includes `.pre-commit-hooks.yaml`).

## Quick Start

```bash
pip install .
envsieve lint .env
envsieve lint --sort-check .env
envsieve sync --env .env --example .env.example --write
envsieve scan --staged
envsieve install-hook
envsieve scan . --format sarif > envsieve.sarif
```

`lint --sort-check` adds an `ENV008` warning when a key belongs before the
previous key (ignoring case). Blank lines and full-line comments start new
sections. The check never rewrites the file, and warnings alone exit with 0.

## Comparison With Related Tools

| Capability | `envsieve` | `gitleaks` | `dotenv-linter` |
|---|---|---|---|
| Runtime | Python 3.10+ stdlib (zero deps) | Go binary | Rust binary |
| `.env` syntax linting | Yes | No | Yes |
| Safe `.env.example` sync | Yes | No | No |
| Secret scanning + SARIF | Yes (workspace & staged) | Yes (deep git history) | No |

## If a real secret is detected

Revoke or rotate the exposed credential with its provider first. Removing it from the current file does not invalidate the credential or remove it from Git history. Check relevant access logs, replace the local value, and rerun the scanner. Keep actual credentials out of issue reports and `.env.example`.

## Known Limitations
- `envsieve scan` inspects working-tree and staged files rather than rewriting or traversing historical git commits (use `gitleaks` or `trufflehog` for full historical commit forensics).

## License

MIT License — see [LICENSE](LICENSE).
