# envsieve

> Zero-dependency `.env` linter, `.env.example` drift syncer, and local secret leak scanner CLI.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies: None](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#installation)

**envsieve** keeps environment configuration clean and prevents accidental secret leaks in one lightweight, zero-dependency Python CLI.

## Features

- **`envsieve lint`**: Validates `.env` syntax, duplicate keys, `UPPER_SNAKE_CASE` naming, spacing around `=`, unquoted values with spaces, and trailing whitespace (`ENV001`–`ENV006`).
- **`envsieve sync`**: Detects key drift between `.env` and `.env.example`, and with `--write` generates a clean, secret-free `.env.example` preserving comments and section layout.
- **`envsieve scan`**: Recursively scans local files for leaked API keys, tokens, private keys, and database URLs with credentials (`SEC001`–`SEC010`). Masks all values in output, supports inline `# envsieve:ignore`, and exports **SARIF 2.1.0** for GitHub Code Scanning.

## Installation

```bash
pip install .
```

Or run directly:

```bash
PYTHONPATH=src python -m envsieve --help
```

## Usage Examples

### Lint `.env` files
```bash
envsieve lint .env .env.local
```

### Check or regenerate `.env.example` safely
```bash
envsieve sync --env .env --example .env.example
envsieve sync --env .env --example .env.example --write
```

### Scan repository for leaked secrets (with SARIF for CI)
```bash
envsieve scan .
envsieve scan . --format sarif > envsieve.sarif
```

### Example Scan Output
```text
ERROR   SEC001 config.py:1 — OpenAI API Key (sk-p...3456)
ERROR   SEC010 config.py:3 — Database URL With Credentials (post.../app)

Found 2 potential secret(s).
```

## Development & Testing

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
