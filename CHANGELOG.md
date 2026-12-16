# Changelog

## [0.2.1] - 2026-12-16
### Fixed
- Fixed --staged security gap by scanning staged Git index blobs (git show :path) instead of working-tree files.
- Fixed false-positive ENV007 on quoted .env values with trailing # comments and caught single dangling quotes.
- Added safety guard refusing sync --write when --env and --example resolve to the same file, plus portable pre-commit hook invocation.
- Configured uff, mypy --strict, and optional [dev] dependencies (zero runtime dependencies preserved).

## [0.2.0] - 2026-12-14
### Added
- `ENV007` unclosed quote detection in `.env` linter.
- `--staged` mode (`envsieve scan --staged`) for fast git pre-commit secret scanning.
- `envsieve install-hook` command + `.pre-commit-hooks.yaml` for standard `pre-commit` integration.
- False-positive reduction (AWS docs example key, placeholder/dummy tokens, `.envsieveignore` file).
- Project logo (`assets/logo.svg`) and package-build CI job.

## [0.1.0] - 2026-12-14
### Added
- Initial release: `.env` linter (`ENV001`–`ENV006`), safe `.env.example` syncer, and secret scanner (`SEC001`–`SEC010`) with SARIF 2.1.0 output.
