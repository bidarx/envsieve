# Changelog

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
