# Agent Guidelines (`repo-compliance`)

- **Generic & Repo-Agnostic**: Reusable workflows (`.github/workflows/compliance-check.yml`, `on-public-sync.yml`, `weekly-base-rebuild.yml`) and `scripts/check_compliance.py` MUST remain repo-agnostic with optional central config integration (`GH_CONFIG_TOKEN` + `GH_CONFIG_REPO`).
- **Cross-Platform Paths Mandatory**: Use `pathlib.Path` and forward slashes (`/`). Never write hardcoded Windows backslash paths in source code, scripts, configs, or tests.
- **CLI Ergonomics**: Keep `-ha` / `--help-agent` (<500 tokens), `-V` / `--version`, `--json` (pure JSON on `stdout`, diagnostics on `stderr`), and standard exit codes (`0`=OK, `1`=Drift/Failure, `2`=Usage/Config) working on `scripts/check_compliance.py`.
- **Fail-Closed Public Compliance**: Public repositories MUST hard-block on ruleset, workflow, or engineering standards drift.
- **Verification**: Run `uv run pytest -v` and `python scripts/check_compliance.py -ha` before committing. Use Conventional Commits and never chain `git add` and `git commit`.

## OSS Prior Art & Community Standards
Before authoring a plan or designing a new subsystem/service/CLI, survey existing OSS standards, RFCs, and reference implementations (e.g., `actionlint`, `clig.dev`, GitHub Rulesets API, OpenSpec). Plans and OpenSpec proposals MUST include an `## OSS Prior Art & Community Standards` section covering what OSS is adopted or wrapped, which community patterns a custom design inherits, and why re-invention was avoided.
