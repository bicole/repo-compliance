# Agent Guidelines (`repo-compliance`)

- **Verification**: Run `uv run pytest -q` and `python -m py_compile scripts/check_compliance.py` before committing. Use Conventional Commits and never chain `git add` and `git commit`.
- **Git Hooks (Mandatory)**: Ensure repo hooks are active (`git config core.hooksPath .githooks`) before committing—especially in fresh, remote, or sandboxed checkouts where Git does not enable `.githooks/` automatically. If hooks cannot run in your environment, manually run `actionlint -ignore 'label .* is unknown' .github/workflows/*.yml` whenever workflow files are edited.
- **On-Demand Repo Rules** (load when working on the corresponding area):
  - [policies.md](.agents/rules/policies.md) — Mandatory invariants: compliance validation gates, `release_batching` enforcement, and `actionlint` parity.
  - [preferences.md](.agents/rules/preferences.md) — Configurable preferences: cross-platform paths and test matrix expectations.
