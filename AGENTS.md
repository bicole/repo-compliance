# Agent Guidelines (`repo-compliance`)

- **Verification**: Run `uv run pytest -q` and `python -m py_compile scripts/check_compliance.py` before committing. Use Conventional Commits and never chain `git add` and `git commit`.
- **On-Demand Repo Rules** (load when working on the corresponding area):
  - [policies.md](.agents/rules/policies.md) — Mandatory invariants: compliance validation gates, `release_batching` enforcement, and `actionlint` parity.
  - [preferences.md](.agents/rules/preferences.md) — Configurable preferences: cross-platform paths and test matrix expectations.
