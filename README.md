# repo-compliance

Generic, repo-agnostic reusable GitHub Actions workflows for enforcing repository compliance, branch rulesets, and private-to-public release escape guards.

## Reusable Workflows

- `.github/workflows/compliance-check.yml`: Evaluates branch rulesets, readable repository settings, and required workflow guards (`on-public.yml`, `compliance.yml`, `release.yml` `compliance-gate`). Hard-blocks public repositories on drift and reports `PENDING_PUBLIC` for rulesets on private repositories.
- `.github/workflows/on-public-sync.yml`: Dispatches centralized settings/ruleset reconciliation when a repository transitions from private to public.

## Optional Central Config Integration

Pass `secrets: inherit` with `GH_CONFIG_TOKEN` (and optionally `GH_CONFIG_REPO` / `COMPLIANCE_CONFIG_REPO`) to load per-repository rules from a private config repository; when omitted, baseline ruleset and workflow guard checks still apply.

## Release Batching Modes (`workflow_standards.release_batching`)

`scripts/check_compliance.py` validates `auto-merge-release.yml` according to each repository's configured `release_batching.mode`:
- `immediate` (default): requires `auto-merge-release.yml` (merges `release-please--branches--main` when PR checks complete).
- `scheduled`: requires `auto-merge-release.yml` with a `schedule:` trigger and **no** `workflow_run:` trigger so commits batch until the scheduled release window (or manual `workflow_dispatch`).
- `manual`: forbids `workflow_run:` auto-merge in `auto-merge-release.yml` (human merges the Release PR).
