# repo-compliance

Generic, repo-agnostic reusable GitHub Actions workflows for enforcing repository compliance, branch rulesets, and private-to-public release escape guards.

## Reusable Workflows

- `.github/workflows/compliance-check.yml`: Evaluates branch rulesets, readable repository settings, and required workflow guards (`on-public.yml`, `compliance.yml`, `release.yml` `compliance-gate`). Hard-blocks public repositories on drift and reports `PENDING_PUBLIC` for rulesets on private repositories.
- `.github/workflows/on-public-sync.yml`: Dispatches centralized settings/ruleset reconciliation when a repository transitions from private to public.

## Optional Central Config Integration

Pass `secrets: inherit` with `GH_CONFIG_TOKEN` (and optionally `GH_CONFIG_REPO` / `COMPLIANCE_CONFIG_REPO`) to load per-repository rules from a private config repository; when omitted, baseline ruleset and workflow guard checks still apply.
