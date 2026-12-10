---
trigger: model_decision
description: Mandatory repository policies for repo-compliance.
---

# Repository Policies (`repo-compliance`)

- **Release Batching Validation**: `scripts/check_compliance.py` MUST validate `auto-merge-release.yml` against `workflow_standards.release_batching.mode` (`immediate`, `scheduled`, `manual`).
- **Central Config Fallback**: When `GH_CONFIG_TOKEN` / `GH_CONFIG_REPO` are omitted, `BASELINE_CONFIG` in `scripts/check_compliance.py` must remain valid and safe.
- **Reusable Workflow Compatibility**: Keep `compliance-check.yml`, `on-public-sync.yml`, and `weekly-base-rebuild.yml` repo-agnostic and compatible with both `ubuntu:20.04` and `ubuntu:24.04`.
