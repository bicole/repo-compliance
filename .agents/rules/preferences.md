---
trigger: model_decision
description: Repo-specific preferences for repo-compliance.
---

# Repository Preferences (`repo-compliance`)

- **Cross-Platform Paths**: Use `pathlib.Path` and forward slashes (`/`).
- **Compliance Findings**: Prefer clear, actionable `CheckFinding` messages that state both what failed and which config key/file controls it.
