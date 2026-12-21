from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from scripts.check_compliance import (
    GitHubClient,
    evaluate_repo,
    evaluate_workflow_standards,
    load_effective_config,
)


class FakeClient(GitHubClient):
    def __init__(self, responses: dict[tuple[str, str], tuple[int, Any]]) -> None:
        super().__init__(token="test")
        self.responses = responses

    def request(self, method: str, path: str) -> tuple[int, Any]:
        return self.responses.get((method, path), (404, {"message": "not found"}))


def test_baseline_private_defers_ruleset(tmp_path: Path) -> None:
    cfg, has_central = load_effective_config(None, "demo")
    assert not has_central
    client = FakeClient({("GET", "/repos/bicole/demo"): (200, {"private": True})})
    rep = evaluate_repo(client, "bicole", cfg, has_central_config=has_central)
    assert not rep.has_failures
    assert any(f.category == "ruleset" and f.status == "PENDING_PUBLIC" for f in rep.findings)


def test_baseline_public_hard_blocks_without_ruleset() -> None:
    cfg, has_central = load_effective_config(None, "demo")
    client = FakeClient(
        {
            ("GET", "/repos/bicole/demo"): (200, {"private": False}),
            ("GET", "/repos/bicole/demo/rulesets"): (200, []),
        }
    )
    rep = evaluate_repo(client, "bicole", cfg, has_central_config=has_central)
    assert rep.has_failures
    assert any(f.category == "ruleset" and f.status == "DRIFT" for f in rep.findings)


def test_central_config_overrides_required_checks(tmp_path: Path) -> None:
    (tmp_path / "repos").mkdir()
    (tmp_path / "defaults.yml").write_text(
        yaml.safe_dump(
            {
                "repo_settings": {"allow_auto_merge": True},
                "ruleset": {
                    "name": "Require all CI checks on main",
                    "enforcement": "active",
                    "base_required_checks": ["compliance / Repo Compliance"],
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "repos" / "demo.yml").write_text(
        yaml.safe_dump({"required_checks": ["Test"]}),
        encoding="utf-8",
    )
    cfg, has_central = load_effective_config(tmp_path, "demo")
    assert has_central
    assert cfg["ruleset"]["effective_required_checks"] == ["compliance / Repo Compliance", "Test"]

    client = FakeClient(
        {
            ("GET", "/repos/bicole/demo"): (200, {"private": False}),
            ("GET", "/repos/bicole/demo/rulesets"): (200, [{"id": 1, "name": "Require all CI checks on main"}]),
            ("GET", "/repos/bicole/demo/rulesets/1"): (
                200,
                {
                    "enforcement": "active",
                    "rules": [
                        {
                            "type": "required_status_checks",
                            "parameters": {
                                "required_status_checks": [
                                    {"context": "compliance / Repo Compliance"},
                                    {"context": "Test"},
                                ]
                            },
                        }
                    ],
                },
            ),
        }
    )
    rep = evaluate_repo(client, "bicole", cfg, has_central_config=has_central)
    assert not rep.has_failures


def test_workflow_standards_check(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on: [pull_request]\njobs: {}\n", encoding="utf-8")
    (wf / "release.yml").write_text(
        "on: [push]\njobs:\n  compliance-gate:\n    uses: bicole/repo-compliance/.github/workflows/compliance-check.yml@main\n",
        encoding="utf-8",
    )
    hooks = tmp_path / ".githooks"
    hooks.mkdir()
    (hooks / "pre-commit").write_text("#!/usr/bin/env bash\nactionlint \"$@\"\n", encoding="utf-8")
    (tmp_path / "AGENTS.md").write_text("Run `git config core.hooksPath .githooks`.\n", encoding="utf-8")
    cfg, _ = load_effective_config(None, "demo")
    findings = evaluate_workflow_standards(tmp_path, cfg)
    assert all(f.status == "OK" for f in findings)

    (tmp_path / "release-please-config.json").write_text('{"always-update": false}\n', encoding="utf-8")
    bad_rp = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:release-please-config" and f.status == "FAIL" for f in bad_rp)

    (tmp_path / "release-please-config.json").write_text(
        json.dumps(
            {
                "always-update": True,
                "changelog-sections": [
                    {"type": t, "section": t.title()}
                    for t in ("feat", "fix", "perf", "revert", "refactor", "docs", "test", "build", "ci")
                ]
                + [{"type": "chore", "section": "Chores", "hidden": True}],
            }
        ),
        encoding="utf-8",
    )
    good_rp = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:release-please-config" and f.status == "OK" for f in good_rp)


def test_docker_buildx_workflow_standards(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on: [pull_request]\njobs: {}\n", encoding="utf-8")
    cfg, _ = load_effective_config(None, "demo")

    (wf / "docker-publish.yml").write_text(
        "on: [pull_request]\n"
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - uses: docker/setup-buildx-action@v3\n"
        "        with:\n"
        "          driver: docker\n"
        "      - uses: docker/build-push-action@v6\n"
        "        with:\n"
        "          push: ${{ inputs.publish == true }}\n",
        encoding="utf-8",
    )
    bad = evaluate_workflow_standards(tmp_path, cfg)
    bad_finding = next(f for f in bad if f.category == "workflow:docker-buildx")
    assert bad_finding.status == "FAIL"
    assert "driver: docker" in bad_finding.detail
    assert "outputs" in bad_finding.detail

    (wf / "docker-publish.yml").write_text(
        "on: [pull_request]\n"
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - uses: docker/setup-buildx-action@v3\n"
        "      - uses: docker/build-push-action@v6\n"
        "        with:\n"
        "          push: ${{ inputs.publish == true }}\n"
        "          outputs: ${{ !(inputs.publish == true) && 'type=cacheonly' || '' }}\n",
        encoding="utf-8",
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:docker-buildx" and f.status == "OK" for f in good)


def test_weekly_base_rebuild_standard(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on: [pull_request]\njobs: {}\n", encoding="utf-8")
    cfg, _ = load_effective_config(None, "demo")
    cfg["workflow_standards"]["require_weekly_base_rebuild"] = True

    missing = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:weekly-base-rebuild" and f.status == "FAIL" for f in missing)

    (wf / "weekly-base-rebuild.yml").write_text(
        "on:\n  schedule:\n    - cron: '0 4 * * 0'\njobs:\n  patch:\n    uses: bicole/repo-compliance/.github/workflows/weekly-base-rebuild.yml@main\n",
        encoding="utf-8",
    )
    ok_findings = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:weekly-base-rebuild" and f.status == "OK" for f in ok_findings)


def test_release_please_rebase_and_auto_merge_checks(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on: [pull_request]\njobs: {}\n", encoding="utf-8")
    (wf / "release.yml").write_text(
        "on: [push]\njobs:\n  compliance-gate:\n    uses: bicole/repo-compliance/.github/workflows/compliance-check.yml@main\n  release-please:\n    steps:\n      - uses: googleapis/release-please-action@v4\n",
        encoding="utf-8",
    )
    cfg, _ = load_effective_config(None, "demo")
    bad = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:release-please-rebase" and f.status == "FAIL" for f in bad)
    assert any(f.category == "workflow:auto-merge-release" and f.status == "FAIL" for f in bad)

    (wf / "release.yml").write_text(
        "on: [push]\njobs:\n  compliance-gate:\n    uses: bicole/repo-compliance/.github/workflows/compliance-check.yml@main\n  release-please:\n    steps:\n      - uses: googleapis/release-please-action@v4\n      - run: git merge-base --is-ancestor origin/main origin/release-please--branches--main && git rebase origin/main\n",
        encoding="utf-8",
    )
    (wf / "auto-merge-release.yml").write_text("name: Auto-Merge Release PR\n", encoding="utf-8")
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:release-please-rebase" and f.status == "OK" for f in good)
    assert any(f.category == "workflow:auto-merge-release" and f.status == "OK" for f in good)


def test_actionlint_workflow_check(tmp_path: Path, monkeypatch) -> None:
    import shutil
    import subprocess

    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text("on: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n", encoding="utf-8")

    cfg, _ = load_effective_config(None, "demo")
    cfg["workflow_standards"]["require_actionlint"] = True

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/actionlint" if name == "actionlint" else None)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 1, stdout="ci.yml:5:1: context \"secrets\" is not allowed here", stderr=""),
    )
    bad = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:actionlint" and f.status == "FAIL" and "secrets" in f.detail for f in bad)

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, stdout="", stderr=""),
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:actionlint" and f.status == "OK" for f in good)


def test_release_pr_reviewer_check(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on: [pull_request]\njobs: {}\n", encoding="utf-8")
    (wf / "release.yml").write_text(
        "on: [push]\njobs:\n  compliance-gate:\n    uses: bicole/repo-compliance/.github/workflows/compliance-check.yml@main\n  release-please:\n    steps:\n      - uses: googleapis/release-please-action@v4\n      - run: git merge-base --is-ancestor origin/main origin/release-please--branches--main && git rebase origin/main\n",
        encoding="utf-8",
    )
    (wf / "auto-merge-release.yml").write_text("name: Auto-Merge Release PR\n", encoding="utf-8")
    cfg, _ = load_effective_config(None, "demo")

    bad = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:release-pr-reviewer" and f.status == "FAIL" for f in bad)

    (wf / "release.yml").write_text(
        "on: [push]\njobs:\n  compliance-gate:\n    uses: bicole/repo-compliance/.github/workflows/compliance-check.yml@main\n  release-please:\n    steps:\n      - uses: googleapis/release-please-action@v4\n      - run: git merge-base --is-ancestor origin/main origin/release-please--branches--main && git rebase origin/main\n      - run: gh pr edit \"$PR_NUM\" --add-reviewer bicole\n",
        encoding="utf-8",
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:release-pr-reviewer" and f.status == "OK" for f in good)


def test_docker_buildx_self_hosted_docker_config_isolation(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on: [pull_request]\njobs: {}\n", encoding="utf-8")
    cfg, _ = load_effective_config(None, "demo")

    (wf / "docker-publish.yml").write_text(
        "on: [pull_request]\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: [self-hosted, linux, x64, homelab]\n"
        "    steps:\n"
        "      - uses: docker/setup-buildx-action@v3\n"
        "      - uses: docker/build-push-action@v6\n"
        "        with:\n"
        "          push: false\n"
        "          outputs: type=cacheonly\n",
        encoding="utf-8",
    )
    bad = evaluate_workflow_standards(tmp_path, cfg)
    bad_finding = next(f for f in bad if f.category == "workflow:docker-buildx")
    assert bad_finding.status == "FAIL"
    assert "DOCKER_CONFIG" in bad_finding.detail

    (wf / "docker-publish.yml").write_text(
        "on: [pull_request]\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: [self-hosted, linux, x64, homelab]\n"
        "    steps:\n"
        "      - run: echo \"DOCKER_CONFIG=${RUNNER_TEMP}/docker-config\" >> \"$GITHUB_ENV\"\n"
        "      - uses: docker/setup-buildx-action@v3\n"
        "      - uses: docker/build-push-action@v6\n"
        "        with:\n"
        "          push: false\n"
        "          outputs: type=cacheonly\n",
        encoding="utf-8",
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:docker-buildx" and f.status == "OK" for f in good)


def test_trivy_self_hosted_remote_digest_check(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on: [pull_request]\njobs: {}\n", encoding="utf-8")
    cfg, _ = load_effective_config(None, "demo")

    (wf / "docker-publish.yml").write_text(
        "on: [pull_request]\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: [self-hosted, linux, x64, homelab]\n"
        "    steps:\n"
        "      - run: echo \"DOCKER_CONFIG=${RUNNER_TEMP}/docker-config\" >> \"$GITHUB_ENV\"\n"
        "      - uses: docker/setup-buildx-action@v3\n"
        "      - uses: docker/build-push-action@v6\n"
        "        with:\n"
        "          push: true\n"
        "      - uses: aquasecurity/trivy-action@v0.36.0\n"
        "        with:\n"
        "          image-ref: ghcr.io/bicole/demo:latest\n",
        encoding="utf-8",
    )
    bad = evaluate_workflow_standards(tmp_path, cfg)
    bad_finding = next(f for f in bad if f.category == "workflow:docker-buildx")
    assert bad_finding.status == "FAIL"
    assert "TRIVY_IMAGE_SRC" in bad_finding.detail
    assert "immutable digest" in bad_finding.detail

    (wf / "docker-publish.yml").write_text(
        "on: [pull_request]\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: [self-hosted, linux, x64, homelab]\n"
        "    steps:\n"
        "      - run: echo \"DOCKER_CONFIG=${RUNNER_TEMP}/docker-config\" >> \"$GITHUB_ENV\"\n"
        "      - uses: docker/setup-buildx-action@v3\n"
        "      - id: build\n"
        "        uses: docker/build-push-action@v6\n"
        "        with:\n"
        "          push: true\n"
        "      - uses: aquasecurity/trivy-action@v0.36.0\n"
        "        env:\n"
        "          TRIVY_IMAGE_SRC: remote\n"
        "        with:\n"
        "          image-ref: ghcr.io/bicole/demo@${{ steps.build.outputs.digest }}\n",
        encoding="utf-8",
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:docker-buildx" and f.status == "OK" for f in good)


def test_pre_commit_hooks_standard(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on: [pull_request]\njobs: {}\n", encoding="utf-8")
    cfg, _ = load_effective_config(None, "demo")
    cfg["engineering_standards"] = {"require_pre_commit_hooks": True}

    bad = evaluate_workflow_standards(tmp_path, cfg)
    bad_finding = next(f for f in bad if f.category == "workflow:pre-commit-hooks")
    assert bad_finding.status == "FAIL"
    assert ".githooks/pre-commit" in bad_finding.detail
    assert "AGENTS.md" in bad_finding.detail

    hooks_dir = tmp_path / ".githooks"
    hooks_dir.mkdir()
    (hooks_dir / "pre-commit").write_text("#!/usr/bin/env bash\nactionlint \"$@\"\n", encoding="utf-8")
    (tmp_path / "AGENTS.md").write_text("Run `git config core.hooksPath .githooks`.\n", encoding="utf-8")

    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:pre-commit-hooks" and f.status == "OK" for f in good)


def test_pre_commit_lockfile_hook_must_cover_package_lock(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on: [pull_request]\njobs: {}\n", encoding="utf-8")
    hooks_dir = tmp_path / ".githooks"
    hooks_dir.mkdir()
    (tmp_path / "AGENTS.md").write_text("Run `git config core.hooksPath .githooks`.\n", encoding="utf-8")
    cfg, _ = load_effective_config(None, "demo")
    cfg["engineering_standards"] = {"require_pre_commit_hooks": True}

    (hooks_dir / "pre-commit").write_text(
        "#!/usr/bin/env bash\n"
        "if git diff --cached --name-only | grep -qx 'package.json'; then\n"
        "  npm ci --dry-run\n"
        "fi\n"
        "actionlint .github/workflows/*.yml\n",
        encoding="utf-8",
    )
    bad = evaluate_workflow_standards(tmp_path, cfg)
    bad_finding = next(f for f in bad if f.category == "workflow:pre-commit-hooks")
    assert bad_finding.status == "FAIL"
    assert "package-lock.json" in bad_finding.detail

    (hooks_dir / "pre-commit").write_text(
        "#!/usr/bin/env bash\n"
        "if git diff --cached --name-only | grep -Eq '^(package\\.json|package-lock\\.json)$'; then\n"
        "  npm ci --dry-run\n"
        "fi\n"
        "actionlint .github/workflows/*.yml\n",
        encoding="utf-8",
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:pre-commit-hooks" and f.status == "OK" for f in good)


def test_release_pr_reviewer_component_branch_check(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on: [pull_request]\njobs: {}\n", encoding="utf-8")
    (wf / "auto-merge-release.yml").write_text("name: Auto-Merge Release PR\n", encoding="utf-8")
    (tmp_path / "release-please-config.json").write_text(
        '{"release-type": "node", "always-update": true, "changelog-sections": ['
        '{"type":"feat","section":"F"},{"type":"fix","section":"B"},{"type":"perf","section":"P"},'
        '{"type":"revert","section":"R"},{"type":"refactor","section":"Ref"},{"type":"docs","section":"D"},'
        '{"type":"test","section":"T"},{"type":"build","section":"Bu"},{"type":"ci","section":"C"},'
        '{"type":"chore","section":"Ch","hidden":true}]}\n',
        encoding="utf-8",
    )
    cfg, _ = load_effective_config(None, "demo")

    (wf / "release.yml").write_text(
        "on: [push]\njobs:\n  compliance-gate:\n    uses: bicole/repo-compliance/.github/workflows/compliance-check.yml@main\n  release-please:\n    steps:\n      - uses: googleapis/release-please-action@v4\n      - run: git rebase origin/main && gh pr list --head \"release-please--branches--main\" && gh pr edit --add-reviewer bicole\n",
        encoding="utf-8",
    )
    bad = evaluate_workflow_standards(tmp_path, cfg)
    bad_finding = next(f for f in bad if f.category == "workflow:release-pr-reviewer")
    assert bad_finding.status == "FAIL"
    assert "startswith" in bad_finding.detail

    (wf / "release.yml").write_text(
        "on: [push]\njobs:\n  compliance-gate:\n    uses: bicole/repo-compliance/.github/workflows/compliance-check.yml@main\n  release-please:\n    steps:\n      - uses: googleapis/release-please-action@v4\n      - run: git rebase origin/main && jq 'select(.headRefName | startswith(\"release-please--branches--main\"))' && gh pr edit --add-reviewer bicole\n",
        encoding="utf-8",
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:release-pr-reviewer" and f.status == "OK" for f in good)


def test_compliance_schedule_opt_in_check(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "compliance.yml").write_text("on:\n  pull_request:\n    branches: [main]\njobs: {}\n", encoding="utf-8")
    cfg, _ = load_effective_config(None, "demo")
    cfg["workflow_standards"]["require_compliance_schedule"] = True

    bad = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:compliance" and f.status == "FAIL" for f in bad)

    (wf / "compliance.yml").write_text(
        "on:\n  pull_request:\n    branches: [main]\n  schedule:\n    - cron: '0 9 * * 1'\njobs: {}\n",
        encoding="utf-8",
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:compliance" and f.status == "OK" for f in good)


def test_forbid_redundant_compliance_push_when_release_gate_present(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "on-public.yml").write_text("on:\n  public:\njobs: {}\n", encoding="utf-8")
    (wf / "release.yml").write_text(
        "on:\n  push:\n    branches: [main]\njobs:\n  compliance-gate:\n    uses: bicole/repo-compliance/.github/workflows/compliance-check.yml@main\n",
        encoding="utf-8",
    )
    (wf / "compliance.yml").write_text(
        "on:\n  pull_request:\n    branches: [main]\n  push:\n    branches: [main]\njobs: {}\n",
        encoding="utf-8",
    )
    cfg, _ = load_effective_config(None, "demo")
    cfg["workflow_standards"]["forbid_redundant_compliance_push"] = True

    bad = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:compliance" and f.status == "FAIL" and "push" in f.detail for f in bad)

    (wf / "compliance.yml").write_text(
        "on:\n  pull_request:\n    branches: [main]\n  schedule:\n    - cron: '0 9 * * 1'\njobs: {}\n",
        encoding="utf-8",
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:compliance" and f.status == "OK" for f in good)


def test_github_client_retries_transient_http_errors(monkeypatch) -> None:
    import io
    import urllib.error
    import urllib.request

    calls = {"n": 0}

    class _FakeResp:
        status = 200

        def read(self) -> bytes:
            return b'{"ok": true}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=30):
        calls["n"] += 1
        if calls["n"] < 2:
            raise urllib.error.HTTPError(req.full_url, 502, "Bad Gateway", {}, io.BytesIO(b'{"message":"bad gateway"}'))
        return _FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    client = GitHubClient(token="t", max_retries=3, backoff_base=0.0)
    status, body = client.request("GET", "/repos/bicole/demo")
    assert status == 200
    assert body == {"ok": True}
    assert calls["n"] == 2


def test_go_toolchain_parity_check(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (tmp_path / "go.work").write_text("go 1.25.0\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM golang:1.24-bookworm AS builder\n", encoding="utf-8")
    (wf / "ci.yml").write_text(
        "on: [pull_request]\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/setup-go@v5\n"
        "        with:\n"
        "          go-version: '1.24'\n",
        encoding="utf-8",
    )
    cfg, _ = load_effective_config(None, "demo")
    bad = evaluate_workflow_standards(tmp_path, cfg)
    bad_f = next(f for f in bad if f.category == "workflow:go-toolchain")
    assert bad_f.status == "FAIL"
    assert "Dockerfile" in bad_f.detail
    assert "ci.yml" in bad_f.detail

    (tmp_path / "Dockerfile").write_text("FROM golang:1.25-bookworm AS builder\n", encoding="utf-8")
    (wf / "ci.yml").write_text(
        "on: [pull_request]\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/setup-go@v5\n"
        "        with:\n"
        "          go-version-file: go.work\n",
        encoding="utf-8",
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:go-toolchain" and f.status == "OK" for f in good)


def test_release_needs_guard_and_artifact_filter(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "release.yml").write_text(
        "on:\n"
        "  push:\n"
        "    branches: [main]\n"
        "  release:\n"
        "    types: [published]\n"
        "jobs:\n"
        "  release-please:\n"
        "    if: github.event_name == 'push'\n"
        "    runs-on: ubuntu-latest\n"
        "    steps: []\n"
        "  build-binaries:\n"
        "    needs: [release-please]\n"
        "    runs-on: ubuntu-latest\n"
        "    steps: []\n"
        "  docker:\n"
        "    needs: [release-please]\n"
        "    if: ${{ !cancelled() }}\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: docker/build-push-action@v6\n"
        "        with:\n"
        "          push: true\n"
        "  upload:\n"
        "    needs: [release-please, build-binaries]\n"
        "    if: ${{ !cancelled() }}\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/download-artifact@v4\n"
        "        with:\n"
        "          path: artifacts\n",
        encoding="utf-8",
    )
    cfg, _ = load_effective_config(None, "demo")
    bad = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:release-needs-guard" and f.status == "FAIL" for f in bad)
    assert any(f.category == "workflow:artifact-filter" and f.status == "FAIL" for f in bad)

    (wf / "release.yml").write_text(
        "on:\n"
        "  push:\n"
        "    branches: [main]\n"
        "  release:\n"
        "    types: [published]\n"
        "jobs:\n"
        "  release-please:\n"
        "    if: github.event_name == 'push'\n"
        "    runs-on: ubuntu-latest\n"
        "    steps: []\n"
        "  build-binaries:\n"
        "    needs: [release-please]\n"
        "    if: ${{ !cancelled() }}\n"
        "    runs-on: ubuntu-latest\n"
        "    steps: []\n"
        "  docker:\n"
        "    needs: [release-please]\n"
        "    if: ${{ !cancelled() }}\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: docker/build-push-action@v6\n"
        "        with:\n"
        "          push: true\n"
        "  upload:\n"
        "    needs: [release-please, build-binaries]\n"
        "    if: ${{ !cancelled() }}\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/download-artifact@v4\n"
        "        with:\n"
        "          pattern: binaries-*\n"
        "          path: artifacts\n",
        encoding="utf-8",
    )
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:release-needs-guard" and f.status == "OK" for f in good)
    assert any(f.category == "workflow:artifact-filter" and f.status == "OK" for f in good)


def test_ghcr_ownership_check(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "docker-publish.yml").write_text(
        "on: [pull_request]\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: docker/metadata-action@v5\n"
        "        with:\n"
        "          images: |\n"
        "            ghcr.io/${{ github.repository_owner }}/demo\n"
        "            ghcr.io/${{ github.repository_owner }}/legacy-other-repo\n",
        encoding="utf-8",
    )
    cfg, _ = load_effective_config(None, "demo")
    cfg["workflow_standards"]["require_ghcr_ownership"] = True
    bad = evaluate_workflow_standards(tmp_path, cfg)
    bad_f = next(f for f in bad if f.category == "workflow:ghcr-ownership")
    assert bad_f.status == "FAIL"
    assert "legacy-other-repo" in bad_f.detail

    cfg["workflow_standards"]["docker_allowed_image_names"] = ["legacy-other-repo"]
    good = evaluate_workflow_standards(tmp_path, cfg)
    assert any(f.category == "workflow:ghcr-ownership" and f.status == "OK" for f in good)


def test_rule_modes_warn_non_blocking_on_public_and_private(tmp_path: Path) -> None:
    from scripts.check_compliance import CheckFinding, ComplianceReport, apply_rule_modes

    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (tmp_path / "go.work").write_text("go 1.25.0\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM golang:1.24-bookworm AS builder\n", encoding="utf-8")
    cfg, _ = load_effective_config(None, "demo")
    cfg["workflow_standards"]["rule_modes"] = {"workflow:go-toolchain": "warn"}

    findings = evaluate_workflow_standards(tmp_path, cfg)
    go_f = next(f for f in findings if f.category == "workflow:go-toolchain")
    assert go_f.status == "WARN"
    assert "non-blocking" in go_f.detail

    # Public repo with only WARN findings must NOT hard-block
    pub_rep = ComplianceReport(repo="demo", private=False, config_source="central-config", findings=[go_f])
    assert pub_rep.has_failures is False

    # Force-enforcing the rule for fleet promotion readiness turns WARN back to FAIL
    raw = [CheckFinding("workflow:go-toolchain", "FAIL", "mismatch")]
    enforced = apply_rule_modes(raw, cfg, force_enforce_rules={"workflow:go-toolchain"})
    assert enforced[0].status == "FAIL"

    strict = apply_rule_modes(raw, cfg, strict_warnings=True)
    assert strict[0].status == "FAIL"


def test_baseline_config_dependabot_parity() -> None:
    cfg, has_central = load_effective_config(None, "demo")
    assert has_central is False
    assert cfg["workflow_standards"]["forbid_redundant_compliance_push"] is True
    assert cfg["engineering_standards"]["require_pre_commit_hooks"] is True
    assert cfg["workflow_standards"]["require_ghcr_ownership"] is False
    assert cfg["workflow_standards"]["default_new_rule_mode"] == "warn"
