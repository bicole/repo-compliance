from __future__ import annotations

import argparse
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

BASELINE_CONFIG: dict[str, Any] = {
    "repo_settings": {},
    "ruleset": {
        "name": "Require all CI checks on main",
        "target": "branch",
        "enforcement": "active",
        "base_required_checks": ["compliance / Repo Compliance"],
        "effective_required_checks": ["compliance / Repo Compliance"],
    },
    "workflow_standards": {
        "require_on_public_workflow": True,
        "require_compliance_workflow": True,
        "require_compliance_schedule": False,
        "forbid_redundant_compliance_push": True,
        "require_release_compliance_gate": True,
        "require_release_please_config_standards": True,
        "require_release_please_rebase": True,
        "require_release_pr_reviewer": True,
        "release_pr_reviewer": "bicole",
        "require_auto_merge_release": True,
        "require_weekly_base_rebuild": False,
        "require_ghcr_ownership": False,
        "docker_allowed_image_names": [],
        "default_new_rule_mode": "warn",
        "rule_modes": {},
        "release_batching": {
            "mode": "immediate",
            "schedule_cron": "0 8 * * 1",
        },
    },
    "engineering_standards": {
        "require_pre_commit_hooks": True,
    },
}


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def load_effective_config(config_dir: Path | None, repo_name: str) -> tuple[dict[str, Any], bool]:
    """Load config from config_dir if present, else fall back to generic baseline."""
    if config_dir is None or not (config_dir / "defaults.yml").exists():
        cfg = copy.deepcopy(BASELINE_CONFIG)
        cfg["name"] = repo_name
        return cfg, False

    defaults = yaml.safe_load((config_dir / "defaults.yml").read_text(encoding="utf-8")) or {}
    repo_file = config_dir / "repos" / f"{repo_name}.yml"
    repo_override = yaml.safe_load(repo_file.read_text(encoding="utf-8")) if repo_file.exists() else {}
    merged = deep_merge(defaults, repo_override or {})
    merged["name"] = repo_name

    base_checks = list(merged.get("ruleset", {}).get("base_required_checks", []))
    extra_checks = list(merged.get("required_checks", []))
    combined: list[str] = []
    for chk in base_checks + extra_checks:
        if chk and chk not in combined:
            combined.append(chk)
    merged.setdefault("ruleset", {})["effective_required_checks"] = combined
    return merged, True


class GitHubClient:
    TRANSIENT_STATUSES = {429, 502, 503, 504}

    def __init__(
        self,
        token: str | None = None,
        api_base: str = "https://api.github.com",
        *,
        max_retries: int = 3,
        backoff_base: float = 2.0,
    ) -> None:
        self.token = token or os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
        self.api_base = api_base.rstrip("/")
        self.max_retries = max(1, max_retries)
        self.backoff_base = backoff_base

    def request(self, method: str, path: str) -> tuple[int, Any]:
        url = f"{self.api_base}/{path.lstrip('/')}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "bicole-repo-compliance",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        last_status = 0
        last_body: Any = {"message": "request failed"}
        for attempt in range(1, self.max_retries + 1):
            req = urllib.request.Request(url, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    raw = resp.read().decode("utf-8")
                    return resp.status, (json.loads(raw) if raw else None)
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(raw) if raw else {}
                except json.JSONDecodeError:
                    parsed = {"message": raw}
                last_status, last_body = exc.code, parsed
                if exc.code in self.TRANSIENT_STATUSES and attempt < self.max_retries:
                    time.sleep(self.backoff_base * attempt)
                    continue
                return exc.code, parsed
            except urllib.error.URLError as exc:
                last_status, last_body = 0, {"message": str(exc.reason)}
                if attempt < self.max_retries:
                    time.sleep(self.backoff_base * attempt)
                    continue
                return last_status, last_body
        return last_status, last_body


@dataclass
class CheckFinding:
    category: str
    status: str  # OK, WARN, DRIFT, PENDING_PUBLIC, SKIPPED, FAIL
    detail: str


def apply_rule_modes(
    findings: list[CheckFinding],
    cfg: dict[str, Any],
    *,
    strict_warnings: bool = False,
    force_enforce_rules: set[str] | None = None,
) -> list[CheckFinding]:
    """Apply per-rule rollout modes ('warn' | 'enforce' | 'off') from workflow_standards.rule_modes.

    Rules in 'warn' mode remain non-blocking (status=WARN, exit 0) on both public and
    private repositories until explicitly promoted to 'enforce' via PR in github-config.
    """
    standards = cfg.get("workflow_standards") or {}
    rule_modes_raw = standards.get("rule_modes") if isinstance(standards, dict) else {}
    rule_modes = {str(k).strip(): str(v).strip().lower() for k, v in (rule_modes_raw or {}).items()}
    forced = {r.strip() for r in (force_enforce_rules or set()) if r.strip()}

    adjusted: list[CheckFinding] = []
    for f in findings:
        mode = "enforce" if f.category in forced else rule_modes.get(f.category, "enforce")
        if f.status in {"FAIL", "DRIFT"}:
            if mode == "off":
                adjusted.append(CheckFinding(f.category, "SKIPPED", f"Disabled via rule_modes ({f.detail})"))
                continue
            if mode == "warn" and not strict_warnings:
                adjusted.append(
                    CheckFinding(
                        f.category,
                        "WARN",
                        f"{f.detail} (warn mode — non-blocking for 1 release until promoted to enforce)",
                    )
                )
                continue
        adjusted.append(f)
    return adjusted


@dataclass
class ComplianceReport:
    repo: str
    private: bool
    config_source: str
    findings: list[CheckFinding] = field(default_factory=list)

    @property
    def has_failures(self) -> bool:
        return any(f.status in {"DRIFT", "FAIL"} for f in self.findings)


def extract_ruleset_checks(ruleset_detail: dict[str, Any]) -> set[str]:
    for rule in ruleset_detail.get("rules", []):
        if rule.get("type") == "required_status_checks":
            params = rule.get("parameters", {})
            return {
                item.get("context", "")
                for item in params.get("required_status_checks", [])
                if item.get("context")
            }
    return set()


def _uses_component_release_branch(repo_root: Path) -> bool:
    rp_cfg = repo_root / "release-please-config.json"
    if not rp_cfg.exists():
        return False
    try:
        rp_data = json.loads(rp_cfg.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(rp_data, dict):
        return False
    if str(rp_data.get("release-type") or "").strip().lower() == "node":
        return True
    packages = rp_data.get("packages")
    if isinstance(packages, dict):
        for pkg in packages.values():
            if not isinstance(pkg, dict):
                continue
            if str(pkg.get("release-type") or "").strip().lower() == "node":
                return True
            if str(pkg.get("component") or "").strip():
                return True
    return False


def evaluate_workflow_standards(repo_root: Path, cfg: dict[str, Any]) -> list[CheckFinding]:
    findings: list[CheckFinding] = []
    standards = cfg.get("workflow_standards", {})
    wf_dir = repo_root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return [CheckFinding("workflows", "FAIL", "Missing .github/workflows directory")]

    if standards.get("require_on_public_workflow", True):
        on_pub = wf_dir / "on-public.yml"
        if not on_pub.exists():
            findings.append(CheckFinding("workflow:on-public", "FAIL", "Missing .github/workflows/on-public.yml"))
        else:
            data = yaml.safe_load(on_pub.read_text(encoding="utf-8")) or {}
            on_block = data.get("on") or data.get(True)
            has_public = on_block == "public" or (
                isinstance(on_block, (list, dict)) and "public" in on_block
            )
            if has_public:
                findings.append(CheckFinding("workflow:on-public", "OK", "on: public trigger present"))
            else:
                findings.append(CheckFinding("workflow:on-public", "FAIL", "on-public.yml lacks 'public' trigger"))

    release_wf = wf_dir / "release.yml"
    release_has_compliance_gate = False
    if release_wf.exists():
        _rel_text = release_wf.read_text(encoding="utf-8")
        _rel_data = yaml.safe_load(_rel_text) or {}
        _rel_jobs = _rel_data.get("jobs", {}) if isinstance(_rel_data, dict) else {}
        release_has_compliance_gate = "compliance-gate" in _rel_jobs or "compliance-check.yml" in _rel_text

    if standards.get("require_compliance_workflow", True):
        comp_wf = wf_dir / "compliance.yml"
        if not comp_wf.exists():
            findings.append(CheckFinding("workflow:compliance", "FAIL", "Missing .github/workflows/compliance.yml"))
        else:
            comp_data = yaml.safe_load(comp_wf.read_text(encoding="utf-8")) or {}
            comp_on = comp_data.get("on") or comp_data.get(True)
            comp_issues: list[str] = []
            if standards.get("require_compliance_schedule", False):
                has_schedule = isinstance(comp_on, dict) and "schedule" in comp_on
                if not has_schedule:
                    comp_issues.append(
                        "compliance.yml must define a schedule trigger when require_compliance_schedule is enabled"
                    )
            if standards.get("forbid_redundant_compliance_push", False) and release_has_compliance_gate:
                has_push = comp_on == "push" or (isinstance(comp_on, (list, dict)) and "push" in comp_on)
                if has_push:
                    comp_issues.append(
                        "compliance.yml must not trigger on push when release.yml already enforces compliance-gate"
                    )
            if comp_issues:
                findings.append(CheckFinding("workflow:compliance", "FAIL", "; ".join(comp_issues)))
            else:
                detail = (
                    "compliance.yml present with schedule trigger"
                    if standards.get("require_compliance_schedule", False)
                    else "compliance.yml present"
                )
                findings.append(CheckFinding("workflow:compliance", "OK", detail))
    if release_wf.exists() and standards.get("require_release_compliance_gate", True):
        rel_text = release_wf.read_text(encoding="utf-8")
        rel_data = yaml.safe_load(rel_text) or {}
        jobs = rel_data.get("jobs", {})
        if "compliance-gate" in jobs or "compliance-check.yml" in rel_text:
            findings.append(CheckFinding("workflow:release-gate", "OK", "release.yml enforces compliance-gate"))
        else:
            findings.append(CheckFinding("workflow:release-gate", "FAIL", "release.yml does not enforce compliance-gate"))

    if release_wf.exists():
        rel_text = release_wf.read_text(encoding="utf-8")
        if "release-please" in rel_text:
            if standards.get("require_release_please_rebase", True):
                has_rebase = "release-please--branches--main" in rel_text and (
                    "git rebase" in rel_text or "merge-base --is-ancestor" in rel_text
                )
                if has_rebase:
                    findings.append(
                        CheckFinding("workflow:release-please-rebase", "OK", "release.yml rebases open release-please PR onto main")
                    )
                else:
                    findings.append(
                        CheckFinding(
                            "workflow:release-please-rebase",
                            "FAIL",
                            "release.yml uses release-please without rebasing release-please--branches--main onto main",
                        )
                    )
            if standards.get("require_release_pr_reviewer", True):
                reviewer = str(standards.get("release_pr_reviewer", "bicole")).strip()
                has_reviewer = (
                    "release-please--branches--main" in rel_text
                    and ("--add-reviewer" in rel_text or "requestReviewers" in rel_text)
                    and (not reviewer or reviewer in rel_text)
                )
                exact_head_bug = (
                    _uses_component_release_branch(repo_root)
                    and (
                        '--head "release-please--branches--main"' in rel_text
                        or "--head release-please--branches--main " in rel_text
                    )
                    and 'startswith("release-please--branches--main")' not in rel_text
                )
                if has_reviewer and not exact_head_bug:
                    findings.append(
                        CheckFinding(
                            "workflow:release-pr-reviewer",
                            "OK",
                            f"release.yml assigns {reviewer or 'reviewer'} to open release-please PRs",
                        )
                    )
                elif exact_head_bug:
                    findings.append(
                        CheckFinding(
                            "workflow:release-pr-reviewer",
                            "FAIL",
                            "release.yml filters --head \"release-please--branches--main\" exactly, missing component release branches; match headRefName with startswith(\"release-please--branches--main\")",
                        )
                    )
                else:
                    findings.append(
                        CheckFinding(
                            "workflow:release-pr-reviewer",
                            "FAIL",
                            f"release.yml uses release-please without assigning reviewer '{reviewer}' on release-please--branches--main PRs",
                        )
                    )
            batch_cfg = standards.get("release_batching") or {}
            batch_mode = str(batch_cfg.get("mode", "immediate")).strip().lower()
            auto_merge_wf = wf_dir / "auto-merge-release.yml"
            if batch_mode == "manual":
                if auto_merge_wf.exists() and "workflow_run" in auto_merge_wf.read_text(encoding="utf-8", errors="ignore"):
                    findings.append(
                        CheckFinding(
                            "workflow:auto-merge-release",
                            "FAIL",
                            "release_batching.mode=manual forbids workflow_run auto-merge in auto-merge-release.yml",
                        )
                    )
                else:
                    findings.append(
                        CheckFinding("workflow:auto-merge-release", "OK", "release_batching.mode=manual (no automatic release merge)")
                    )
            elif batch_mode == "scheduled":
                if not auto_merge_wf.exists():
                    findings.append(
                        CheckFinding(
                            "workflow:auto-merge-release",
                            "FAIL",
                            "Missing .github/workflows/auto-merge-release.yml for scheduled release batching",
                        )
                    )
                else:
                    am_text = auto_merge_wf.read_text(encoding="utf-8", errors="ignore")
                    if "schedule:" not in am_text or "workflow_run:" in am_text:
                        findings.append(
                            CheckFinding(
                                "workflow:auto-merge-release",
                                "FAIL",
                                "release_batching.mode=scheduled requires 'schedule:' trigger without 'workflow_run:' in auto-merge-release.yml",
                            )
                        )
                    else:
                        findings.append(
                            CheckFinding("workflow:auto-merge-release", "OK", "auto-merge-release.yml configured for scheduled batching")
                        )
            elif standards.get("require_auto_merge_release", True):
                if auto_merge_wf.exists():
                    findings.append(
                        CheckFinding("workflow:auto-merge-release", "OK", "auto-merge-release.yml present")
                    )
                else:
                    findings.append(
                        CheckFinding(
                            "workflow:auto-merge-release",
                            "FAIL",
                            "Missing .github/workflows/auto-merge-release.yml for release-please repo",
                        )
                    )

    rp_cfg = repo_root / "release-please-config.json"
    if rp_cfg.exists() and standards.get("require_release_please_config_standards", True):
        try:
            rp_data = json.loads(rp_cfg.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            findings.append(CheckFinding("workflow:release-please-config", "FAIL", f"Invalid release-please-config.json: {exc}"))
            return findings

        sections = rp_data.get("changelog-sections")
        visible_types = {
            entry.get("type")
            for entry in (sections if isinstance(sections, list) else [])
            if isinstance(entry, dict) and not entry.get("hidden", False)
        }
        chore_hidden = any(
            isinstance(entry, dict) and entry.get("type") == "chore" and entry.get("hidden") is True
            for entry in (sections if isinstance(sections, list) else [])
        )
        required_visible = {"feat", "fix", "perf", "revert", "refactor", "docs", "test", "build", "ci"}
        missing_visible = sorted(required_visible - visible_types)
        issues: list[str] = []
        if rp_data.get("always-update") is not True:
            issues.append("always-update != true")
        if missing_visible:
            issues.append(f"missing visible changelog-sections: {', '.join(missing_visible)}")
        if not chore_hidden:
            issues.append("chore must be hidden: true")

        if issues:
            findings.append(CheckFinding("workflow:release-please-config", "FAIL", "; ".join(issues)))
        else:
            findings.append(
                CheckFinding(
                    "workflow:release-please-config",
                    "OK",
                    "release-please-config.json enables always-update and expanded changelog-sections",
                )
            )

    if standards.get("require_weekly_base_rebuild", False):
        weekly_wf = wf_dir / "weekly-base-rebuild.yml"
        if not weekly_wf.exists():
            findings.append(
                CheckFinding(
                    "workflow:weekly-base-rebuild",
                    "FAIL",
                    "Missing .github/workflows/weekly-base-rebuild.yml for Docker image repo",
                )
            )
        else:
            w_text = weekly_wf.read_text(encoding="utf-8")
            w_data = yaml.safe_load(w_text) or {}
            on_block = w_data.get("on") or w_data.get(True)
            has_schedule = isinstance(on_block, dict) and "schedule" in on_block
            has_digest_check = (
                "imagetools inspect" in w_text
                or "bicole/repo-compliance/.github/workflows/weekly-base-rebuild.yml" in w_text
            )
            if has_schedule and has_digest_check:
                findings.append(
                    CheckFinding(
                        "workflow:weekly-base-rebuild",
                        "OK",
                        "weekly-base-rebuild.yml schedules upstream base digest check",
                    )
                )
            else:
                findings.append(
                    CheckFinding(
                        "workflow:weekly-base-rebuild",
                        "FAIL",
                        "weekly-base-rebuild.yml must define a schedule trigger and upstream digest check",
                    )
                )

    if wf_dir.exists():
        docker_issues: list[str] = []
        has_docker_buildx = False
        for wf_path in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
            wf_data = yaml.safe_load(wf_path.read_text(encoding="utf-8")) or {}
            if not isinstance(wf_data, dict):
                continue
            jobs = wf_data.get("jobs") or {}
            if not isinstance(jobs, dict):
                continue
            for job in jobs.values():
                if not isinstance(job, dict):
                    continue
                runs_on_str = str(job.get("runs-on") or "")
                is_self_hosted = "self-hosted" in runs_on_str
                job_uses_buildx = False
                sets_docker_config_env = False
                job_env = job.get("env") if isinstance(job.get("env"), dict) else {}
                if "runner." in str(job_env.get("DOCKER_CONFIG") or ""):
                    docker_issues.append(
                        f"{wf_path.name}: DOCKER_CONFIG must be set via GITHUB_ENV in a step, not runner.* in job env"
                    )
                for step in job.get("steps") or []:
                    if not isinstance(step, dict):
                        continue
                    uses = str(step.get("uses") or "")
                    run_cmd = str(step.get("run") or "")
                    if "DOCKER_CONFIG" in run_cmd and "GITHUB_ENV" in run_cmd:
                        sets_docker_config_env = True
                    with_block = step.get("with") if isinstance(step.get("with"), dict) else {}
                    if "docker/setup-buildx-action" in uses:
                        has_docker_buildx = True
                        job_uses_buildx = True
                        if str(with_block.get("driver") or "").strip() == "docker":
                            docker_issues.append(
                                f"{wf_path.name}: setup-buildx-action must use docker-container driver (remove driver: docker)"
                            )
                    if "docker/build-push-action" in uses:
                        has_docker_buildx = True
                        job_uses_buildx = True
                        push_val = with_block.get("push")
                        load_val = with_block.get("load")
                        outputs_val = str(with_block.get("outputs") or "").strip()
                        if push_val is not True and load_val is not True and not outputs_val:
                            docker_issues.append(
                                f"{wf_path.name}: build-push-action with conditional/false push must set outputs (e.g. type=cacheonly)"
                            )
                    if is_self_hosted and "aquasecurity/trivy-action" in uses:
                        image_ref = str(with_block.get("image-ref") or "").strip()
                        if image_ref:
                            has_docker_buildx = True
                            step_env = step.get("env") if isinstance(step.get("env"), dict) else {}
                            trivy_src = str(
                                step_env.get("TRIVY_IMAGE_SRC") or job_env.get("TRIVY_IMAGE_SRC") or ""
                            ).strip()
                            if trivy_src != "remote":
                                docker_issues.append(
                                    f"{wf_path.name}: self-hosted trivy-action image scan must set TRIVY_IMAGE_SRC: remote"
                                )
                            if not ("@" in image_ref and (".outputs.digest" in image_ref or "@sha256:" in image_ref)):
                                docker_issues.append(
                                    f"{wf_path.name}: self-hosted trivy-action image-ref must scan by immutable digest (@${{{{ steps.<id>.outputs.digest }}}})"
                                )
                if job_uses_buildx and is_self_hosted and not sets_docker_config_env:
                    docker_issues.append(
                        f"{wf_path.name}: self-hosted Docker Buildx job must isolate DOCKER_CONFIG via GITHUB_ENV"
                    )
        if has_docker_buildx:
            if docker_issues:
                findings.append(CheckFinding("workflow:docker-buildx", "FAIL", "; ".join(docker_issues)))
            else:
                findings.append(
                    CheckFinding(
                        "workflow:docker-buildx",
                        "OK",
                        "Docker Buildx workflows use docker-container driver and specify outputs when push may be false",
                    )
                )

    if standards.get("require_actionlint", False) and wf_dir.exists():
        actionlint_bin = shutil.which("actionlint")
        wf_files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
        if actionlint_bin and wf_files:
            proc = subprocess.run(
                [actionlint_bin, *[str(p) for p in wf_files]],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                findings.append(CheckFinding("workflow:actionlint", "OK", "actionlint passed on all workflows"))
            else:
                detail = (proc.stdout or proc.stderr or "actionlint failed").strip().splitlines()[0]
                findings.append(CheckFinding("workflow:actionlint", "FAIL", detail))

    eng_standards = cfg.get("engineering_standards", {})
    if eng_standards.get("require_pre_commit_hooks", False) and wf_dir.exists():
        wf_files = list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))
        if wf_files:
            hook_issues: list[str] = []
            pre_commit_path = repo_root / ".githooks" / "pre-commit"
            if not pre_commit_path.exists():
                hook_issues.append("Missing .githooks/pre-commit")
            else:
                hook_text = pre_commit_path.read_text(encoding="utf-8", errors="ignore")
                if "actionlint" not in hook_text:
                    hook_issues.append(".githooks/pre-commit must run actionlint on staged workflows")
                if (
                    "npm ci --dry-run" in hook_text
                    and "package.json" in hook_text
                    and "package-lock" not in hook_text.split("npm ci --dry-run", 1)[0]
                ):
                    hook_issues.append(
                        ".githooks/pre-commit lockfile check must trigger on both package.json and package-lock.json"
                    )
            agents_path = repo_root / "AGENTS.md"
            if not agents_path.exists():
                hook_issues.append("Missing AGENTS.md")
            else:
                agents_text = agents_path.read_text(encoding="utf-8", errors="ignore")
                if "core.hooksPath" not in agents_text and ".githooks" not in agents_text:
                    hook_issues.append("AGENTS.md must document configuring git core.hooksPath .githooks")
            if hook_issues:
                findings.append(CheckFinding("workflow:pre-commit-hooks", "FAIL", "; ".join(hook_issues)))
            else:
                findings.append(
                    CheckFinding(
                        "workflow:pre-commit-hooks",
                        "OK",
                        ".githooks/pre-commit actionlint hook and AGENTS.md setup note present",
                    )
                )

    # Rec 2: Go toolchain parity (go.work / go.mod vs Dockerfiles & setup-go)
    go_req_file = (repo_root / "go.work") if (repo_root / "go.work").exists() else (repo_root / "go.mod")
    if go_req_file.exists():
        go_text = go_req_file.read_text(encoding="utf-8", errors="ignore")
        m_req = re.search(r"^go\s+(\d+)\.(\d+)", go_text, re.MULTILINE)
        if m_req:
            req_ver = (int(m_req.group(1)), int(m_req.group(2)))
            go_issues: list[str] = []
            skip_dirs = {".git", ".venv", "venv", "node_modules", ".worktrees", "__pycache__"}
            for df_path in sorted(repo_root.rglob("Dockerfile*")):
                if any(part in skip_dirs for part in df_path.parts) or not df_path.is_file():
                    continue
                df_text = df_path.read_text(encoding="utf-8", errors="ignore")
                for m_df in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?golang:(\d+)\.(\d+)", df_text, re.MULTILINE | re.IGNORECASE):
                    df_ver = (int(m_df.group(1)), int(m_df.group(2)))
                    if df_ver < req_ver:
                        rel = df_path.relative_to(repo_root).as_posix()
                        go_issues.append(
                            f"{rel}: FROM golang:{df_ver[0]}.{df_ver[1]} < {go_req_file.name} go {req_ver[0]}.{req_ver[1]}"
                        )
            if wf_dir.exists():
                for wf_path in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
                    wf_data = yaml.safe_load(wf_path.read_text(encoding="utf-8")) or {}
                    if not isinstance(wf_data, dict):
                        continue
                    for job in (wf_data.get("jobs") or {}).values():
                        if not isinstance(job, dict):
                            continue
                        for step in job.get("steps") or []:
                            if not isinstance(step, dict):
                                continue
                            uses = str(step.get("uses") or "")
                            if "actions/setup-go" not in uses:
                                continue
                            wb = step.get("with") if isinstance(step.get("with"), dict) else {}
                            if wb.get("go-version-file"):
                                continue
                            gv = str(wb.get("go-version") or "").strip().strip("\"'")
                            m_gv = re.match(r"^(\d+)\.(\d+)", gv)
                            if m_gv and (int(m_gv.group(1)), int(m_gv.group(2))) < req_ver:
                                go_issues.append(
                                    f"{wf_path.name}: setup-go go-version '{gv}' < {go_req_file.name} go {req_ver[0]}.{req_ver[1]}"
                                )
            if go_issues:
                findings.append(CheckFinding("workflow:go-toolchain", "FAIL", "; ".join(go_issues)))
            else:
                findings.append(
                    CheckFinding(
                        "workflow:go-toolchain",
                        "OK",
                        f"Dockerfiles and setup-go steps satisfy {go_req_file.name} go >= {req_ver[0]}.{req_ver[1]}",
                    )
                )

    # Rec 3a: release.yml downstream jobs needing conditional release-please must guard with !cancelled() / always()
    release_wf_path = wf_dir / "release.yml"
    if release_wf_path.exists():
        rel_data = yaml.safe_load(release_wf_path.read_text(encoding="utf-8")) or {}
        if isinstance(rel_data, dict):
            on_block = rel_data.get("on") if "on" in rel_data else rel_data.get(True)
            triggers_non_push = False
            if isinstance(on_block, dict):
                triggers_non_push = bool("release" in on_block or "workflow_dispatch" in on_block)
            elif isinstance(on_block, list):
                triggers_non_push = any(t in ("release", "workflow_dispatch") for t in on_block)
            rel_jobs = rel_data.get("jobs") if isinstance(rel_data.get("jobs"), dict) else {}
            rp_job = rel_jobs.get("release-please") if isinstance(rel_jobs, dict) else None
            if triggers_non_push and isinstance(rp_job, dict) and rp_job.get("if"):
                needs_issues: list[str] = []
                for jname, jdef in rel_jobs.items():
                    if jname == "release-please" or not isinstance(jdef, dict):
                        continue
                    needs_val = jdef.get("needs")
                    needs_list = [needs_val] if isinstance(needs_val, str) else (list(needs_val) if isinstance(needs_val, list) else [])
                    if "release-please" not in needs_list:
                        continue
                    jif = str(jdef.get("if") or "")
                    # Skip jobs intentionally only running when release-please created a release (not on release/dispatch events)
                    if "release_created" in jif and "github.event_name" not in jif and "is_repo_release" not in jif:
                        continue
                    if "!cancelled()" not in jif and "always()" not in jif:
                        needs_issues.append(
                            f"release.yml job '{jname}' needs conditional 'release-please' without !cancelled() or always() guard"
                        )
                if needs_issues:
                    findings.append(CheckFinding("workflow:release-needs-guard", "FAIL", "; ".join(needs_issues)))
                else:
                    findings.append(
                        CheckFinding(
                            "workflow:release-needs-guard",
                            "OK",
                            "release.yml jobs depending on conditional release-please guard against skipped-job propagation",
                        )
                    )

    # Rec 3b: Workflows using both build-push-action and download-artifact must filter downloaded artifacts
    if wf_dir.exists():
        artifact_issues: list[str] = []
        checked_artifact_wfs = False
        for wf_path in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
            wf_data = yaml.safe_load(wf_path.read_text(encoding="utf-8")) or {}
            if not isinstance(wf_data, dict):
                continue
            wf_jobs = wf_data.get("jobs") if isinstance(wf_data.get("jobs"), dict) else {}
            has_buildx_push = False
            unfiltered_downloads: list[str] = []
            for jname, jdef in wf_jobs.items():
                if not isinstance(jdef, dict):
                    continue
                for step in jdef.get("steps") or []:
                    if not isinstance(step, dict):
                        continue
                    uses = str(step.get("uses") or "")
                    if "docker/build-push-action" in uses:
                        has_buildx_push = True
                    if "actions/download-artifact" in uses:
                        wb = step.get("with") if isinstance(step.get("with"), dict) else {}
                        if not any(wb.get(k) for k in ("name", "pattern", "artifact-ids")):
                            unfiltered_downloads.append(jname)
            if has_buildx_push and (unfiltered_downloads or any(
                "actions/download-artifact" in str(st.get("uses") or "")
                for jd in wf_jobs.values() if isinstance(jd, dict)
                for st in (jd.get("steps") or []) if isinstance(st, dict)
            )):
                checked_artifact_wfs = True
                for jname in unfiltered_downloads:
                    artifact_issues.append(
                        f"{wf_path.name} job '{jname}': download-artifact must set name/pattern/artifact-ids when workflow runs docker/build-push-action"
                    )
        if checked_artifact_wfs:
            if artifact_issues:
                findings.append(CheckFinding("workflow:artifact-filter", "FAIL", "; ".join(artifact_issues)))
            else:
                findings.append(
                    CheckFinding(
                        "workflow:artifact-filter",
                        "OK",
                        "download-artifact steps filter artifacts away from Buildx .dockerbuild summaries",
                    )
                )

    # Rec 5: GHCR package ownership hygiene (flag static cross-repo aliases unless explicitly allowlisted)
    if standards.get("require_ghcr_ownership", False) and wf_dir.exists():
        repo_name_lower = str(cfg.get("name") or repo_root.name).strip().lower()
        allowed_images = {repo_name_lower} | {
            str(x).strip().lower() for x in (standards.get("docker_allowed_image_names") or []) if str(x).strip()
        }
        ghcr_issues: list[str] = []
        checked_ghcr = False
        for wf_path in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
            wf_data = yaml.safe_load(wf_path.read_text(encoding="utf-8")) or {}
            if not isinstance(wf_data, dict):
                continue
            for job in (wf_data.get("jobs") or {}).values():
                if not isinstance(job, dict):
                    continue
                for step in job.get("steps") or []:
                    if not isinstance(step, dict):
                        continue
                    if "docker/metadata-action" not in str(step.get("uses") or ""):
                        continue
                    wb = step.get("with") if isinstance(step.get("with"), dict) else {}
                    raw_images = str(wb.get("images") or "")
                    for line in raw_images.splitlines():
                        entry = line.strip()
                        if not entry or entry.startswith("#"):
                            continue
                        # Normalize ${{ github.repository_owner }} so static package names can be verified
                        norm = re.sub(r"\$\{\{\s*github\.repository_owner\s*\}\}", "owner", entry, flags=re.IGNORECASE)
                        if "${{" in norm:
                            continue
                        m_pkg = re.match(r"^ghcr\.io/[^/\s]+/([a-z0-9._-]+)$", norm, re.IGNORECASE)
                        if not m_pkg:
                            continue
                        checked_ghcr = True
                        pkg = m_pkg.group(1).lower()
                        if pkg not in allowed_images:
                            ghcr_issues.append(
                                f"{wf_path.name}: GHCR image '{pkg}' does not match repo '{repo_name_lower}' and is not in docker_allowed_image_names"
                            )
        if checked_ghcr:
            if ghcr_issues:
                findings.append(CheckFinding("workflow:ghcr-ownership", "FAIL", "; ".join(ghcr_issues)))
            else:
                findings.append(
                    CheckFinding(
                        "workflow:ghcr-ownership",
                        "OK",
                        "All static GHCR image names match repository name or docker_allowed_image_names",
                    )
                )

    return apply_rule_modes(findings, cfg)


def evaluate_repo(
    client: GitHubClient,
    owner: str,
    cfg: dict[str, Any],
    *,
    has_central_config: bool,
    repo_root: Path | None = None,
    strict_warnings: bool = False,
    force_enforce_rules: set[str] | None = None,
) -> ComplianceReport:
    repo = cfg["name"]
    source_label = "central-config" if has_central_config else "baseline"
    status, repo_data = client.request("GET", f"/repos/{owner}/{repo}")
    if status != 200 or not isinstance(repo_data, dict):
        rep = ComplianceReport(repo=repo, private=True, config_source=source_label)
        rep.findings.append(CheckFinding("github-api", "FAIL", f"GET /repos/{owner}/{repo} failed ({status})"))
        return rep

    is_private = bool(repo_data.get("private", True))
    rep = ComplianceReport(repo=repo, private=is_private, config_source=source_label)

    desired_settings = cfg.get("repo_settings", {})
    if desired_settings:
        drifted = {
            k: (repo_data.get(k), v)
            for k, v in desired_settings.items()
            if repo_data.get(k) is not None
            and repo_data.get(k) != v
            and not (is_private and k == "allow_auto_merge" and v is True)
        }
        unreadable = sorted(k for k in desired_settings if repo_data.get(k) is None)
        if drifted:
            details = "; ".join(f"{k}={cur!r}->{exp!r}" for k, (cur, exp) in sorted(drifted.items()))
            rep.findings.append(CheckFinding("repo_settings", "DRIFT", f"Drifted settings: {details}"))
        elif unreadable:
            rep.findings.append(
                CheckFinding(
                    "repo_settings",
                    "OK",
                    f"Readable settings match config (admin-only fields omitted by token: {', '.join(unreadable)})",
                )
            )
        else:
            rep.findings.append(CheckFinding("repo_settings", "OK", "All repo settings match config"))

    expected_checks = set(cfg["ruleset"]["effective_required_checks"])
    rs_name = cfg["ruleset"]["name"]
    if is_private:
        rep.findings.append(
            CheckFinding(
                "ruleset",
                "PENDING_PUBLIC",
                f"Private repo on GitHub Free; ruleset deferred until public. Expected checks: {sorted(expected_checks)}",
            )
        )
    else:
        rs_status, rs_list = client.request("GET", f"/repos/{owner}/{repo}/rulesets")
        if rs_status != 200 or not isinstance(rs_list, list):
            rep.findings.append(CheckFinding("ruleset", "FAIL", f"GET rulesets failed ({rs_status})"))
        else:
            match = next((r for r in rs_list if r.get("name") == rs_name), None)
            if match is None:
                rep.findings.append(
                    CheckFinding(
                        "ruleset",
                        "DRIFT",
                        f"Missing active ruleset '{rs_name}' (expected checks: {sorted(expected_checks)})",
                    )
                )
            else:
                d_status, rs_detail = client.request("GET", f"/repos/{owner}/{repo}/rulesets/{match['id']}")
                if d_status != 200 or not isinstance(rs_detail, dict):
                    rep.findings.append(CheckFinding("ruleset", "FAIL", f"GET ruleset detail failed ({d_status})"))
                else:
                    actual_checks = extract_ruleset_checks(rs_detail)
                    active_ok = rs_detail.get("enforcement") == cfg["ruleset"]["enforcement"]
                    missing = sorted(expected_checks - actual_checks)
                    if not active_ok or missing:
                        rep.findings.append(
                            CheckFinding(
                                "ruleset",
                                "DRIFT",
                                f"enforcement={rs_detail.get('enforcement')}, missing_checks={missing}",
                            )
                        )
                    else:
                        rep.findings.append(
                            CheckFinding("ruleset", "OK", f"Active ruleset enforces checks: {sorted(actual_checks)}")
                        )

    if repo_root is not None:
        raw_wf_findings = evaluate_workflow_standards(repo_root, cfg)
        if strict_warnings or force_enforce_rules:
            # Re-evaluate raw mode overrides cleanly when promoting/auditing
            override_cfg = copy.deepcopy(cfg)
            rm = dict((override_cfg.get("workflow_standards") or {}).get("rule_modes") or {})
            for r in (force_enforce_rules or set()):
                rm[r] = "enforce"
            if strict_warnings:
                for k, v in list(rm.items()):
                    if str(v).lower() == "warn":
                        rm[k] = "enforce"
            override_cfg.setdefault("workflow_standards", {})["rule_modes"] = rm
            raw_wf_findings = evaluate_workflow_standards(repo_root, override_cfg)
        rep.findings.extend(raw_wf_findings)
    rep.findings = apply_rule_modes(
        rep.findings, cfg, strict_warnings=strict_warnings, force_enforce_rules=force_enforce_rules
    )
    return rep


def render_markdown_summary(rep: ComplianceReport) -> str:
    vis = "private" if rep.private else "public"
    lines = [
        f"## Repo Compliance Report (`{rep.repo}` | {vis} | mode: `{rep.config_source}`)",
        "",
        "| Category | Status | Details |",
        "| :--- | :--- | :--- |",
    ]
    for f in rep.findings:
        lines.append(f"| `{f.category}` | **{f.status}** | {f.detail} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate GitHub repository compliance.")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--config-dir", type=Path, default=None)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--summary-file", type=Path, default=None)
    parser.add_argument("--strict-warnings", action="store_true", help="Treat WARN-mode rules as FAIL")
    parser.add_argument(
        "--force-enforce-rule",
        action="append",
        default=[],
        help="Force specific rule category to 'enforce' mode during readiness audits (repeatable)",
    )
    args = parser.parse_args(argv)

    cfg, has_central = load_effective_config(args.config_dir, args.repo)
    rep = evaluate_repo(
        GitHubClient(),
        args.owner,
        cfg,
        has_central_config=has_central,
        repo_root=args.repo_root,
        strict_warnings=bool(args.strict_warnings),
        force_enforce_rules=set(args.force_enforce_rule or []),
    )
    md = render_markdown_summary(rep)
    if args.summary_file:
        with args.summary_file.open("a", encoding="utf-8") as fh:
            fh.write(md)
    print(md)
    for f in rep.findings:
        if f.status == "WARN":
            print(f"::warning title=Repo Compliance (warn)::{f.category}: {f.detail}")
    return 1 if rep.has_failures else 0


if __name__ == "__main__":
    sys.exit(main())
