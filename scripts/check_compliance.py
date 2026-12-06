from __future__ import annotations

import argparse
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

VERSION = "0.2.0"

HELP_AGENT = f"""check_compliance v{VERSION} — Repository compliance and engineering standards evaluator
synopsis: check_compliance.py [-ha|--help-agent] [-V|--version] --owner OWNER --repo REPO [--config-dir DIR] [--repo-root DIR] [--summary-file FILE] [--json]
commands:
  --owner OWNER       GitHub repository owner (required)
  --repo REPO         GitHub repository name (required)
  --config-dir DIR    Central github-config directory with defaults.yml and repos/<repo>.yml
  --repo-root DIR     Checked-out repository root for workflow and engineering standards checks
  --summary-file FILE Append Markdown report to FILE
  --json              Emit pure JSON report to stdout
exit_codes: 0=ok | 1=drift_or_failure | 2=usage_error"""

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
        "require_release_compliance_gate": True,
        "require_release_please_config_standards": True,
        "require_release_please_rebase": True,
        "require_auto_merge_release": True,
        "require_weekly_base_rebuild": False,
    },
    "engineering_standards": {
        "require_readme": True,
        "require_agents_md": True,
        "require_claude_md": True,
        "require_openspec": True,
        "require_tests": True,
        "require_no_backslashes": True,
        "require_gitignore": True,
        "require_no_committed_env": True,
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
    def __init__(self, token: str | None = None, api_base: str = "https://api.github.com") -> None:
        self.token = token or os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
        self.api_base = api_base.rstrip("/")

    def request(self, method: str, path: str) -> tuple[int, Any]:
        url = f"{self.api_base}/{path.lstrip('/')}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "bicole-repo-compliance",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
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
            return exc.code, parsed


@dataclass
class CheckFinding:
    category: str
    status: str  # OK, DRIFT, PENDING_PUBLIC, FAIL
    detail: str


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

    if standards.get("require_compliance_workflow", True):
        comp_wf = wf_dir / "compliance.yml"
        if comp_wf.exists():
            findings.append(CheckFinding("workflow:compliance", "OK", "compliance.yml present"))
        else:
            findings.append(CheckFinding("workflow:compliance", "FAIL", "Missing .github/workflows/compliance.yml"))

    release_wf = wf_dir / "release.yml"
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
            if standards.get("require_auto_merge_release", True):
                auto_merge_wf = wf_dir / "auto-merge-release.yml"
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
    return findings


def find_hardcoded_backslashes(root: Path) -> list[str]:
    """Scan code/config files for hardcoded Windows backslashes in file paths."""
    violations: list[str] = []
    drive_re = re.compile(r"""(?i)\b[a-z]:\\(?![ntr0abfv"'\\])[a-zA-Z0-9_.\-]""")
    path_sep_re = re.compile(
        r"""(?i)['"](?![^'"]*[\^\$\*\+\?\{\}\[\]\|])[^'"]*[a-zA-Z0-9_\-]+\\(?![ntr0abfvdsSwWbBuxU"'\\\.])[a-zA-Z0-9_.\-]{2,}[^'"]*['"]"""
    )
    regex_line_hint = re.compile(
        r"""(?i)(\bre\.compile\b|\b-match\b|\b-notmatch\b|\b-replace\b|\bValidatePattern\b|\bsed\s+['"]|\bregex|\bpattern\s*=)"""
    )
    code_exts = {".py", ".go", ".ts", ".js", ".sh", ".ps1", ".yaml", ".yml", ".json"}
    ignore_dirs = {
        ".git", ".venv", "node_modules", "__pycache__", ".pytest_cache",
        ".history", "dist", "build", "web", "data", "state", "work", "letsencrypt",
    }

    for p in root.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in code_exts:
            continue
        if any(part in ignore_dirs for part in p.parts):
            continue
        try:
            for line_num, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("#") or stripped.startswith("//"):
                    continue
                if drive_re.search(line) or (path_sep_re.search(line) and not regex_line_hint.search(line)):
                    rel = p.relative_to(root).as_posix()
                    violations.append(f"{rel}:{line_num}")
                    if len(violations) >= 10:
                        return violations
        except OSError:
            continue
    return violations


def evaluate_engineering_standards(repo_root: Path, cfg: dict[str, Any]) -> list[CheckFinding]:
    """Evaluate universal engineering standards (docs, OpenSpec, tests, paths, git hygiene)."""
    findings: list[CheckFinding] = []
    std = cfg.get("engineering_standards", {})

    if std.get("require_readme", True):
        has_readme = (repo_root / "README.md").exists() or (repo_root / "readme.md").exists()
        findings.append(
            CheckFinding(
                "engineering:readme",
                "OK" if has_readme else "FAIL",
                "README.md present" if has_readme else "Missing README.md in repository root",
            )
        )

    if std.get("require_agents_md", True):
        has_agents = (
            (repo_root / "AGENTS.md").exists()
            or (repo_root / ".agents" / "rules" / "AGENTS.md").exists()
            or (repo_root / ".agents" / "rules").is_dir()
        )
        findings.append(
            CheckFinding(
                "engineering:agents-md",
                "OK" if has_agents else "FAIL",
                "AGENTS.md / .agents/rules present" if has_agents else "Missing AGENTS.md or .agents/rules/",
            )
        )

    if std.get("require_claude_md", True):
        has_claude = (
            (repo_root / "CLAUDE.md").exists()
            or (repo_root / ".claude" / "CLAUDE.md").exists()
            or (repo_root / ".claude").is_dir()
        )
        findings.append(
            CheckFinding(
                "engineering:claude-md",
                "OK" if has_claude else "FAIL",
                "CLAUDE.md / .claude present" if has_claude else "Missing CLAUDE.md or .claude/",
            )
        )

    if std.get("require_openspec", True):
        has_openspec = (repo_root / "openspec").is_dir() and (repo_root / "openspec" / "config.yaml").is_file()
        findings.append(
            CheckFinding(
                "engineering:openspec",
                "OK" if has_openspec else "FAIL",
                "openspec/config.yaml present" if has_openspec else "Missing openspec/config.yaml",
            )
        )

    if std.get("require_tests", True):
        has_test_dir = any((repo_root / d).is_dir() for d in ("tests", "test", "spec"))
        test_files = [
            f
            for pat in ("**/test_*.py", "**/*_test.go", "**/test_*.sh", "**/*.Tests.ps1")
            for f in repo_root.glob(pat)
            if ".venv" not in f.parts and "node_modules" not in f.parts
        ]
        has_tests = has_test_dir or bool(test_files)
        findings.append(
            CheckFinding(
                "engineering:tests",
                "OK" if has_tests else "FAIL",
                "Automated test suite present" if has_tests else "No automated tests found (tests/, test_*.py, *_test.go, test_*.sh)",
            )
        )

    if std.get("require_no_backslashes", True):
        violations = find_hardcoded_backslashes(repo_root)
        if violations:
            findings.append(
                CheckFinding(
                    "engineering:path-abstraction",
                    "FAIL",
                    f"Hardcoded Windows backslash path(s) found: {', '.join(violations[:5])}",
                )
            )
        else:
            findings.append(
                CheckFinding("engineering:path-abstraction", "OK", "Zero hardcoded Windows backslash paths")
            )

    if std.get("require_gitignore", True):
        gi = repo_root / ".gitignore"
        if not gi.is_file():
            findings.append(CheckFinding("engineering:gitignore", "FAIL", "Missing .gitignore"))
        else:
            gi_text = gi.read_text(encoding="utf-8", errors="ignore")
            if ".env" not in gi_text:
                findings.append(CheckFinding("engineering:gitignore", "FAIL", ".gitignore missing '.env' entry"))
            else:
                findings.append(CheckFinding("engineering:gitignore", "OK", ".gitignore ignores .env"))

    if std.get("require_no_committed_env", True):
        envs = [
            e.relative_to(repo_root).as_posix()
            for e in repo_root.glob("**/.env")
            if ".venv" not in e.parts and "node_modules" not in e.parts
        ]
        if envs:
            findings.append(CheckFinding("engineering:secrets", "FAIL", f"Exposed .env file(s): {', '.join(envs)}"))
        else:
            findings.append(CheckFinding("engineering:secrets", "OK", "No exposed .env files"))

    return findings


def evaluate_repo(
    client: GitHubClient,
    owner: str,
    cfg: dict[str, Any],
    *,
    has_central_config: bool,
    repo_root: Path | None = None,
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
            if repo_data.get(k) is not None and repo_data.get(k) != v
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
        rep.findings.extend(evaluate_workflow_standards(repo_root, cfg))
        rep.findings.extend(evaluate_engineering_standards(repo_root, cfg))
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
    raw_argv = sys.argv[1:] if argv is None else argv
    if any(arg in raw_argv for arg in ("-ha", "--help-agent")):
        print(HELP_AGENT)
        return 0
    if any(arg in raw_argv for arg in ("-V", "--version")):
        print(f"check_compliance v{VERSION}")
        return 0

    parser = argparse.ArgumentParser(description="Evaluate GitHub repository compliance.")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--config-dir", type=Path, default=None)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--summary-file", type=Path, default=None)
    parser.add_argument("--json", action="store_true", help="Output pure JSON report to stdout")
    parser.add_argument("-ha", "--help-agent", action="store_true", help="Compact agent help")
    parser.add_argument("-V", "--version", action="store_true", help="Print version")
    args = parser.parse_args(argv)

    cfg, has_central = load_effective_config(args.config_dir, args.repo)
    rep = evaluate_repo(GitHubClient(), args.owner, cfg, has_central_config=has_central, repo_root=args.repo_root)
    md = render_markdown_summary(rep)
    if args.summary_file:
        with args.summary_file.open("a", encoding="utf-8") as fh:
            fh.write(md)
    if args.json:
        payload = {
            "repo": rep.repo,
            "private": rep.private,
            "config_source": rep.config_source,
            "has_failures": rep.has_failures,
            "findings": [asdict(f) for f in rep.findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(md)
    return 1 if rep.has_failures else 0


if __name__ == "__main__":
    sys.exit(main())
