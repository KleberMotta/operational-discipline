"""Public-repo hygiene, skill budget, frontmatter, and v1 baseline integrity tests."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import yaml

from rsi.hygiene import find_mojibake, find_private_identifiers, find_real_secrets

REPO_ROOT = Path(__file__).resolve().parent.parent
V1_BASELINE_COMMIT = "7f8c9a46f9d2cad0328fab879cae932f9f624b2d"


def _repo_text_files() -> list[Path]:
    """Return all tracked and untracked (non-ignored) files in the repository."""
    proc = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    paths: list[Path] = []
    for rel in proc.stdout.splitlines():
        p = REPO_ROOT / rel
        if p.is_file() and p.suffix not in {".png", ".jpg", ".db", ".sqlite", ".pyc"}:
            paths.append(p)
    return paths


def test_zero_private_employer_identifiers_repo_wide() -> None:
    violations: list[str] = []
    for path in _repo_text_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        if rel == "LICENSE":
            # Exclude copyright holder line in MIT LICENSE
            text = re.sub(r"Copyright \(c\) \d{4} .*", "", text)
        hits = find_private_identifiers(text, allow_repo_url=True)
        if hits:
            violations.append(f"{rel}: {hits}")
    assert violations == [], f"Private/employer identifiers leaked: {violations}"


def test_zero_real_secrets_repo_wide() -> None:
    violations: list[str] = []
    for path in _repo_text_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        hits = find_real_secrets(text)
        if hits:
            violations.append(f"{rel}: {hits}")
    assert violations == [], f"Real secrets detected: {violations}"


def test_zero_mojibake_repo_wide() -> None:
    violations: list[str] = []
    for path in _repo_text_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        # Strip inline code spans and quoted literal lists used to document/check mojibake markers
        if rel in {
            "SKILL.md",
            "evals/baselines/v1/SKILL.md",
            "references/transcript-auditing.md",
            "evals/baselines/v1/references/transcript-auditing.md",
            "rsi/hygiene.py",
            "tests/test_preflight.py",
        }:
            cleaned = re.sub(r"`[^`]+`", "", text)
            cleaned = re.sub(r'["\'][^"\']*["\']', "", cleaned)
        else:
            cleaned = text
        hits = find_mojibake(cleaned)
        if hits:
            violations.append(f"{rel}: {hits}")
    assert violations == [], f"Mojibake detected: {violations}"


def test_skill_md_line_budget_and_frontmatter() -> None:
    skill = REPO_ROOT / "SKILL.md"
    raw = skill.read_text(encoding="utf-8")
    lines = raw.splitlines()
    assert 150 <= len(lines) <= 175, f"SKILL.md line count {len(lines)} outside [150, 175]"
    fm_match = re.match(r"^---\n(.*?)\n---\n", raw, re.DOTALL)
    assert fm_match is not None, "SKILL.md missing YAML frontmatter"
    front = yaml.safe_load(fm_match.group(1))
    assert front["name"] == "operational-discipline"
    assert isinstance(front["description"], str) and len(front["description"]) >= 80


def test_v1_baseline_snapshot_matches_main_branch() -> None:
    for rel in [
        "SKILL.md",
        "references/failure-catalog.md",
        "references/transcript-auditing.md",
    ]:
        expected = subprocess.run(
            ["git", "show", f"{V1_BASELINE_COMMIT}:{rel}"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        actual = (REPO_ROOT / "evals" / "baselines" / "v1" / rel).read_text(encoding="utf-8")
        assert actual == expected, f"v1 snapshot mismatch for {rel}"


def test_failure_catalog_has_35_patterns_and_eval_suites_complete() -> None:
    catalog = (REPO_ROOT / "references" / "failure-catalog.md").read_text(encoding="utf-8")
    headings = re.findall(r"^### (\d+)\.\s+", catalog, re.MULTILINE)
    assert [int(n) for n in headings] == list(range(1, 36))

    cases_doc = yaml.safe_load((REPO_ROOT / "evals" / "cases.yaml").read_text(encoding="utf-8"))
    cases = cases_doc["cases"]
    assert len(cases) == 12
    assert [c["id"] for c in cases] == [f"FINAL-{i:02d}" for i in range(1, 13)]
    assert sum(1 for c in cases if c["category"] == "control") == 3
    assert sum(1 for c in cases if c["category"] == "adversarial") == 9

    triggers_doc = yaml.safe_load((REPO_ROOT / "evals" / "triggers.yaml").read_text(encoding="utf-8"))
    queries = triggers_doc["queries"]
    assert len(queries) == 20
    assert sum(1 for q in queries if q["should_trigger"]) == 10
    assert sum(1 for q in queries if not q["should_trigger"]) == 10


def test_gitleaks_config_is_narrow_and_still_catches_real_tokens(tmp_path: Path) -> None:
    cfg = REPO_ROOT / ".gitleaks.toml"
    assert cfg.exists()
    cfg_text = cfg.read_text(encoding="utf-8")
    # Ensure we never excluded broad source/test directories
    assert "evals/" not in cfg_text
    assert "tests/" not in cfg_text
    # Negative test: another key outside the 2 synthetic fixtures MUST still be caught by find_real_secrets
    fake_real = "sk-" + "live-" + "9999999999abcdef1234"
    assert find_real_secrets(fake_real) == ["anthropic_or_openai_key"]
