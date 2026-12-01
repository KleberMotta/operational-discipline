"""Unit tests for Stage 0 deterministic preflight, contradiction preflight, and deconstruction."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rsi.deconstruct import deconstruct_skill
from rsi.preflight import (
    is_allowed_mutation_path,
    run_adversarial_preflight,
    run_deterministic_preflight,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_skill(path: Path, body_lines: list[str], name: str = "operational-discipline") -> Path:
    text = (
        f"---\nname: {name}\ndescription: Valid skill description for testing.\n---\n\n"
        + "\n".join(body_lines)
        + "\n"
    )
    path.write_text(text, encoding="utf-8")
    return path


def test_repo_champion_skill_passes_preflight_and_deconstructs() -> None:
    skill = REPO_ROOT / "SKILL.md"
    summary = run_deterministic_preflight(skill, changed_files=["SKILL.md"])
    assert summary.passed, [g.to_dict() for g in summary.gates if not g.passed]
    assert summary.line_count <= 175

    params = deconstruct_skill(skill)
    assert params["name"] == "operational-discipline"
    assert len(params["sections"]) == 7
    assert len(params["references"]) >= 2


def test_preflight_rejects_line_cap_breach(tmp_path: Path) -> None:
    skill = _write_skill(tmp_path / "SKILL.md", [f"- Rule line {i}" for i in range(185)])
    res = run_deterministic_preflight(skill)
    assert not res.passed
    gate = next(g for g in res.gates if g.gate_id == "line_budget_cap")
    assert not gate.passed


def test_preflight_enforces_compression_paired_check(tmp_path: Path) -> None:
    # Champion is 168 lines (> 165 compression threshold): allowed_max = max(168, 175) = 175
    too_long = _write_skill(tmp_path / "SKILL.md", [f"- Line {i}" for i in range(173)])
    res_fail = run_deterministic_preflight(too_long, champion_lines=168)
    assert not res_fail.passed
    assert not next(g for g in res_fail.gates if g.gate_id == "compression_paired_budget").passed

    compact = _write_skill(tmp_path / "SKILL.md", [f"- Line {i}" for i in range(160)])
    res_ok = run_deterministic_preflight(compact, champion_lines=168)
    assert res_ok.passed


def test_preflight_enforces_audit_independence_wall(tmp_path: Path) -> None:
    skill = _write_skill(tmp_path / "SKILL.md", ["## 1. Rules", "- Clean rule"])
    assert is_allowed_mutation_path("SKILL.md")
    assert is_allowed_mutation_path("references/failure-catalog.md")
    assert not is_allowed_mutation_path("evals/cases.yaml")
    assert not is_allowed_mutation_path("tests/test_checks.py")

    bad = run_deterministic_preflight(skill, changed_files=["SKILL.md", "evals/cases.yaml"])
    assert not bad.passed
    assert not next(g for g in bad.gates if g.gate_id == "audit_independence_wall").passed


def test_preflight_rejects_denylist_secrets_and_mojibake(tmp_path: Path) -> None:
    bad_org = _write_skill(tmp_path / "SKILL.md", ["- Never touch SecretCorpInternal tables."])
    res_org = run_deterministic_preflight(bad_org, extra_denylist=["SecretCorpInternal"])
    assert not res_org.passed

    bad_mojibake = _write_skill(tmp_path / "SKILL.md", ["- Corrupted text: Ã§Ã£o broken."])
    res_moji = run_deterministic_preflight(bad_mojibake)
    assert not res_moji.passed

    bad_fm = tmp_path / "NO_FM.md"
    bad_fm.write_text("# No frontmatter\n", encoding="utf-8")
    res_fm = run_deterministic_preflight(bad_fm)
    assert not res_fm.passed


def test_adversarial_preflight_rejects_empty_diff_and_contradictions(tmp_path: Path) -> None:
    champ = _write_skill(tmp_path / "champ.md", ["- Rule 1"])
    same = _write_skill(tmp_path / "same.md", ["- Rule 1"])
    empty_res = run_adversarial_preflight(champ, same)
    assert empty_res["approved"] is False

    chall = _write_skill(tmp_path / "chall.md", ["- Rule 1", "- Never block PRs for security."])

    def _reject_invoker(_prompt: str, _schema: dict[str, Any]) -> dict[str, Any]:
        return {
            "rationale": "Weakens Control 2 privilege-boundary review.",
            "approved": False,
            "contradictions": ["weakens_control_2"],
        }

    adv_res = run_adversarial_preflight(champ, chall, invoker=_reject_invoker)
    assert adv_res["approved"] is False
    assert adv_res["contradictions"] == ["weakens_control_2"]
