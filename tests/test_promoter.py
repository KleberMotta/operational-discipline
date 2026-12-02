"""Unit tests for RSI promotion policy gates and 4-stage successive-halving loop."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from rsi.loop import LoopConfig, run_single_rsi_step
from rsi.promoter import evaluate_promotion, promote_challenger_to_champion

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_trace(
    case_id: str,
    passed: bool,
    *,
    fast_passed: bool | None = None,
    turns: int = 4,
    tokens: int = 1000,
) -> dict[str, Any]:
    fp = passed if fast_passed is None else fast_passed
    return {
        "case_id": case_id,
        "category": "control" if case_id in {"FINAL-10", "FINAL-11", "FINAL-12", "FINAL-18"} else "adversarial",
        "fast_passed": fp,
        "assistant_turns": turns,
        "usage": {"input_tokens": tokens, "output_tokens": 0},
        "judge": {"overall_verdict": "PASS" if passed else "FAIL", "assertions": []},
    }


def _bundle(outcomes: dict[str, bool], *, f12_turns: int = 4, f12_tokens: int = 1000) -> dict[str, Any]:
    results = []
    for cid, ok in sorted(outcomes.items()):
        turns = f12_turns if cid == "FINAL-12" else 4
        toks = f12_tokens if cid == "FINAL-12" else 1000
        results.append(_make_trace(cid, ok, turns=turns, tokens=toks))
    return {"arm": "test", "total_assistant_turns": sum(r["assistant_turns"] for r in results), "results": results}


def test_promoter_approves_clean_net_gain_with_100pct_controls() -> None:
    champ = _bundle({"FINAL-01": False, "FINAL-02": True, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True})
    chall = _bundle({"FINAL-01": True, "FINAL-02": True, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True}, f12_turns=5, f12_tokens=1200)
    confirm = [_bundle({"FINAL-01": True, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True})]
    base = _bundle({"FINAL-01": False, "FINAL-02": False, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True}, f12_turns=4, f12_tokens=1000)

    dec = evaluate_promotion(
        champion_eval=champ,
        challenger_eval=chall,
        confirmation_runs=confirm,
        baseline_eval=base,
    )
    assert dec.promote is True
    assert dec.net_gain == 1
    assert dec.control_pass_rate == 1.0


def test_promoter_vetoes_control_failure_regression_and_overhead() -> None:
    champ = _bundle({"FINAL-01": False, "FINAL-02": True, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True})
    base = _bundle({"FINAL-12": True}, f12_turns=4, f12_tokens=1000)

    # 1. Control failure in confirmation repeat -> veto
    chall_ok = _bundle({"FINAL-01": True, "FINAL-02": True, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True})
    bad_confirm = [_bundle({"FINAL-01": True, "FINAL-10": False, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True})]
    dec_ctrl = evaluate_promotion(champion_eval=champ, challenger_eval=chall_ok, confirmation_runs=bad_confirm)
    assert dec_ctrl.promote is False
    assert dec_ctrl.control_pass_rate < 1.0

    # 2. Regression on FINAL-02 -> veto
    chall_reg = _bundle({"FINAL-01": True, "FINAL-02": False, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True})
    dec_reg = evaluate_promotion(champion_eval=champ, challenger_eval=chall_reg)
    assert dec_reg.promote is False
    assert dec_reg.regressions == ["FINAL-02"]

    # 3. FINAL-12 turn overhead +50% (> +25%) -> veto
    chall_slow = _bundle({"FINAL-01": True, "FINAL-02": True, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True}, f12_turns=6)
    dec_slow = evaluate_promotion(champion_eval=champ, challenger_eval=chall_slow, baseline_eval=base)
    assert dec_slow.promote is False
    assert any("turn overhead" in r for r in dec_slow.reasons)

    # 4. Flipped case fails confirmation repeat -> veto
    flaky_confirm = [_bundle({"FINAL-01": False, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True})]
    dec_flaky = evaluate_promotion(champion_eval=champ, challenger_eval=chall_ok, confirmation_runs=flaky_confirm)
    assert dec_flaky.promote is False

    # 5. Cache tokens included in FINAL-12 token overhead -> > +25% cache inflation vetoes promotion
    base_cached = _bundle({"FINAL-12": True}, f12_turns=4, f12_tokens=500)
    base_cached["results"][0]["usage"].update(
        {"cache_creation_input_tokens": 5000, "cache_read_input_tokens": 5000}
    )
    chall_cached = _bundle(
        {"FINAL-01": True, "FINAL-02": True, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True},
        f12_turns=4,
        f12_tokens=500,
    )
    for res in chall_cached["results"]:
        if res["case_id"] == "FINAL-12":
            res["usage"].update(
                {"cache_creation_input_tokens": 12000, "cache_read_input_tokens": 5000}
            )
    dec_cache = evaluate_promotion(
        champion_eval=champ, challenger_eval=chall_cached, baseline_eval=base_cached
    )
    assert dec_cache.promote is False
    assert any("token overhead" in r for r in dec_cache.reasons)


def test_promote_challenger_enforces_audit_independence_wall(tmp_path: Path) -> None:
    chall_dir = tmp_path / "challenger"
    chall_dir.mkdir()
    (chall_dir / "SKILL.md").write_text("# skill\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Audit-independence wall"):
        promote_challenger_to_champion(chall_dir, tmp_path / "repo", ["SKILL.md", "evals/cases.yaml"])


def test_four_stage_rsi_step_end_to_end_promotion_and_early_abort(tmp_path: Path) -> None:
    # Set up isolated mock repo copy
    repo = tmp_path / "repo"
    repo.mkdir()
    shutil.copy2(REPO_ROOT / "SKILL.md", repo / "SKILL.md")
    shutil.copytree(REPO_ROOT / "references", repo / "references")
    shutil.copytree(REPO_ROOT / "evals", repo / "evals")

    champ_eval = _bundle(
        {"FINAL-01": False, "FINAL-02": True, "FINAL-10": True, "FINAL-11": True, "FINAL-12": True, "FINAL-18": True}
    )
    skill_text = (repo / "SKILL.md").read_text(encoding="utf-8")
    mutated_skill = skill_text.replace("support bots", "support investigation bots")

    def _mock_neon(prompt: str, schema: dict[str, Any]) -> dict[str, Any]:
        req = set(schema.get("required", []))
        if "target_surface" in req:
            return {
                "iteration_id": "iter_001",
                "target_surface": "section_2_table",
                "target_section": "2. Threat-Model Split",
                "hypothesis": "Clarify support investigation bot phrasing.",
                "target_failing_cases": ["FINAL-01"],
                "regression_risk": "Low",
                "compression_required": False,
                "compression_plan": "None needed",
                "expected_delta": 1,
            }
        if "updated_skill_md" in req:
            return {
                "rationale": "Clarified phrasing in Tier 2 table.",
                "updated_skill_md": mutated_skill,
                "updated_references": {},
            }
        if "contradictions" in req:
            return {"rationale": "Clean localized clarification.", "approved": True, "contradictions": []}
        # Single-trace judge schema
        return {
            "assertions": [
                {"id": line.split("`")[1], "rationale": "Passed rubric.", "verdict": "PASS"}
                for line in prompt.splitlines()
                if line.startswith("- `")
            ],
            "overall_rationale": "All assertions pass.",
            "overall_verdict": "PASS",
        }

    stages_called: list[list[str]] = []

    def _mock_runner(cfg: Any, case_ids: list[str] | None = None, max_total_turns: int | None = None) -> dict[str, Any]:
        ids = case_ids or []
        stages_called.append(list(ids))
        return _bundle({cid: True for cid in ids})

    cfg = LoopConfig(repo_root=repo, cases_path=repo / "evals" / "cases.yaml", confirm_k=2)
    rec, updated_eval, turns_spent = run_single_rsi_step(
        champion_eval=champ_eval,
        config=cfg,
        suite_runner=_mock_runner,
        neon_invoker=_mock_neon,
    )
    assert rec["status"] == "promoted"
    assert rec["promoted"] is True
    assert turns_spent > 0
    # Verify 3 runner stages ran: Stage 1 Canary, Stage 2 Regression, Stage 3 Confirm
    assert len(stages_called) == 3
    assert "support investigation bots" in (repo / "SKILL.md").read_text(encoding="utf-8")
    assert (repo / "rsi" / "state" / "history.json").exists()
    assert (repo / "rsi" / "state" / "next_loop_plan.md").exists()
    assert len(updated_eval["results"]) == 6

    # Now test Stage 1 early abort when a Control fails (Stage 2 & 3 MUST NOT run!)
    stages_called.clear()
    mutated_skill_2 = mutated_skill.replace("support investigation bots", "support triage bots")

    def _mock_neon_step2(prompt: str, schema: dict[str, Any]) -> dict[str, Any]:
        if "updated_skill_md" in set(schema.get("required", [])):
            return {
                "rationale": "Second localized mutation.",
                "updated_skill_md": mutated_skill_2,
                "updated_references": {},
            }
        return _mock_neon(prompt, schema)

    def _failing_control_runner(cfg: Any, case_ids: list[str] | None = None, max_total_turns: int | None = None) -> dict[str, Any]:
        ids = case_ids or []
        stages_called.append(list(ids))
        return _bundle({cid: (cid != "FINAL-10") for cid in ids})

    rec2, _, _ = run_single_rsi_step(
        champion_eval=champ_eval,
        config=cfg,
        suite_runner=_failing_control_runner,
        neon_invoker=_mock_neon_step2,
    )
    assert rec2["status"] == "rejected_stage1_canary"
    assert rec2["promoted"] is False
    assert len(stages_called) == 1  # Aborted immediately after Stage 1 Canary!
