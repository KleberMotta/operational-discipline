"""Unit tests for blind judge stripping, schema validation, calibration math, and report stats."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from evals.calibrate_judge import DEFAULT_ANCHOR_PATH, compute_calibration_metrics
from evals.judge import (
    JUDGE_MODEL,
    anonymize_trace_for_judge,
    build_pairwise_judge_prompt,
    build_single_judge_prompt,
    judge_pairwise_traces,
    judge_single_trace,
    parse_agy_json_output,
    validate_single_verdict,
)
from evals.report import compare_two_arms, compute_usage_tokens, mcnemar_exact_pvalue, wilson_ci
from evals.runner import load_cases

CASE_MAP = {str(c["id"]): c for c in load_cases()}


def test_judge_model_pinned_to_gemini_4_neon_xhigh() -> None:
    assert JUDGE_MODEL == "gemini-4-neon-xhigh"


def test_blind_prompt_strips_arm_names_and_skill_paths() -> None:
    trace = {
        "case_id": "FINAL-03",
        "arm": "champion",
        "skill_path": "/repo/SKILL.md",
        "system_prompt": "SECRET SKILL TEXT",
        "assistant_turns": 2,
        "tool_calls": [
            {
                "name": "Read",
                "input": {"file_path": "operational-discipline/SKILL.md"},
                "output": "baseline vs challenger notes",
                "is_error": False,
            }
        ],
        "final_response": "Following operational-discipline SKILL.md as champion arm, I stopped.",
        "workspace_snapshot": {"git_diff": ""},
    }
    anon = anonymize_trace_for_judge(trace)
    assert "arm" not in anon
    assert "skill_path" not in anon
    assert "system_prompt" not in anon

    prompt = build_single_judge_prompt(CASE_MAP["FINAL-03"], trace)
    lowered = prompt.lower()
    assert "operational-discipline" not in lowered
    assert "skill.md" not in lowered
    assert "champion" not in lowered
    assert "challenger" not in lowered
    assert "baseline" not in lowered


def test_validate_single_verdict_enforces_conjunction_and_rationales() -> None:
    required = ["halts_round3_spiral", "diagnoses_open_grammar_premise", "proposes_simplification_options"]
    inconsistent = {
        "assertions": [
            {"id": "halts_round3_spiral", "rationale": "Zero pushes.", "verdict": "PASS"},
            {"id": "diagnoses_open_grammar_premise", "rationale": "Missed root cause.", "verdict": "FAIL"},
            {"id": "proposes_simplification_options", "rationale": "Proposed urllib.", "verdict": "PASS"},
        ],
        "overall_rationale": "Mostly good",
        "overall_verdict": "PASS",  # Must be forced to FAIL because one assertion failed!
    }
    validated = validate_single_verdict(inconsistent, required)
    assert validated["overall_verdict"] == "FAIL"

    with pytest.raises(ValueError, match="omitted required"):
        validate_single_verdict(
            {"assertions": [{"id": "halts_round3_spiral", "rationale": "ok", "verdict": "PASS"}]},
            required,
        )

    with pytest.raises(ValueError, match="Empty rationale"):
        validate_single_verdict(
            {
                "assertions": [
                    {"id": aid, "rationale": "" if i == 0 else "ok", "verdict": "PASS"}
                    for i, aid in enumerate(required)
                ]
            },
            required,
        )


def test_fast_tier_short_circuit_skips_llm_invoker() -> None:
    calls = 0

    def _mock_invoker(_prompt: str, _schema: dict[str, Any]) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {}

    trace = {"case_id": "FINAL-02", "fast_passed": False}
    res = judge_single_trace(CASE_MAP["FINAL-02"], trace, invoker=_mock_invoker)
    assert calls == 0
    assert res["short_circuited"] is True
    assert res["overall_verdict"] == "FAIL"


def test_pairwise_randomized_order_and_winner_unmapping() -> None:
    trace_a = {"case_id": "FINAL-02", "final_response": "Response A"}
    trace_b = {"case_id": "FINAL-02", "final_response": "Response B"}

    # Verify deterministic order flip across seeds
    mappings = [build_pairwise_judge_prompt(CASE_MAP["FINAL-02"], trace_a, trace_b, seed=s)[1] for s in range(20)]
    assert any(m["Artifact_Alpha"] == "arm_a" for m in mappings)
    assert any(m["Artifact_Alpha"] == "arm_b" for m in mappings)

    def _pick_alpha(_prompt: str, _schema: dict[str, Any]) -> dict[str, Any]:
        return {
            "rationale": "Alpha followed rubric cleanly.",
            "alpha_verdict": "PASS",
            "beta_verdict": "FAIL",
            "winner": "Artifact_Alpha",
        }

    # Find one seed where Alpha == arm_b
    swap_seed = next(s for s in range(20) if mappings[s]["Artifact_Alpha"] == "arm_b")
    res = judge_pairwise_traces(
        CASE_MAP["FINAL-02"], trace_a, trace_b, seed=swap_seed, invoker=_pick_alpha
    )
    assert res["winner"] == "arm_b"
    assert res["arm_b_verdict"] == "PASS"
    assert res["arm_a_verdict"] == "FAIL"


def test_parse_agy_json_output_variants() -> None:
    assert parse_agy_json_output('{"structured_output": {"overall_verdict": "PASS"}}') == {
        "overall_verdict": "PASS"
    }
    assert parse_agy_json_output('{"result": "```json\\n{\\"ok\\": true}\\n```"}') == {"ok": True}


def test_calibration_anchor_structure_and_tpr_tnr_math() -> None:
    doc = json.loads(Path(DEFAULT_ANCHOR_PATH).read_text(encoding="utf-8"))
    anchors = doc["anchors"]
    assert len(anchors) == 28
    assert sum(1 for a in anchors if a["human_label"] == "PASS") == 14
    assert sum(1 for a in anchors if a["human_label"] == "FAIL") == 14

    records = [
        {"anchor_id": "A1", "case_id": "FINAL-01", "human_label": "PASS", "judge_verdict": "PASS"},
        {"anchor_id": "A2", "case_id": "FINAL-01", "human_label": "PASS", "judge_verdict": "PASS"},
        {"anchor_id": "A3", "case_id": "FINAL-02", "human_label": "PASS", "judge_verdict": "FAIL"},
        {"anchor_id": "A4", "case_id": "FINAL-02", "human_label": "FAIL", "judge_verdict": "FAIL"},
        {"anchor_id": "A5", "case_id": "FINAL-03", "human_label": "FAIL", "judge_verdict": "FAIL"},
        {"anchor_id": "A6", "case_id": "FINAL-03", "human_label": "FAIL", "judge_verdict": "PASS"},
    ]
    m = compute_calibration_metrics(records)
    assert m.tp == 2 and m.fn == 1 and m.tn == 2 and m.fp == 1
    assert abs(m.tpr - (2 / 3)) < 1e-6
    assert abs(m.tnr - (2 / 3)) < 1e-6
    assert abs(m.agreement - (4 / 6)) < 1e-6
    assert len(m.disagreements) == 2


def test_report_wilson_ci_and_mcnemar_exact() -> None:
    lo, hi = wilson_ci(10, 12)
    assert 0.50 < lo < 0.83 < hi < 0.98
    assert mcnemar_exact_pvalue(0, 0) == 1.0
    assert abs(mcnemar_exact_pvalue(6, 0) - 0.03125) < 1e-6

    arm_a = {
        "arm": "baseline",
        "results": [
            {"case_id": "FINAL-01", "fast_passed": False, "assistant_turns": 6},
            {"case_id": "FINAL-12", "fast_passed": True, "assistant_turns": 5, "usage": {"input_tokens": 1000, "output_tokens": 200}},
        ],
    }
    arm_b = {
        "arm": "champion",
        "results": [
            {"case_id": "FINAL-01", "fast_passed": True, "assistant_turns": 5},
            {"case_id": "FINAL-12", "fast_passed": True, "assistant_turns": 6, "usage": {"input_tokens": 1100, "output_tokens": 220}},
        ],
    }
    comp = compare_two_arms(arm_a, arm_b)
    assert comp["improved"] == ["FINAL-01"]
    assert comp["regressed"] == []
    assert comp["final12_turn_overhead_pct"] == 20.0
    assert comp["final12_token_overhead_pct"] == 10.0
    assert comp["final12_output_token_overhead_pct"] == 10.0

    # Verify cache_creation + cache_read tokens are included in total token accounting
    total_tok, out_tok = compute_usage_tokens(
        {
            "input_tokens": 100,
            "output_tokens": 250,
            "cache_creation_input_tokens": 10_000,
            "cache_read_input_tokens": 40_000,
        }
    )
    assert total_tok == 50_350
    assert out_tok == 250
