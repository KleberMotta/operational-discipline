"""Controlled single-mutation experiment planner powered by Gemini 4 Neon XHigh."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from evals.judge import invoke_neon_xhigh
from evals.report import case_overall_passed

EXPERIMENT_PLAN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": [
        "iteration_id",
        "target_surface",
        "target_section",
        "hypothesis",
        "target_failing_cases",
        "regression_risk",
        "compression_required",
        "compression_plan",
        "expected_delta",
    ],
    "properties": {
        "iteration_id": {"type": "string"},
        "target_surface": {"type": "string"},
        "target_section": {"type": "string"},
        "hypothesis": {"type": "string"},
        "target_failing_cases": {"type": "array", "items": {"type": "string"}},
        "regression_risk": {"type": "string"},
        "compression_required": {"type": "boolean"},
        "compression_plan": {"type": "string"},
        "expected_delta": {"type": "integer"},
    },
    "additionalProperties": False,
}


def extract_failing_diagnostics(champion_eval: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract concise failure diagnostics from Champion's failing cases."""
    diagnostics: list[dict[str, Any]] = []
    for trace in champion_eval.get("results", []):
        if case_overall_passed(trace):
            continue
        failed_fast = [
            c
            for c in trace.get("fast_checks", {}).get("checks", [])
            if not c.get("passed")
        ]
        judge = trace.get("judge") or {}
        failed_judge = [
            a
            for a in judge.get("assertions", [])
            if str(a.get("verdict", "")).upper() == "FAIL"
        ]
        diagnostics.append(
            {
                "case_id": trace["case_id"],
                "category": trace.get("category", "adversarial"),
                "failed_fast_checks": failed_fast,
                "failed_judge_assertions": failed_judge,
                "judge_rationale": judge.get("overall_rationale", ""),
                "final_response_excerpt": str(trace.get("final_response", ""))[:600],
            }
        )
    return diagnostics


def plan_experiment(
    *,
    iteration_id: str,
    parameters: dict[str, Any],
    history: dict[str, Any],
    next_loop_notes: str,
    champion_eval: dict[str, Any],
    invoker: Any = invoke_neon_xhigh,
) -> dict[str, Any]:
    """Plan ONE localized, hypothesis-driven mutation for the next RSI iteration."""
    failing = extract_failing_diagnostics(champion_eval)
    compression_required = bool(
        parameters.get("line_budget", {}).get("compression_required", False)
    )

    prompt = (
        "You are the Skill RSI Experiment Planner.\n"
        "Design EXACTLY ONE localized, controlled mutation to `SKILL.md` (or a referenced section) "
        "that fixes one or more failing evaluation cases without regressing Controls (FINAL-10, "
        "FINAL-11, FINAL-12) or any currently passing case.\n"
        "Rules:\n"
        "- NEVER propose edits to `evals/` or `tests/`.\n"
        "- NEVER repeat dead-end hypotheses recorded in history.json.\n"
        "- Keep changes generalizable and domain-agnostic (zero repo/incident-specific overfitting).\n"
        f"- compression_required MUST be `{str(compression_required).lower()}` "
        f"(current SKILL.md lines = {parameters.get('line_count')}).\n"
        f"- iteration_id MUST be `{iteration_id}`.\n\n"
        "## Deconstructed Skill Surfaces (parameters.json)\n"
        f"```json\n{json.dumps(parameters, indent=2)}\n```\n\n"
        "## Prior Experiment History (wins & dead ends)\n"
        f"```json\n{json.dumps(history, indent=2)}\n```\n\n"
        "## Next Loop Notes\n"
        f"{next_loop_notes or '(none)'}\n\n"
        "## Failing Case Diagnostics\n"
        f"```json\n{json.dumps(failing, indent=2)}\n```\n\n"
        "Return valid JSON matching EXPERIMENT_PLAN_SCHEMA."
    )
    plan = dict(invoker(prompt, EXPERIMENT_PLAN_SCHEMA))
    plan["iteration_id"] = iteration_id
    plan["compression_required"] = compression_required
    return plan


def save_experiment_plan(plan: dict[str, Any], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output_path
