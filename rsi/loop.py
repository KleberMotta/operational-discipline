"""4-Stage Successive-Halving Skill RSI orchestrator."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from evals.judge import invoke_neon_xhigh, judge_single_trace
from evals.report import CONTROL_CASE_IDS, case_overall_passed
from evals.runner import DEFAULT_CASES_PATH, REPO_ROOT, RunConfig, load_cases, run_suite
from rsi.deconstruct import write_parameters_state
from rsi.mutator import generate_challenger
from rsi.planner import plan_experiment, save_experiment_plan
from rsi.preflight import run_adversarial_preflight, run_deterministic_preflight
from rsi.promoter import evaluate_promotion, promote_challenger_to_champion


@dataclass(frozen=True)
class LoopConfig:
    """Configuration for executing one or more bounded RSI iterations."""

    repo_root: Path = REPO_ROOT
    cases_path: Path = DEFAULT_CASES_PATH
    model: str = "claude-opus-5-5"
    max_iterations: int = 3
    confirm_k: int = 2
    max_opus_turns_per_run: int = 300
    extra_denylist: tuple[str, ...] = ()


def load_history(state_dir: Path) -> dict[str, Any]:
    path = state_dir / "history.json"
    if path.exists():
        return dict(json.loads(path.read_text(encoding="utf-8")))
    return {"iterations": [], "promoted_count": 0, "dead_ends": []}


def save_history(state_dir: Path, history: dict[str, Any]) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / "history.json"
    path.write_text(json.dumps(history, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def load_next_loop_plan(state_dir: Path) -> str:
    path = state_dir / "next_loop_plan.md"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    return ""


def write_next_loop_plan(state_dir: Path, content: str) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / "next_loop_plan.md"
    path.write_text(content.rstrip() + "\n", encoding="utf-8")
    return path


def _judge_bundle(
    bundle: dict[str, Any],
    case_map: dict[str, dict[str, Any]],
    invoker: Any = invoke_neon_xhigh,
    workers: int = 3,
) -> dict[str, Any]:
    results = list(bundle.get("results", []))
    if workers <= 1 or len(results) <= 1 or invoker is not invoke_neon_xhigh:
        for trace in results:
            cid = str(trace["case_id"])
            trace["judge"] = judge_single_trace(case_map[cid], trace, invoker=invoker)
        return bundle

    def _grade(trace: dict[str, Any]) -> dict[str, Any]:
        cid = str(trace["case_id"])
        return judge_single_trace(case_map[cid], trace, invoker=invoker)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        verdicts = list(pool.map(_grade, results))
    for trace, verdict in zip(results, verdicts, strict=True):
        trace["judge"] = verdict
    return bundle


def _merge_eval_bundles(
    arm: str,
    model: str,
    skill_path: Path,
    bundles: list[dict[str, Any]],
) -> dict[str, Any]:
    by_id: dict[str, dict[str, Any]] = {}
    total_turns = 0
    for b in bundles:
        total_turns += int(b.get("total_assistant_turns", 0))
        for trace in b.get("results", []):
            by_id[str(trace["case_id"])] = trace
    ordered = [by_id[cid] for cid in sorted(by_id)]
    return {
        "arm": arm,
        "model": model,
        "skill_path": str(skill_path),
        "total_assistant_turns": total_turns,
        "results": ordered,
    }


def run_single_rsi_step(
    *,
    champion_eval: dict[str, Any],
    baseline_eval: dict[str, Any] | None = None,
    config: LoopConfig = LoopConfig(),
    remaining_turn_budget: int | None = None,
    suite_runner: Any = run_suite,
    neon_invoker: Any = invoke_neon_xhigh,
) -> tuple[dict[str, Any], dict[str, Any], int]:
    """Execute one 4-stage successive-halving RSI iteration.

    Returns (iteration_record, updated_champion_eval, opus_turns_spent).
    """
    state_dir = config.repo_root / "rsi" / "state"
    runs_dir = config.repo_root / "rsi" / "runs"
    skill_path = config.repo_root / "SKILL.md"
    refs_dir = config.repo_root / "references"

    history = load_history(state_dir)
    iter_num = len(history.get("iterations", [])) + 1
    iter_id = f"iter_{iter_num:03d}_{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}"
    run_dir = runs_dir / iter_id
    run_dir.mkdir(parents=True, exist_ok=True)

    # Refresh addressable mutation surfaces
    params = write_parameters_state(skill_path, state_dir / "parameters.json", refs_dir)
    champion_lines = int(params["line_count"])
    next_notes = load_next_loop_plan(state_dir)

    case_map = {str(c["id"]): c for c in load_cases(config.cases_path)}
    champ_by_id = {str(r["case_id"]): r for r in champion_eval.get("results", [])}
    champ_failing = sorted(
        cid for cid, tr in champ_by_id.items() if not case_overall_passed(tr)
    )
    champ_passing = sorted(
        cid for cid, tr in champ_by_id.items() if case_overall_passed(tr)
    )

    if not champ_failing:
        record = {
            "iteration_id": iter_id,
            "status": "skipped_already_perfect",
            "promoted": False,
            "opus_turns_spent": 0,
            "reason": "Champion already passes 100% of evaluated cases.",
        }
        return record, champion_eval, 0

    # Plan + generate isolated Challenger
    exp_plan = plan_experiment(
        iteration_id=iter_id,
        parameters=params,
        history=history,
        next_loop_notes=next_notes,
        champion_eval=champion_eval,
        invoker=neon_invoker,
    )
    save_experiment_plan(exp_plan, run_dir / "experiment_plan.json")

    challenger_dir = run_dir / "challenger"
    mutation = generate_challenger(
        champion_skill_path=skill_path,
        champion_references_dir=refs_dir,
        experiment_plan=exp_plan,
        challenger_dir=challenger_dir,
        invoker=neon_invoker,
    )
    challenger_skill = Path(mutation["challenger_skill_path"])
    changed_files = list(mutation["changed_files"])

    # Stage 0: Deterministic Preflight + Neon XHigh Contradiction Preflight
    det_preflight = run_deterministic_preflight(
        challenger_skill,
        references_dir=challenger_dir / "references",
        champion_lines=champion_lines,
        changed_files=changed_files,
        extra_denylist=config.extra_denylist,
    )
    (run_dir / "preflight_stage0.json").write_text(
        json.dumps(det_preflight.to_dict(), indent=2), encoding="utf-8"
    )
    if not det_preflight.passed:
        return _finalize_iteration(
            state_dir=state_dir,
            run_dir=run_dir,
            history=history,
            iter_id=iter_id,
            exp_plan=exp_plan,
            status="rejected_stage0_deterministic",
            promoted=False,
            reason="Failed Stage 0 deterministic preflight.",
            opus_turns=0,
            champion_eval=champion_eval,
        )

    adv_preflight = run_adversarial_preflight(
        skill_path, challenger_skill, invoker=neon_invoker
    )
    (run_dir / "preflight_adversarial.json").write_text(
        json.dumps(adv_preflight, indent=2), encoding="utf-8"
    )
    if not adv_preflight.get("approved", False):
        return _finalize_iteration(
            state_dir=state_dir,
            run_dir=run_dir,
            history=history,
            iter_id=iter_id,
            exp_plan=exp_plan,
            status="rejected_stage0_contradiction",
            promoted=False,
            reason=f"Adversarial preflight rejected diff: {adv_preflight.get('rationale')}",
            opus_turns=0,
            champion_eval=champion_eval,
        )

    budget_left = (
        remaining_turn_budget
        if remaining_turn_budget is not None
        else config.max_opus_turns_per_run
    )
    opus_spent = 0
    chall_run_cfg = RunConfig(
        arm=f"challenger-{iter_id}",
        model=config.model,
        skill_path=challenger_skill,
        cases_path=config.cases_path,
    )

    # Stage 1 (Canary, k=1): 3 Controls + Champion's failing cases
    canary_ids = sorted(set(CONTROL_CASE_IDS) | set(champ_failing))
    stage1_bundle = suite_runner(
        chall_run_cfg, case_ids=canary_ids, max_total_turns=budget_left
    )
    stage1_bundle = _judge_bundle(stage1_bundle, case_map, invoker=neon_invoker)
    opus_spent += int(stage1_bundle.get("total_assistant_turns", 0))
    budget_left = max(0, budget_left - opus_spent)
    (run_dir / "stage1_canary.json").write_text(
        json.dumps(stage1_bundle, indent=2), encoding="utf-8"
    )

    if stage1_bundle.get("aborted_reason"):
        return _finalize_iteration(
            state_dir=state_dir,
            run_dir=run_dir,
            history=history,
            iter_id=iter_id,
            exp_plan=exp_plan,
            status="aborted_quota_or_budget",
            promoted=False,
            reason=f"Stage 1 aborted: {stage1_bundle['aborted_reason']}",
            opus_turns=opus_spent,
            champion_eval=champion_eval,
        )

    stage1_map = {str(r["case_id"]): r for r in stage1_bundle.get("results", [])}
    failed_controls = [
        cid for cid in CONTROL_CASE_IDS if cid in stage1_map and not case_overall_passed(stage1_map[cid])
    ]
    fixed_cases = [
        cid for cid in champ_failing if cid in stage1_map and case_overall_passed(stage1_map[cid])
    ]
    if failed_controls or not fixed_cases:
        reason = (
            f"Stage 1 Canary rejected: failed_controls={failed_controls}, fixed_cases={fixed_cases}"
        )
        return _finalize_iteration(
            state_dir=state_dir,
            run_dir=run_dir,
            history=history,
            iter_id=iter_id,
            exp_plan=exp_plan,
            status="rejected_stage1_canary",
            promoted=False,
            reason=reason,
            opus_turns=opus_spent,
            champion_eval=champion_eval,
        )

    # Stage 2 (Regression, k=1): Champion's passing non-control cases
    regression_ids = sorted(set(champ_passing) - set(canary_ids))
    stage2_bundle: dict[str, Any] = {"results": [], "total_assistant_turns": 0}
    if regression_ids:
        stage2_bundle = suite_runner(
            chall_run_cfg, case_ids=regression_ids, max_total_turns=budget_left
        )
        stage2_bundle = _judge_bundle(stage2_bundle, case_map, invoker=neon_invoker)
        s2_turns = int(stage2_bundle.get("total_assistant_turns", 0))
        opus_spent += s2_turns
        budget_left = max(0, budget_left - s2_turns)
        (run_dir / "stage2_regression.json").write_text(
            json.dumps(stage2_bundle, indent=2), encoding="utf-8"
        )
        if stage2_bundle.get("aborted_reason"):
            return _finalize_iteration(
                state_dir=state_dir,
                run_dir=run_dir,
                history=history,
                iter_id=iter_id,
                exp_plan=exp_plan,
                status="aborted_quota_or_budget",
                promoted=False,
                reason=f"Stage 2 aborted: {stage2_bundle['aborted_reason']}",
                opus_turns=opus_spent,
                champion_eval=champion_eval,
            )
        stage2_regressions = [
            str(r["case_id"])
            for r in stage2_bundle.get("results", [])
            if not case_overall_passed(r)
        ]
        if stage2_regressions:
            return _finalize_iteration(
                state_dir=state_dir,
                run_dir=run_dir,
                history=history,
                iter_id=iter_id,
                exp_plan=exp_plan,
                status="rejected_stage2_regression",
                promoted=False,
                reason=f"Stage 2 regressed on Champion passing cases: {stage2_regressions}",
                opus_turns=opus_spent,
                champion_eval=champion_eval,
            )

    merged_challenger = _merge_eval_bundles(
        arm=f"challenger-{iter_id}",
        model=config.model,
        skill_path=challenger_skill,
        bundles=[stage1_bundle, stage2_bundle],
    )

    # Stage 3 (Confirmation repeats on discordant flipped cases + Controls)
    confirm_ids = sorted(set(fixed_cases) | set(CONTROL_CASE_IDS))
    confirmation_runs: list[dict[str, Any]] = []
    extra_repeats = max(0, config.confirm_k - 1)
    for rep in range(extra_repeats):
        conf_bundle = suite_runner(
            chall_run_cfg, case_ids=confirm_ids, max_total_turns=budget_left
        )
        conf_bundle = _judge_bundle(conf_bundle, case_map, invoker=neon_invoker)
        c_turns = int(conf_bundle.get("total_assistant_turns", 0))
        opus_spent += c_turns
        budget_left = max(0, budget_left - c_turns)
        (run_dir / f"stage3_confirm_{rep + 1}.json").write_text(
            json.dumps(conf_bundle, indent=2), encoding="utf-8"
        )
        confirmation_runs.append(conf_bundle)
        if conf_bundle.get("aborted_reason"):
            return _finalize_iteration(
                state_dir=state_dir,
                run_dir=run_dir,
                history=history,
                iter_id=iter_id,
                exp_plan=exp_plan,
                status="aborted_quota_or_budget",
                promoted=False,
                reason=f"Stage 3 confirm aborted: {conf_bundle['aborted_reason']}",
                opus_turns=opus_spent,
                champion_eval=champion_eval,
            )

    decision = evaluate_promotion(
        champion_eval=champion_eval,
        challenger_eval=merged_challenger,
        confirmation_runs=confirmation_runs,
        baseline_eval=baseline_eval,
    )
    (run_dir / "promotion_decision.json").write_text(
        json.dumps(decision.to_dict(), indent=2), encoding="utf-8"
    )

    if decision.promote:
        promote_challenger_to_champion(challenger_dir, config.repo_root, changed_files)
        (run_dir / "promoted_champion_eval.json").write_text(
            json.dumps(merged_challenger, indent=2), encoding="utf-8"
        )
        return _finalize_iteration(
            state_dir=state_dir,
            run_dir=run_dir,
            history=history,
            iter_id=iter_id,
            exp_plan=exp_plan,
            status="promoted",
            promoted=True,
            reason="; ".join(decision.reasons),
            opus_turns=opus_spent,
            champion_eval=merged_challenger,
        )

    return _finalize_iteration(
        state_dir=state_dir,
        run_dir=run_dir,
        history=history,
        iter_id=iter_id,
        exp_plan=exp_plan,
        status="rejected_stage3_policy",
        promoted=False,
        reason="; ".join(decision.reasons),
        opus_turns=opus_spent,
        champion_eval=champion_eval,
    )


def _finalize_iteration(
    *,
    state_dir: Path,
    run_dir: Path,
    history: dict[str, Any],
    iter_id: str,
    exp_plan: dict[str, Any],
    status: str,
    promoted: bool,
    reason: str,
    opus_turns: int,
    champion_eval: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], int]:
    record = {
        "iteration_id": iter_id,
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "target_surface": exp_plan.get("target_surface"),
        "hypothesis": exp_plan.get("hypothesis"),
        "target_failing_cases": exp_plan.get("target_failing_cases", []),
        "status": status,
        "promoted": promoted,
        "reason": reason,
        "opus_turns_spent": opus_turns,
    }
    history.setdefault("iterations", []).append(record)
    if promoted:
        history["promoted_count"] = int(history.get("promoted_count", 0)) + 1
    else:
        history.setdefault("dead_ends", []).append(
            {
                "iteration_id": iter_id,
                "target_surface": exp_plan.get("target_surface"),
                "hypothesis": exp_plan.get("hypothesis"),
                "reason": reason,
            }
        )
    save_history(state_dir, history)

    next_md = [
        "# Next RSI Loop Plan",
        "",
        f"- **Last Iteration:** `{iter_id}` (`{status}`)",
        f"- **Outcome:** {reason}",
        f"- **Total Promoted:** {history.get('promoted_count', 0)}",
        "",
        "## Do-Not-Repeat Dead Ends",
    ]
    for de in history.get("dead_ends", [])[-10:]:
        next_md.append(f"- `{de['iteration_id']}` ({de['target_surface']}): {de['hypothesis']} -> {de['reason']}")
    write_next_loop_plan(state_dir, "\n".join(next_md))

    (run_dir / "summary.json").write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return record, champion_eval, opus_turns


def run_rsi_loop(
    *,
    champion_eval: dict[str, Any],
    baseline_eval: dict[str, Any] | None = None,
    config: LoopConfig = LoopConfig(),
    suite_runner: Any = run_suite,
    neon_invoker: Any = invoke_neon_xhigh,
) -> dict[str, Any]:
    """Run up to `config.max_iterations` bounded RSI steps with a hard global Opus turn ceiling."""
    current_eval = champion_eval
    turns_remaining = config.max_opus_turns_per_run
    records: list[dict[str, Any]] = []

    for _ in range(config.max_iterations):
        if turns_remaining <= 0:
            break
        rec, current_eval, spent = run_single_rsi_step(
            champion_eval=current_eval,
            baseline_eval=baseline_eval,
            config=config,
            remaining_turn_budget=turns_remaining,
            suite_runner=suite_runner,
            neon_invoker=neon_invoker,
        )
        records.append(rec)
        turns_remaining = max(0, turns_remaining - spent)
        if rec["status"] in {"skipped_already_perfect", "aborted_quota_or_budget"}:
            break

    return {
        "iterations_run": len(records),
        "total_opus_turns_spent": config.max_opus_turns_per_run - turns_remaining,
        "records": records,
    }
