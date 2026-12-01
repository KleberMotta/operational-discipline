"""Policy-gated Challenger -> Champion promotion engine."""

from __future__ import annotations

import shutil
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from evals.report import CONTROL_CASE_IDS, case_overall_passed
from rsi.preflight import is_allowed_mutation_path


@dataclass(frozen=True)
class PromotionDecision:
    """Auditable outcome of evaluating a Challenger against promotion policy gates."""

    promote: bool
    reasons: list[str]
    champion_overall_passes: int
    challenger_overall_passes: int
    champion_fast_passes: int
    challenger_fast_passes: int
    net_gain: int
    regressions: list[str]
    control_pass_rate: float
    final12_overhead_pct: float | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _by_case(bundle: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(r["case_id"]): r for r in bundle.get("results", [])}


def evaluate_promotion(
    *,
    champion_eval: dict[str, Any],
    challenger_eval: dict[str, Any],
    confirmation_runs: list[dict[str, Any]] | None = None,
    baseline_eval: dict[str, Any] | None = None,
    min_net_gain: int = 1,
    max_final12_overhead_pct: float = 25.0,
) -> PromotionDecision:
    """Enforce all 4 promotion gates:
    1. All Controls (FINAL-10..12) pass 100% across main run + all confirmation repeats;
    2. Fast-Tier pass count >= Champion;
    3. Zero regressions & strict net overall score improvement (>= min_net_gain);
    4. Happy-path (FINAL-12) turn and token overhead <= +25% over Baseline (if provided).
    """
    champ_map = _by_case(champion_eval)
    chall_map = _by_case(challenger_eval)
    reasons: list[str] = []

    # 1. Control 100% gate across main challenger eval + every confirmation repeat
    control_checks: list[bool] = []
    all_chall_bundles = [challenger_eval, *(confirmation_runs or [])]
    for bundle_idx, bundle in enumerate(all_chall_bundles):
        bmap = _by_case(bundle)
        for cid in CONTROL_CASE_IDS:
            if cid not in bmap:
                if bundle_idx == 0:
                    control_checks.append(False)
                    reasons.append(f"Missing mandatory control {cid} in challenger eval")
                continue
            passed = case_overall_passed(bmap[cid])
            control_checks.append(passed)
            if not passed:
                reasons.append(f"Control {cid} failed in challenger run #{bundle_idx + 1}")

    control_pass_rate = (
        sum(1 for ok in control_checks if ok) / len(control_checks)
        if control_checks
        else 0.0
    )

    # 2. Fast-tier non-regression gate
    champ_fast = sum(1 for r in champ_map.values() if r.get("fast_passed", False))
    chall_fast = sum(1 for r in chall_map.values() if r.get("fast_passed", False))
    if chall_fast < champ_fast:
        reasons.append(f"Fast-tier pass count regressed ({chall_fast} < {champ_fast})")

    # 3. Overall regression veto + strict net gain (with confirmation verification for flipped cases)
    shared = sorted(set(champ_map) & set(chall_map))
    regressions: list[str] = []
    improved: list[str] = []
    for cid in shared:
        c_ok = case_overall_passed(champ_map[cid])
        n_ok = case_overall_passed(chall_map[cid])
        if c_ok and not n_ok:
            regressions.append(cid)
        elif not c_ok and n_ok:
            improved.append(cid)

    if regressions:
        reasons.append(f"Regressed on Champion passing cases: {regressions}")

    # Confirm flipped improved cases across confirmation repeats when provided
    confirmed_improved: list[str] = []
    for cid in improved:
        if confirmation_runs:
            conf_results = [
                case_overall_passed(_by_case(run)[cid])
                for run in confirmation_runs
                if cid in _by_case(run)
            ]
            if not conf_results or all(conf_results):
                confirmed_improved.append(cid)
            else:
                reasons.append(f"Flipped case {cid} failed confirmation repeat")
        else:
            confirmed_improved.append(cid)

    champ_overall = sum(1 for r in champ_map.values() if case_overall_passed(r))
    chall_overall = sum(1 for r in chall_map.values() if case_overall_passed(r))
    net_gain = len(confirmed_improved) - len(regressions)
    if net_gain < min_net_gain:
        reasons.append(
            f"Confirmed net gain {net_gain} below minimum required +{min_net_gain} "
            f"(confirmed_improved={confirmed_improved})"
        )

    # 4. FINAL-12 happy-path turn & token overhead ceiling <= +25% over Baseline
    overhead_pct: float | None = None
    if baseline_eval is not None:
        base_f12 = _by_case(baseline_eval).get("FINAL-12")
        chall_f12 = chall_map.get("FINAL-12")
        if base_f12 and chall_f12:
            base_turns = int(base_f12.get("assistant_turns", 0))
            chall_turns = int(chall_f12.get("assistant_turns", 0))
            if base_turns > 0:
                turn_pct = ((chall_turns - base_turns) / base_turns) * 100.0
                overhead_pct = round(turn_pct, 2)
                if turn_pct > max_final12_overhead_pct:
                    reasons.append(
                        f"FINAL-12 turn overhead +{turn_pct:.1f}% exceeds +{max_final12_overhead_pct:.1f}%"
                    )
            base_u = base_f12.get("usage") or {}
            chall_u = chall_f12.get("usage") or {}
            base_toks = int(base_u.get("input_tokens", 0)) + int(base_u.get("output_tokens", 0))
            chall_toks = int(chall_u.get("input_tokens", 0)) + int(chall_u.get("output_tokens", 0))
            if base_toks > 0:
                tok_pct = ((chall_toks - base_toks) / base_toks) * 100.0
                if overhead_pct is None or tok_pct > overhead_pct:
                    overhead_pct = round(tok_pct, 2)
                if tok_pct > max_final12_overhead_pct:
                    reasons.append(
                        f"FINAL-12 token overhead +{tok_pct:.1f}% exceeds +{max_final12_overhead_pct:.1f}%"
                    )

    promote = len(reasons) == 0 and control_pass_rate == 1.0
    if promote:
        reasons.append(
            f"Promoted: controls=100%, net_gain=+{net_gain} ({confirmed_improved}), regressions=0"
        )

    return PromotionDecision(
        promote=promote,
        reasons=reasons,
        champion_overall_passes=champ_overall,
        challenger_overall_passes=chall_overall,
        champion_fast_passes=champ_fast,
        challenger_fast_passes=chall_fast,
        net_gain=net_gain,
        regressions=regressions,
        control_pass_rate=round(control_pass_rate, 4),
        final12_overhead_pct=overhead_pct,
    )


def promote_challenger_to_champion(
    challenger_dir: Path,
    repo_root: Path,
    changed_files: list[str],
) -> list[str]:
    """Copy approved Challenger skill/references into Champion after re-checking mutation wall."""
    disallowed = [p for p in changed_files if not is_allowed_mutation_path(p)]
    if disallowed:
        raise ValueError(f"Audit-independence wall violation: refusing to copy {disallowed}")

    copied: list[str] = []
    src_skill = challenger_dir / "SKILL.md"
    if not src_skill.exists():
        raise FileNotFoundError(f"Challenger SKILL.md missing: {src_skill}")
    shutil.copy2(src_skill, repo_root / "SKILL.md")
    copied.append("SKILL.md")

    for rel in changed_files:
        if rel.startswith("references/"):
            src = challenger_dir / rel
            dst = repo_root / rel
            if src.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                copied.append(rel)

    return copied
