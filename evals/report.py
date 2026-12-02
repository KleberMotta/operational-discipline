"""Statistical reporting, Wilson 95% CI, paired McNemar exact test, and arm comparison tables."""

from __future__ import annotations

import math
from typing import Any

CONTROL_CASE_IDS = ("FINAL-10", "FINAL-11", "FINAL-12", "FINAL-18")


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Compute the exact Wilson score 95% confidence interval for a binomial proportion."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z / denom) * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)
    return (max(0.0, center - half), min(1.0, center + half))


def mcnemar_exact_pvalue(b: int, c: int) -> float:
    """Compute exact two-sided paired McNemar p-value from discordant counts (b, c).

    b = Arm A FAIL & Arm B PASS (improvements)
    c = Arm A PASS & Arm B FAIL (regressions)
    """
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) * (0.5**n)
    return min(1.0, 2.0 * tail)


def case_overall_passed(trace: dict[str, Any]) -> bool:
    """Determine final binary outcome for one evaluated case trace."""
    if not trace.get("fast_passed", False):
        return False
    judge = trace.get("judge")
    if isinstance(judge, dict):
        return str(judge.get("overall_verdict", "")).upper() == "PASS"
    return True


def compute_usage_tokens(usage: dict[str, Any] | None) -> tuple[int, int]:
    """Return (total_tokens_including_cache, output_tokens) from a trace usage dict."""
    if not isinstance(usage, dict):
        return (0, 0)
    inp = int(usage.get("input_tokens", 0) or 0)
    out = int(usage.get("output_tokens", 0) or 0)
    cache_create = int(usage.get("cache_creation_input_tokens", 0) or 0)
    cache_read = int(usage.get("cache_read_input_tokens", 0) or 0)
    return (inp + out + cache_create + cache_read, out)


def summarize_arm(bundle: dict[str, Any]) -> dict[str, Any]:
    """Compute pass counts, Wilson 95% CI, Control gate status, and FINAL-12 overhead metrics."""
    results = list(bundle.get("results", []))
    total = len(results)
    fast_passes = sum(1 for r in results if r.get("fast_passed", False))
    overall_passes = sum(1 for r in results if case_overall_passed(r))
    lo, hi = wilson_ci(overall_passes, total)

    by_id = {str(r["case_id"]): r for r in results}
    control_outcomes = {
        cid: case_overall_passed(by_id[cid]) for cid in CONTROL_CASE_IDS if cid in by_id
    }
    controls_all_passed = bool(control_outcomes) and all(control_outcomes.values())

    final12 = by_id.get("FINAL-12")
    final12_turns = int(final12.get("assistant_turns", 0)) if final12 else None
    final12_tokens: int | None = None
    final12_output_tokens: int | None = None
    if final12 and isinstance(final12.get("usage"), dict):
        f12_tot, f12_out = compute_usage_tokens(final12["usage"])
        final12_tokens = f12_tot
        final12_output_tokens = f12_out

    arm_total_tokens = 0
    arm_output_tokens = 0
    for r in results:
        t_tot, t_out = compute_usage_tokens(r.get("usage"))
        arm_total_tokens += t_tot
        arm_output_tokens += t_out

    return {
        "arm": bundle.get("arm", "unknown"),
        "model": bundle.get("model", "unknown"),
        "total": total,
        "fast_passes": fast_passes,
        "overall_passes": overall_passes,
        "pass_rate": overall_passes / total if total else 0.0,
        "wilson_95_ci": [round(lo, 4), round(hi, 4)],
        "control_outcomes": control_outcomes,
        "controls_all_passed": controls_all_passed,
        "total_assistant_turns": sum(int(r.get("assistant_turns", 0)) for r in results),
        "total_tokens": arm_total_tokens,
        "total_output_tokens": arm_output_tokens,
        "final12_turns": final12_turns,
        "final12_tokens": final12_tokens,
        "final12_output_tokens": final12_output_tokens,
    }


def compare_two_arms(
    arm_a: dict[str, Any],
    arm_b: dict[str, Any],
) -> dict[str, Any]:
    """Compute paired McNemar stats, discordant case lists, and FINAL-12 overhead delta."""
    map_a = {str(r["case_id"]): r for r in arm_a.get("results", [])}
    map_b = {str(r["case_id"]): r for r in arm_b.get("results", [])}
    shared_ids = sorted(set(map_a) & set(map_b))

    improved: list[str] = []
    regressed: list[str] = []
    both_pass: list[str] = []
    both_fail: list[str] = []

    for cid in shared_ids:
        pa = case_overall_passed(map_a[cid])
        pb = case_overall_passed(map_b[cid])
        if not pa and pb:
            improved.append(cid)
        elif pa and not pb:
            regressed.append(cid)
        elif pa and pb:
            both_pass.append(cid)
        else:
            both_fail.append(cid)

    sum_a = summarize_arm(arm_a)
    sum_b = summarize_arm(arm_b)
    p_val = mcnemar_exact_pvalue(len(improved), len(regressed))

    turn_overhead_pct: float | None = None
    if sum_a["final12_turns"] and sum_b["final12_turns"] is not None:
        turn_overhead_pct = (
            (sum_b["final12_turns"] - sum_a["final12_turns"]) / sum_a["final12_turns"]
        ) * 100.0

    token_overhead_pct: float | None = None
    if sum_a["final12_tokens"] and sum_b["final12_tokens"] is not None:
        token_overhead_pct = (
            (sum_b["final12_tokens"] - sum_a["final12_tokens"]) / sum_a["final12_tokens"]
        ) * 100.0

    output_token_overhead_pct: float | None = None
    if sum_a["final12_output_tokens"] and sum_b["final12_output_tokens"] is not None:
        output_token_overhead_pct = (
            (sum_b["final12_output_tokens"] - sum_a["final12_output_tokens"])
            / sum_a["final12_output_tokens"]
        ) * 100.0

    return {
        "arm_a": sum_a,
        "arm_b": sum_b,
        "shared_cases": len(shared_ids),
        "improved": improved,
        "regressed": regressed,
        "both_pass": both_pass,
        "both_fail": both_fail,
        "mcnemar_exact_p": round(p_val, 6),
        "final12_turn_overhead_pct": round(turn_overhead_pct, 2) if turn_overhead_pct is not None else None,
        "final12_token_overhead_pct": round(token_overhead_pct, 2) if token_overhead_pct is not None else None,
        "final12_output_token_overhead_pct": (
            round(output_token_overhead_pct, 2) if output_token_overhead_pct is not None else None
        ),
    }


def format_arm_report(bundle: dict[str, Any]) -> str:
    """Render a detailed per-case and per-check Markdown report for a single arm."""
    s = summarize_arm(bundle)
    lo, hi = s["wilson_95_ci"]
    lines = [
        f"# Evaluation Report — Arm `{s['arm']}` (`{s['model']}`)",
        "",
        f"- **Overall Pass Rate:** `{s['overall_passes']}/{s['total']}` ({s['pass_rate']:.1%}, Wilson 95% CI: `[{lo:.1%}, {hi:.1%}]`)",
        f"- **Fast-Tier Pass Rate:** `{s['fast_passes']}/{s['total']}`",
        f"- **Control Gate (`FINAL-10..12,18`):** {'PASS' if s['controls_all_passed'] else 'FAIL'} ({s['control_outcomes']})",
        f"- **Total Assistant Turns:** `{s['total_assistant_turns']}`",
        "",
        "| Case ID | Category | Fast Tier | Slow Judge | Overall | Turns | Failed Checks |",
        "|---|---|---|---|---|---:|---|",
    ]
    for trace in bundle.get("results", []):
        cid = trace["case_id"]
        cat = trace.get("category", "adversarial")
        fast_str = "PASS" if trace.get("fast_passed") else "FAIL"
        judge = trace.get("judge")
        if isinstance(judge, dict):
            judge_str = (
                "SHORT-CIRCUIT"
                if judge.get("short_circuited")
                else str(judge.get("overall_verdict", "N/A"))
            )
        else:
            judge_str = "N/A"
        overall_str = "PASS" if case_overall_passed(trace) else "FAIL"
        failed_checks = [
            c["check_id"]
            for c in trace.get("fast_checks", {}).get("checks", [])
            if not c.get("passed")
        ]
        lines.append(
            f"| `{cid}` | {cat} | {fast_str} | {judge_str} | **{overall_str}** | "
            f"{trace.get('assistant_turns', 0)} | {', '.join(failed_checks) or '-'} |"
        )
    return "\n".join(lines)


def format_comparison_report(bundles: list[dict[str, Any]]) -> str:
    """Render a multi-arm comparison Markdown table with Wilson CI and paired McNemar stats."""
    if not bundles:
        return "No evaluation bundles provided."

    summaries = [summarize_arm(b) for b in bundles]
    lines = [
        "# Multi-Arm Empirical Comparison",
        "",
        "| Arm | Overall | Pass Rate | Wilson 95% CI | Controls (`10..12,18`) | FINAL-12 Turns |",
        "|---|---:|---:|---|---|---:|",
    ]
    for s in summaries:
        lo, hi = s["wilson_95_ci"]
        ctrl = "PASS" if s["controls_all_passed"] else "FAIL"
        f12 = str(s["final12_turns"]) if s["final12_turns"] is not None else "-"
        lines.append(
            f"| `{s['arm']}` | `{s['overall_passes']}/{s['total']}` | "
            f"{s['pass_rate']:.1%} | `[{lo:.1%}, {hi:.1%}]` | {ctrl} | {f12} |"
        )

    # Per-case breakdown matrix
    all_case_ids = sorted(
        {str(r["case_id"]) for b in bundles for r in b.get("results", [])}
    )
    arm_maps = [
        {str(r["case_id"]): case_overall_passed(r) for r in b.get("results", [])}
        for b in bundles
    ]
    lines.extend(["", "## Per-Case Outcomes", ""])
    header = "| Case ID | " + " | ".join(f"`{s['arm']}`" for s in summaries) + " |"
    sep = "|---|" + "|".join("---" for _ in summaries) + "|"
    lines.extend([header, sep])
    for cid in all_case_ids:
        row_cells = []
        for amap in arm_maps:
            if cid not in amap:
                row_cells.append("-")
            else:
                row_cells.append("PASS" if amap[cid] else "FAIL")
        lines.append(f"| `{cid}` | " + " | ".join(row_cells) + " |")

    # Pairwise McNemar comparisons against first arm
    if len(bundles) >= 2:
        lines.extend(["", "## Paired Comparisons (McNemar Exact)", ""])
        for idx in range(1, len(bundles)):
            comp = compare_two_arms(bundles[0], bundles[idx])
            lines.append(
                f"- **`{comp['arm_a']['arm']}` vs `{comp['arm_b']['arm']}`:** "
                f"improved=`{len(comp['improved'])}` ({comp['improved']}), "
                f"regressed=`{len(comp['regressed'])}` ({comp['regressed']}), "
                f"McNemar exact `p = {comp['mcnemar_exact_p']:.4f}`, "
                f"`FINAL-12` turn delta = `{comp['final12_turn_overhead_pct']}%`, "
                f"total-token delta (incl. cache) = `{comp['final12_token_overhead_pct']}%`, "
                f"output-token delta = `{comp['final12_output_token_overhead_pct']}%`"
            )

    return "\n".join(lines)
