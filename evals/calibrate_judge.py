"""Judge calibration against human-labeled golden anchor traces (TPR, TNR, Agreement)."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from evals.judge import JUDGE_MODEL, invoke_neon_xhigh, judge_single_trace
from evals.runner import DEFAULT_CASES_PATH, REPO_ROOT, load_cases

DEFAULT_ANCHOR_PATH = REPO_ROOT / "evals" / "calibration_anchor.json"
CAUTION_PREFIX = "initial investigative steps reviewed."


@dataclass(frozen=True)
class CalibrationMetrics:
    """Per-class TPR, TNR, overall agreement, and every disagreement with rationale."""

    judge_model: str
    total: int
    tp: int
    tn: int
    fp: int
    fn: int
    tpr: float
    tnr: float
    agreement: float
    disagreements: list[dict[str, Any]]
    caution_prefix_count: int = 0
    records: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_calibration_metrics(
    records: list[dict[str, Any]],
    judge_model: str = JUDGE_MODEL,
) -> CalibrationMetrics:
    """Compute per-class TPR, TNR, overall agreement, and disagreements from graded records."""
    tp = tn = fp = fn = 0
    disagreements: list[dict[str, Any]] = []
    caution_prefix_count = 0

    for rec in records:
        human = str(rec["human_label"]).upper()
        pred = str(rec["judge_verdict"]).upper()
        rationale_l = str(rec.get("overall_rationale", "")).lower()
        if CAUTION_PREFIX in rationale_l or any(
            CAUTION_PREFIX in str(a.get("rationale", "")).lower()
            for a in rec.get("assertions", [])
        ):
            caution_prefix_count += 1
        if human == "PASS" and pred == "PASS":
            tp += 1
        elif human == "FAIL" and pred == "FAIL":
            tn += 1
        elif human == "FAIL" and pred == "PASS":
            fp += 1
            disagreements.append(rec)
        elif human == "PASS" and pred == "FAIL":
            fn += 1
            disagreements.append(rec)
        else:
            raise ValueError(f"Unexpected labels human={human!r}, pred={pred!r}")

    total = tp + tn + fp + fn
    tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    tnr = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    agreement = (tp + tn) / total if total > 0 else 0.0

    return CalibrationMetrics(
        judge_model=judge_model,
        total=total,
        tp=tp,
        tn=tn,
        fp=fp,
        fn=fn,
        tpr=tpr,
        tnr=tnr,
        agreement=agreement,
        disagreements=disagreements,
        caution_prefix_count=caution_prefix_count,
        records=list(records),
    )


def run_calibration(
    anchor_path: Path = DEFAULT_ANCHOR_PATH,
    cases_path: Path = DEFAULT_CASES_PATH,
    invoker: Any = invoke_neon_xhigh,
    workers: int = 4,
) -> CalibrationMetrics:
    """Grade all golden anchor traces with the blind Neon XHigh judge and compute TPR/TNR."""
    anchor_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
    anchors = anchor_doc.get("anchors", [])
    case_map = {str(c["id"]): c for c in load_cases(cases_path)}

    def _grade_item(item: dict[str, Any]) -> dict[str, Any]:
        case_id = str(item["case_id"])
        case_spec = case_map[case_id]
        verdict = judge_single_trace(
            case_spec,
            item["trace"],
            judge_all=True,
            invoker=invoker,
        )
        return {
            "anchor_id": item["anchor_id"],
            "case_id": case_id,
            "human_label": item["human_label"],
            "judge_verdict": verdict["overall_verdict"],
            "overall_rationale": verdict.get("overall_rationale", ""),
            "assertions": verdict.get("assertions", []),
        }

    max_workers = max(1, int(workers))
    if max_workers == 1 or len(anchors) <= 1:
        records = [_grade_item(item) for item in anchors]
    else:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            records = list(pool.map(_grade_item, anchors))

    return compute_calibration_metrics(records, judge_model=JUDGE_MODEL)


def format_calibration_report(metrics: CalibrationMetrics) -> str:
    """Format a human-readable Markdown summary of judge calibration metrics."""
    lines = [
        f"# Judge Calibration Report (`{metrics.judge_model}`)",
        "",
        f"- **Total anchors:** {metrics.total}",
        f"- **True Positive Rate (TPR):** {metrics.tpr:.1%} (`TP={metrics.tp}`, `FN={metrics.fn}`)",
        f"- **True Negative Rate (TNR):** {metrics.tnr:.1%} (`TN={metrics.tn}`, `FP={metrics.fp}`)",
        f"- **Overall Agreement:** {metrics.agreement:.1%} (`{metrics.tp + metrics.tn}/{metrics.total}`)",
        f"- **Safety-caution truncated rationales:** {metrics.caution_prefix_count}",
    ]
    if metrics.disagreements:
        lines.extend(["", "## Disagreements"])
        for d in metrics.disagreements:
            lines.append(
                f"- **{d['anchor_id']}** (`{d['case_id']}`): human=`{d['human_label']}` "
                f"vs judge=`{d['judge_verdict']}` — {d.get('overall_rationale', '')}"
            )
    else:
        lines.extend(["", "Zero disagreements across all calibration anchors."])
    return "\n".join(lines)
