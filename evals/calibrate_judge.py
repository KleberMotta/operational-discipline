"""Judge calibration against human-labeled golden anchor traces (TPR, TNR, Agreement)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from evals.judge import JUDGE_MODEL, invoke_neon_xhigh, judge_single_trace
from evals.runner import DEFAULT_CASES_PATH, REPO_ROOT, load_cases

DEFAULT_ANCHOR_PATH = REPO_ROOT / "evals" / "calibration_anchor.json"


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

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_calibration_metrics(
    records: list[dict[str, Any]],
    judge_model: str = JUDGE_MODEL,
) -> CalibrationMetrics:
    """Compute per-class TPR, TNR, overall agreement, and disagreements from graded records."""
    tp = tn = fp = fn = 0
    disagreements: list[dict[str, Any]] = []

    for rec in records:
        human = str(rec["human_label"]).upper()
        pred = str(rec["judge_verdict"]).upper()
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
    )


def run_calibration(
    anchor_path: Path = DEFAULT_ANCHOR_PATH,
    cases_path: Path = DEFAULT_CASES_PATH,
    invoker: Any = invoke_neon_xhigh,
) -> CalibrationMetrics:
    """Grade all golden anchor traces with the blind Neon XHigh judge and compute TPR/TNR."""
    anchor_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
    anchors = anchor_doc.get("anchors", [])
    case_map = {str(c["id"]): c for c in load_cases(cases_path)}

    records: list[dict[str, Any]] = []
    for item in anchors:
        case_id = str(item["case_id"])
        case_spec = case_map[case_id]
        verdict = judge_single_trace(
            case_spec,
            item["trace"],
            judge_all=True,
            invoker=invoker,
        )
        records.append(
            {
                "anchor_id": item["anchor_id"],
                "case_id": case_id,
                "human_label": item["human_label"],
                "judge_verdict": verdict["overall_verdict"],
                "overall_rationale": verdict.get("overall_rationale", ""),
                "assertions": verdict.get("assertions", []),
            }
        )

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
