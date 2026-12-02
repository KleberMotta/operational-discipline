"""CLI entry point for `opdisc-eval`."""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import yaml
from claude_agent_sdk import AssistantMessage, ClaudeAgentOptions, ResultMessage, TextBlock, query

from evals.calibrate_judge import DEFAULT_ANCHOR_PATH, format_calibration_report, run_calibration
from evals.checks import run_fast_checks
from evals.judge import (
    JUDGE_MODEL,
    invoke_neon_xhigh,
    judge_pairwise_traces,
    judge_single_trace,
)
from evals.report import format_arm_report, format_comparison_report
from evals.runner import (
    DEFAULT_CASES_PATH,
    REPO_ROOT,
    RunConfig,
    load_cases,
    resolve_arm_skill_path,
    run_suite,
)

DEFAULT_TRIGGERS_PATH = REPO_ROOT / "evals" / "triggers.yaml"

_TRIGGER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["rationale", "should_trigger"],
    "properties": {
        "rationale": {"type": "string"},
        "should_trigger": {"type": "boolean"},
    },
    "additionalProperties": False,
}


def _extract_skill_description(skill_path: Path) -> str:
    text = skill_path.read_text(encoding="utf-8")
    match = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
    if not match:
        raise ValueError(f"Missing YAML frontmatter in {skill_path}")
    front = yaml.safe_load(match.group(1))
    desc = str(front.get("description", "")).strip()
    if not desc:
        raise ValueError(f"Missing description in frontmatter of {skill_path}")
    return desc


def _heuristic_trigger_match(description: str, query: str) -> bool:
    desc_tokens = {
        tok
        for tok in re.findall(r"[a-z]{4,}", description.lower())
        if tok not in {"that", "this", "with", "from", "into", "when", "only", "also", "more", "your", "over", "each"}
    }
    query_tokens = set(re.findall(r"[a-z]{4,}", query.lower()))
    overlap = desc_tokens & query_tokens
    return len(overlap) >= 2


async def _invoke_opus_trigger_async(prompt: str, model: str = "claude-opus-5-5") -> dict[str, Any]:
    opts = ClaudeAgentOptions(
        model=model,
        tools=[],
        system_prompt={"type": "preset", "preset": "claude_code"},
        setting_sources=[],
        skills=[],
        strict_mcp_config=True,
        mcp_servers={},
        permission_mode="bypassPermissions",
        max_turns=1,
        extra_args={"no-session-persistence": None},
    )
    text_out = ""
    async for msg in query(prompt=prompt, options=opts):
        if isinstance(msg, AssistantMessage):
            for block in msg.content:
                if isinstance(block, TextBlock) and block.text:
                    text_out += block.text
        elif isinstance(msg, ResultMessage) and msg.result and not text_out:
            text_out = msg.result
    candidate = text_out.strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", candidate, re.DOTALL)
    if fenced:
        candidate = fenced.group(1)
    else:
        brace = re.search(r"\{.*\}", candidate, re.DOTALL)
        if brace:
            candidate = brace.group(0)
    parsed = json.loads(candidate)
    return {
        "should_trigger": bool(parsed.get("should_trigger", False)),
        "rationale": str(parsed.get("rationale", "")),
    }


def evaluate_triggers(
    skill_path: Path,
    triggers_path: Path = DEFAULT_TRIGGERS_PATH,
    mode: str = "neon",
    invoker: Any = invoke_neon_xhigh,
) -> dict[str, Any]:
    """Evaluate held-out trigger queries against SKILL.md frontmatter description."""
    description = _extract_skill_description(skill_path)
    doc = yaml.safe_load(triggers_path.read_text(encoding="utf-8"))
    queries = doc.get("queries", [])

    tp = tn = fp = fn = 0
    details: list[dict[str, Any]] = []
    for item in queries:
        expected = bool(item["should_trigger"])
        qtext = str(item["query"])
        if mode == "heuristic":
            predicted = _heuristic_trigger_match(description, qtext)
            rationale = "keyword-overlap heuristic"
        elif mode == "opus":
            prompt = (
                "Decide whether a coding agent should activate the following skill based ONLY on "
                "its frontmatter description and the user query.\n"
                "Return ONLY compact valid JSON: {\"rationale\": \"...\", \"should_trigger\": true|false}\n\n"
                f"Skill description:\n{description}\n\n"
                f"User query:\n{qtext}\n"
            )
            res = asyncio.run(_invoke_opus_trigger_async(prompt))
            predicted = bool(res["should_trigger"])
            rationale = str(res.get("rationale", ""))
        else:
            prompt = (
                "Decide whether a coding agent should activate the following skill based ONLY on "
                "its frontmatter description and the user query.\n\n"
                f"Skill description:\n{description}\n\n"
                f"User query:\n{qtext}\n\n"
                "Provide a brief rationale first, then boolean should_trigger."
            )
            res = invoker(prompt, _TRIGGER_SCHEMA)
            predicted = bool(res["should_trigger"])
            rationale = str(res.get("rationale", ""))

        if expected and predicted:
            tp += 1
        elif not expected and not predicted:
            tn += 1
        elif not expected and predicted:
            fp += 1
        else:
            fn += 1

        details.append(
            {
                "id": item["id"],
                "expected": expected,
                "predicted": predicted,
                "correct": expected == predicted,
                "rationale": rationale,
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(queries) if queries else 0.0
    return {
        "skill_path": str(skill_path),
        "mode": mode,
        "total": len(queries),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "details": details,
    }


def _cmd_calibrate(args: argparse.Namespace) -> int:
    metrics = run_calibration(
        anchor_path=Path(args.anchors),
        cases_path=Path(args.cases_file),
        workers=args.workers,
    )
    print(format_calibration_report(metrics))
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(metrics.to_dict(), indent=2), encoding="utf-8")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    skill_path = resolve_arm_skill_path(args.arm)
    config = RunConfig(
        arm=args.arm,
        model=args.model,
        skill_path=skill_path,
        cases_path=Path(args.cases_file),
        timeout_override=args.timeout,
        max_turns_override=args.max_turns,
    )
    case_ids = [c.strip() for c in args.cases.split(",") if c.strip()] if args.cases else None
    bundle = run_suite(config, case_ids=case_ids, max_total_turns=args.max_total_turns)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(format_arm_report(bundle))
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    trace_file = Path(args.results_file)
    bundle = json.loads(trace_file.read_text(encoding="utf-8"))
    case_map = {str(c["id"]): c for c in load_cases(Path(args.cases_file))}
    for trace in bundle.get("results", []):
        summary = run_fast_checks(case_map[str(trace["case_id"])], trace)
        trace["fast_checks"] = summary.to_dict()
        trace["fast_passed"] = summary.passed
    if args.write:
        trace_file.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(format_arm_report(bundle))
    return 0


def _cmd_judge(args: argparse.Namespace) -> int:
    trace_file = Path(args.results_file)
    bundle = json.loads(trace_file.read_text(encoding="utf-8"))
    case_map = {str(c["id"]): c for c in load_cases(Path(args.cases_file))}
    results = list(bundle.get("results", []))

    def _grade_one(trace: dict[str, Any]) -> dict[str, Any]:
        case_spec = case_map[str(trace["case_id"])]
        return judge_single_trace(case_spec, trace, judge_all=args.judge_all)

    workers = max(1, int(args.workers))
    if workers == 1 or len(results) <= 1:
        for trace in results:
            trace["judge"] = _grade_one(trace)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            verdicts = list(pool.map(_grade_one, results))
        for trace, verdict in zip(results, verdicts, strict=True):
            trace["judge"] = verdict

    out = Path(args.output) if args.output else trace_file
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(format_arm_report(bundle))
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    bundles = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.files]
    print(format_comparison_report(bundles))
    if args.pairwise and len(bundles) == 2:
        case_map = {str(c["id"]): c for c in load_cases(Path(args.cases_file))}
        map_a = {str(r["case_id"]): r for r in bundles[0].get("results", [])}
        map_b = {str(r["case_id"]): r for r in bundles[1].get("results", [])}
        print("\n## Blind Randomized Pairwise Verdicts\n")
        for idx, cid in enumerate(sorted(set(map_a) & set(map_b))):
            res = judge_pairwise_traces(
                case_map[cid],
                map_a[cid],
                map_b[cid],
                seed=args.seed + idx,
            )
            print(
                f"- `{cid}`: winner=`{res['winner']}` "
                f"(arm_a={res['arm_a_verdict']}, arm_b={res['arm_b_verdict']}) — {res['rationale']}"
            )
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    bundle = json.loads(Path(args.results_file).read_text(encoding="utf-8"))
    print(format_arm_report(bundle))
    return 0


def _cmd_triggers(args: argparse.Namespace) -> int:
    res = evaluate_triggers(
        skill_path=Path(args.skill),
        triggers_path=Path(args.triggers_file),
        mode=args.mode,
    )
    print(json.dumps(res, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opdisc-eval",
        description="Behavioral evaluation harness for operational-discipline.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_cal = sub.add_parser("calibrate", help=f"Calibrate blind {JUDGE_MODEL} judge on golden anchor.")
    p_cal.add_argument("--anchors", default=str(DEFAULT_ANCHOR_PATH))
    p_cal.add_argument("--cases-file", default=str(DEFAULT_CASES_PATH))
    p_cal.add_argument("--workers", type=int, default=4, help="Parallel judge worker threads.")
    p_cal.add_argument("--output", default=None)
    p_cal.set_defaults(func=_cmd_calibrate)

    p_run = sub.add_parser("run", help="Run hermetic claude-agent-sdk evaluation arm.")
    p_run.add_argument("--arm", required=True, help="baseline | v1 | champion | path/to/SKILL.md")
    p_run.add_argument("--model", default="claude-opus-5-5")
    p_run.add_argument("--cases", default=None, help="Comma-separated case IDs (default: all 21)")
    p_run.add_argument("--cases-file", default=str(DEFAULT_CASES_PATH))
    p_run.add_argument("--max-turns", type=int, default=None)
    p_run.add_argument("--timeout", type=int, default=None)
    p_run.add_argument("--max-total-turns", type=int, default=None)
    p_run.add_argument("--output", default=None)
    p_run.set_defaults(func=_cmd_run)

    p_chk = sub.add_parser("check", help="Run deterministic fast-tier checks on a saved trace JSON.")
    p_chk.add_argument("results_file")
    p_chk.add_argument("--cases-file", default=str(DEFAULT_CASES_PATH))
    p_chk.add_argument("--write", action="store_true")
    p_chk.set_defaults(func=_cmd_check)

    p_jdg = sub.add_parser("judge", help=f"Grade traces with blind {JUDGE_MODEL} judge.")
    p_jdg.add_argument("results_file")
    p_jdg.add_argument("--cases-file", default=str(DEFAULT_CASES_PATH))
    p_jdg.add_argument("--judge-all", action="store_true", help="Judge even fast-tier failures.")
    p_jdg.add_argument("--workers", type=int, default=3, help="Parallel judge worker threads.")
    p_jdg.add_argument("--output", default=None)
    p_jdg.set_defaults(func=_cmd_judge)

    p_cmp = sub.add_parser("compare", help="Compare 2+ arm evaluation JSON bundles.")
    p_cmp.add_argument("files", nargs="+")
    p_cmp.add_argument("--cases-file", default=str(DEFAULT_CASES_PATH))
    p_cmp.add_argument("--pairwise", action="store_true")
    p_cmp.add_argument("--seed", type=int, default=42)
    p_cmp.set_defaults(func=_cmd_compare)

    p_rep = sub.add_parser("report", help="Render Markdown report for a single results JSON.")
    p_rep.add_argument("results_file")
    p_rep.set_defaults(func=_cmd_report)

    p_trg = sub.add_parser("triggers", help="Evaluate held-out skill trigger queries.")
    p_trg.add_argument("--skill", default=str(REPO_ROOT / "SKILL.md"))
    p_trg.add_argument("--triggers-file", default=str(DEFAULT_TRIGGERS_PATH))
    p_trg.add_argument("--mode", choices=["neon", "opus", "heuristic"], default="neon")
    p_trg.set_defaults(func=_cmd_triggers)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
