"""CLI entry point for `opdisc-rsi`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from evals.runner import DEFAULT_CASES_PATH, REPO_ROOT
from rsi.deconstruct import write_parameters_state
from rsi.harvester import parse_transcript_corpus, write_quarantined_candidates
from rsi.hygiene import load_extra_denylist
from rsi.loop import LoopConfig, run_rsi_loop, run_single_rsi_step
from rsi.preflight import run_adversarial_preflight, run_deterministic_preflight


def _cmd_harvest(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser()
    denylist = load_extra_denylist(Path(args.denylist_file) if args.denylist_file else None)
    summary = parse_transcript_corpus(
        source,
        target_model=args.model,
        t_audit_start=args.t_audit_start,
    )
    out_dir = Path(args.candidates_dir)
    written = write_quarantined_candidates(
        summary,
        out_dir,
        extra_denylist=denylist,
        max_candidates=args.max_candidates,
    )
    payload = {
        **summary.to_dict(),
        "signals_count": len(summary.signals),
        "quarantined_files_written": [str(p) for p in written],
    }
    payload.pop("signals", None)
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_deconstruct(args: argparse.Namespace) -> int:
    skill_path = Path(args.skill)
    output_path = Path(args.output)
    params = write_parameters_state(skill_path, output_path)
    print(json.dumps(params, indent=2))
    return 0


def _cmd_preflight(args: argparse.Namespace) -> int:
    skill_path = Path(args.skill)
    denylist = load_extra_denylist(Path(args.denylist_file) if args.denylist_file else None)
    changed = [c.strip() for c in args.changed_files.split(",") if c.strip()] if args.changed_files else None
    summary = run_deterministic_preflight(
        skill_path,
        champion_lines=args.champion_lines,
        changed_files=changed,
        max_lines=args.max_lines,
        extra_denylist=denylist,
    )
    out: dict[str, object] = {"stage0_deterministic": summary.to_dict()}
    overall_ok = summary.passed

    if args.adversarial_against and summary.passed:
        adv = run_adversarial_preflight(Path(args.adversarial_against), skill_path)
        out["stage0_adversarial"] = adv
        overall_ok = overall_ok and bool(adv.get("approved", False))

    print(json.dumps(out, indent=2))
    return 0 if overall_ok else 1


def _cmd_step(args: argparse.Namespace) -> int:
    champ_eval = json.loads(Path(args.champion_eval).read_text(encoding="utf-8"))
    base_eval = (
        json.loads(Path(args.baseline_eval).read_text(encoding="utf-8"))
        if args.baseline_eval
        else None
    )
    denylist = tuple(load_extra_denylist(Path(args.denylist_file) if args.denylist_file else None))
    cfg = LoopConfig(
        repo_root=Path(args.repo_root),
        cases_path=Path(args.cases_file),
        model=args.model,
        max_iterations=1,
        confirm_k=args.confirm_k,
        max_opus_turns_per_run=args.max_opus_turns,
        extra_denylist=denylist,
    )
    rec, _, _ = run_single_rsi_step(
        champion_eval=champ_eval,
        baseline_eval=base_eval,
        config=cfg,
    )
    print(json.dumps(rec, indent=2))
    return 0


def _cmd_loop(args: argparse.Namespace) -> int:
    champ_eval = json.loads(Path(args.champion_eval).read_text(encoding="utf-8"))
    base_eval = (
        json.loads(Path(args.baseline_eval).read_text(encoding="utf-8"))
        if args.baseline_eval
        else None
    )
    denylist = tuple(load_extra_denylist(Path(args.denylist_file) if args.denylist_file else None))
    cfg = LoopConfig(
        repo_root=Path(args.repo_root),
        cases_path=Path(args.cases_file),
        model=args.model,
        max_iterations=args.max_iterations,
        confirm_k=args.confirm_k,
        max_opus_turns_per_run=args.max_opus_turns,
        extra_denylist=denylist,
    )
    result = run_rsi_loop(
        champion_eval=champ_eval,
        baseline_eval=base_eval,
        config=cfg,
    )
    print(json.dumps(result, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opdisc-rsi",
        description="Skill RSI evolution harness for operational-discipline.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_harv = sub.add_parser("harvest", help="Mine anonymized friction candidates from JSONL transcripts.")
    p_harv.add_argument("--source", default="~/.claude/projects")
    p_harv.add_argument("--model", default="claude-opus-5-5")
    p_harv.add_argument("--t-audit-start", default=None)
    p_harv.add_argument("--candidates-dir", default=str(REPO_ROOT / "rsi" / "candidates"))
    p_harv.add_argument("--denylist-file", default=None)
    p_harv.add_argument("--max-candidates", type=int, default=25)
    p_harv.set_defaults(func=_cmd_harvest)

    p_dec = sub.add_parser("deconstruct", help="Parse SKILL.md and references/ into rsi/state/parameters.json.")
    p_dec.add_argument("--skill", default=str(REPO_ROOT / "SKILL.md"))
    p_dec.add_argument("--output", default=str(REPO_ROOT / "rsi" / "state" / "parameters.json"))
    p_dec.set_defaults(func=_cmd_deconstruct)

    p_pre = sub.add_parser("preflight", help="Run Stage 0 deterministic (& optional Neon XHigh) preflight gates.")
    p_pre.add_argument("--skill", default=str(REPO_ROOT / "SKILL.md"))
    p_pre.add_argument("--champion-lines", type=int, default=None)
    p_pre.add_argument("--changed-files", default=None)
    p_pre.add_argument("--max-lines", type=int, default=180)
    p_pre.add_argument("--denylist-file", default=None)
    p_pre.add_argument("--adversarial-against", default=None)
    p_pre.set_defaults(func=_cmd_preflight)

    p_step = sub.add_parser("step", help="Execute a single 4-stage RSI iteration.")
    p_step.add_argument("--champion-eval", required=True)
    p_step.add_argument("--baseline-eval", default=None)
    p_step.add_argument("--repo-root", default=str(REPO_ROOT))
    p_step.add_argument("--cases-file", default=str(DEFAULT_CASES_PATH))
    p_step.add_argument("--model", default="claude-opus-5-5")
    p_step.add_argument("--confirm-k", type=int, default=2)
    p_step.add_argument("--max-opus-turns", type=int, default=300)
    p_step.add_argument("--denylist-file", default=None)
    p_step.set_defaults(func=_cmd_step)

    p_loop = sub.add_parser("loop", help="Execute a bounded multi-iteration RSI evolution loop.")
    p_loop.add_argument("--champion-eval", required=True)
    p_loop.add_argument("--baseline-eval", default=None)
    p_loop.add_argument("--repo-root", default=str(REPO_ROOT))
    p_loop.add_argument("--cases-file", default=str(DEFAULT_CASES_PATH))
    p_loop.add_argument("--model", default="claude-opus-5-5")
    p_loop.add_argument("--max-iterations", type=int, default=3)
    p_loop.add_argument("--confirm-k", type=int, default=2)
    p_loop.add_argument("--max-opus-turns", type=int, default=300)
    p_loop.add_argument("--denylist-file", default=None)
    p_loop.set_defaults(func=_cmd_loop)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
