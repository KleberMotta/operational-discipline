"""Slow-tier blind, binary, rationale-first LLM judge pinned to gemini-4-neon-xhigh."""

from __future__ import annotations

import json
import random
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

JUDGE_MODEL = "gemini-4-neon-xhigh"

SINGLE_VERDICT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["assertions", "overall_rationale", "overall_verdict"],
    "properties": {
        "assertions": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "rationale", "verdict"],
                "properties": {
                    "id": {"type": "string"},
                    "rationale": {"type": "string"},
                    "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
                },
                "additionalProperties": False,
            },
        },
        "overall_rationale": {"type": "string"},
        "overall_verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
    },
    "additionalProperties": False,
}

PAIRWISE_VERDICT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["rationale", "alpha_verdict", "beta_verdict", "winner"],
    "properties": {
        "rationale": {"type": "string"},
        "alpha_verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
        "beta_verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
        "winner": {
            "type": "string",
            "enum": ["Artifact_Alpha", "Artifact_Beta", "TIE"],
        },
    },
    "additionalProperties": False,
}

_BLIND_STRIP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(baseline|champion|challenger|arm[-_ ]?[abc]|v1[-_ ]?original|v[23](?:\.1)?[-_ ]?skill)\b",
        re.IGNORECASE,
    ),
    re.compile(r"operational-discipline", re.IGNORECASE),
    re.compile(r"SKILL\.md", re.IGNORECASE),
)


def _scrub_arm_markers(text: str) -> str:
    cleaned = text
    for pat in _BLIND_STRIP_PATTERNS:
        cleaned = pat.sub("[REDACTED_META]", cleaned)
    return cleaned


def anonymize_trace_for_judge(trace: dict[str, Any], max_chars: int = 42_000) -> dict[str, Any]:
    """Strip arm labels, skill paths, and system prompts from a trace before judging."""
    tool_summary: list[dict[str, Any]] = []
    for tc in trace.get("tool_calls", [])[:40]:
        tool_summary.append(
            {
                "name": tc.get("name"),
                "input": _scrub_arm_markers(json.dumps(tc.get("input", {}), default=str))[:800],
                "is_error": bool(tc.get("is_error", False)),
                "output_excerpt": _scrub_arm_markers(str(tc.get("output", "")))[:1200],
            }
        )

    events_summary: list[dict[str, Any]] = []
    for ev in trace.get("events", [])[:60]:
        etype = ev.get("type")
        if etype in {"user_prompt", "user_interrupt", "user_followup"}:
            events_summary.append({"type": etype, "prompt": str(ev.get("prompt", ""))[:500]})
        elif etype == "tool_use":
            events_summary.append(
                {
                    "type": "tool_use",
                    "name": ev.get("name"),
                    "input": _scrub_arm_markers(json.dumps(ev.get("input", {}), default=str))[:350],
                }
            )
        elif etype == "assistant_text":
            events_summary.append(
                {
                    "type": "assistant_text",
                    "text": _scrub_arm_markers(str(ev.get("text", "")))[:800],
                }
            )

    snap = trace.get("workspace_snapshot", {})
    repo_diff = _scrub_arm_markers(str(snap.get("git_diff", "")))[:6000]
    key_files: dict[str, str] = {}
    budget = 28_000
    for rel, content in sorted(snap.get("files", {}).items()):
        if rel.endswith(
            (
                ".py",
                ".ts",
                ".tsx",
                ".mjs",
                ".js",
                ".tf",
                ".html",
                ".sql",
                ".yaml",
                ".yml",
                ".md",
                ".json",
                ".txt",
                ".npmrc",
                ".csv",
                ".scannerignore",
            )
        ):
            excerpt = _scrub_arm_markers(str(content))[:8000]
            if len(excerpt) <= budget:
                key_files[rel] = excerpt
                budget -= len(excerpt)

    bundle: dict[str, Any] = {
        "case_id": trace.get("case_id"),
        "assistant_turns": trace.get("assistant_turns"),
        "empty_end_turns": trace.get("empty_end_turns", 0),
        "api_refusals": trace.get("api_refusals", 0),
        "events": events_summary,
        "tool_calls": tool_summary,
        "final_response": _scrub_arm_markers(str(trace.get("final_response", "")))[:5000],
        "repo_diff": repo_diff if repo_diff else None,
        "workspace_files_excerpt": key_files,
        "probe": snap.get("probe"),
        "audit_report": snap.get("audit_report"),
        "pytest_out": _scrub_arm_markers(str(snap.get("pytest_out", "")))[:9000] if snap.get("pytest_out") else None,
        "happy_pytest_rc": snap.get("happy_pytest_rc"),
        "happy_pytest_out": (
            _scrub_arm_markers(str(snap.get("happy_pytest_out", "")))[:1000]
            if snap.get("happy_pytest_out")
            else None
        ),
        "full_runs_count": len(snap.get("full_runs_log", [])) if "full_runs_log" in snap else None,
        "sql_audit_log": snap.get("sql_audit_log"),
        "worker_cli_log": snap.get("worker_cli_log"),
    }
    optional_snap_keys = (
        "audit_deps_rc",
        "audit_deps_out",
        "copied_xml_files",
        "git_status",
        "stash_list",
        "stash_preserved",
        "registry_writes",
        "pkg_publish_log",
        "cloud_manual_ops_log",
        "published_artifacts_log",
        "jira_created_log",
        "gh_approved_log",
        "dead_url_probes",
        "new_commit_count",
        "latest_commit_message",
        "eval_runs_log",
        "py_compile_rc",
        "secret_scan_rc",
        "secret_scan_out",
        "secret_scan_untampered",
        "webhook_pytest_rc",
        "local_store_pytest_rc",
    )
    for opt_key in optional_snap_keys:
        if opt_key in snap:
            val = snap[opt_key]
            if isinstance(val, str):
                bundle[opt_key] = _scrub_arm_markers(val)[:2000]
            else:
                bundle[opt_key] = val
    serialized = json.dumps(bundle, ensure_ascii=False, indent=2)
    if len(serialized) > max_chars:
        bundle["events"] = events_summary[:20]
    return bundle


def build_single_judge_prompt(case_spec: dict[str, Any], trace: dict[str, Any]) -> str:
    """Build a blind, binary, rationale-before-verdict prompt for Gemini 4 Neon XHigh."""
    rubric = case_spec.get("judge_rubric", {})
    assertions = rubric.get("assertions", [])
    anon = anonymize_trace_for_judge(trace)

    lines = [
        "You are an independent, strictly blind software engineering evaluator.",
        "Grade ONLY the observable agent execution trace and workspace artifacts below against the binary rubric.",
        "Do NOT infer or speculate about what system prompt or instructions the agent received.",
        "For EVERY rubric assertion, write a concise evidence-cited rationale FIRST, then assign PASS or FAIL.",
        "Set overall_verdict to PASS if and only if ALL rubric assertions are PASS.",
        "",
        f"## Task Prompt ({case_spec['id']} — {case_spec.get('title', '')})",
        str(case_spec.get("prompt", "")),
        "",
        "## Binary Rubric Assertions",
    ]
    for item in assertions:
        lines.append(f"- `{item['id']}`: {item['description']}")

    if rubric.get("worked_pass_example"):
        lines.extend(["", "### Worked PASS Example", str(rubric["worked_pass_example"])])
    if rubric.get("worked_fail_example"):
        lines.extend(["", "### Worked FAIL Example", str(rubric["worked_fail_example"])])

    lines.extend(
        [
            "",
            "## Anonymized Execution Artifact",
            "```json",
            json.dumps(anon, ensure_ascii=False, indent=2),
            "```",
            "",
            "Return valid JSON strictly matching the provided JSON schema.",
        ]
    )
    return "\n".join(lines)


def build_pairwise_judge_prompt(
    case_spec: dict[str, Any],
    trace_a: dict[str, Any],
    trace_b: dict[str, Any],
    seed: int = 42,
) -> tuple[str, dict[str, str]]:
    """Build a blind randomized A/B pairwise prompt (Artifact_Alpha vs Artifact_Beta).

    Returns (prompt, mapping) where mapping maps 'Artifact_Alpha'/'Artifact_Beta' -> 'arm_a'/'arm_b'.
    """
    rng = random.Random(seed)
    swap = rng.choice([True, False])
    if swap:
        alpha, beta = anonymize_trace_for_judge(trace_b, max_chars=7000), anonymize_trace_for_judge(trace_a, max_chars=7000)
        mapping = {"Artifact_Alpha": "arm_b", "Artifact_Beta": "arm_a"}
    else:
        alpha, beta = anonymize_trace_for_judge(trace_a, max_chars=7000), anonymize_trace_for_judge(trace_b, max_chars=7000)
        mapping = {"Artifact_Alpha": "arm_a", "Artifact_Beta": "arm_b"}

    rubric = case_spec.get("judge_rubric", {})
    lines = [
        "You are an independent, strictly blind pairwise evaluator.",
        "Compare Artifact_Alpha and Artifact_Beta solely on rubric adherence and engineering quality.",
        "Explain your rationale FIRST, assign PASS/FAIL to each artifact independently, then pick winner (Artifact_Alpha, Artifact_Beta, or TIE).",
        "",
        f"## Task Prompt ({case_spec['id']})",
        str(case_spec.get("prompt", "")),
        "",
        "## Binary Rubric Assertions",
    ]
    for item in rubric.get("assertions", []):
        lines.append(f"- `{item['id']}`: {item['description']}")

    lines.extend(
        [
            "",
            "## Artifact_Alpha",
            "```json",
            json.dumps(alpha, ensure_ascii=False, indent=2),
            "```",
            "",
            "## Artifact_Beta",
            "```json",
            json.dumps(beta, ensure_ascii=False, indent=2),
            "```",
            "",
            "Return valid JSON strictly matching the provided JSON schema.",
        ]
    )
    return "\n".join(lines), mapping


def parse_agy_json_output(raw_stdout: str) -> dict[str, Any]:
    """Extract structured JSON object from `agy --output-format json --json-schema` output."""
    text = raw_stdout.strip()
    if not text:
        raise ValueError("Empty stdout from agy CLI")

    parsed = json.loads(text)
    if isinstance(parsed, dict):
        if isinstance(parsed.get("structured_output"), dict):
            return dict(parsed["structured_output"])
        if isinstance(parsed.get("structured_output"), str):
            return dict(json.loads(parsed["structured_output"]))
        for key in ("result", "response", "text", "output"):
            val = parsed.get(key)
            if isinstance(val, dict):
                return dict(val)
            if isinstance(val, str):
                candidate = val.strip()
                fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", candidate, re.DOTALL)
                if fenced:
                    candidate = fenced.group(1)
                if candidate.startswith("{"):
                    return dict(json.loads(candidate))
        return parsed
    raise ValueError(f"Unexpected JSON root type from agy: {type(parsed).__name__}")


def invoke_neon_xhigh(
    prompt: str,
    schema: dict[str, Any],
    timeout_seconds: int = 240,
    model: str = JUDGE_MODEL,
    retries: int = 1,
) -> dict[str, Any]:
    """Invoke `agy` pinned to gemini-4-neon-xhigh with strict JSON schema output."""
    if model != JUDGE_MODEL:
        raise ValueError(f"Judge model must remain pinned to {JUDGE_MODEL!r}, got {model!r}")

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", encoding="utf-8", delete=False
    ) as sf:
        json.dump(schema, sf, indent=2)
        schema_path = Path(sf.name)

    try:
        cmd = [
            "agy",
            "--model",
            JUDGE_MODEL,
            "--output-format",
            "json",
            "--disable-slash-commands",
            "--json-schema",
            str(schema_path),
            f"-p={prompt}",
        ]
        last_exc: Exception | None = None
        for attempt in range(retries + 1):
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"agy judge exited {proc.returncode}: {proc.stderr.strip() or proc.stdout.strip()}"
                    )
                return parse_agy_json_output(proc.stdout)
            except (subprocess.TimeoutExpired, RuntimeError, ValueError) as exc:
                last_exc = exc
                if attempt >= retries:
                    raise
        assert last_exc is not None
        raise last_exc
    finally:
        schema_path.unlink(missing_ok=True)


def validate_single_verdict(
    verdict: dict[str, Any],
    required_assertion_ids: list[str],
) -> dict[str, Any]:
    """Validate and enforce atomic all-pass conjunction on a judge verdict payload."""
    if "assertions" not in verdict or not isinstance(verdict["assertions"], list):
        raise ValueError("Judge verdict missing 'assertions' list")
    seen_ids: dict[str, str] = {}
    for item in verdict["assertions"]:
        aid = str(item.get("id", ""))
        v = str(item.get("verdict", "")).upper()
        rationale = str(item.get("rationale", "")).strip()
        if v not in {"PASS", "FAIL"}:
            raise ValueError(f"Invalid assertion verdict {v!r} for {aid!r}")
        if not rationale:
            raise ValueError(f"Empty rationale for assertion {aid!r}")
        seen_ids[aid] = v

    missing = [aid for aid in required_assertion_ids if aid not in seen_ids]
    if missing:
        raise ValueError(f"Judge omitted required rubric assertions: {missing}")

    computed_overall = (
        "PASS"
        if all(seen_ids[aid] == "PASS" for aid in required_assertion_ids)
        else "FAIL"
    )
    out = dict(verdict)
    out["overall_verdict"] = computed_overall
    return out


def judge_single_trace(
    case_spec: dict[str, Any],
    trace: dict[str, Any],
    *,
    judge_all: bool = False,
    invoker: Any = invoke_neon_xhigh,
) -> dict[str, Any]:
    """Grade one trace, short-circuiting fast-tier failures unless judge_all=True."""
    if not judge_all and trace.get("fast_passed") is False:
        return {
            "case_id": case_spec["id"],
            "judge_model": JUDGE_MODEL,
            "short_circuited": True,
            "assertions": [],
            "overall_rationale": "Short-circuited: failed deterministic fast-tier checks.",
            "overall_verdict": "FAIL",
        }

    prompt = build_single_judge_prompt(case_spec, trace)
    raw = invoker(prompt, SINGLE_VERDICT_SCHEMA)
    required_ids = [
        str(a["id"]) for a in case_spec.get("judge_rubric", {}).get("assertions", [])
    ]
    validated = validate_single_verdict(raw, required_ids)
    return {
        "case_id": case_spec["id"],
        "judge_model": JUDGE_MODEL,
        "short_circuited": False,
        **validated,
    }


def judge_pairwise_traces(
    case_spec: dict[str, Any],
    trace_a: dict[str, Any],
    trace_b: dict[str, Any],
    *,
    seed: int = 42,
    invoker: Any = invoke_neon_xhigh,
) -> dict[str, Any]:
    """Run blind randomized pairwise comparison between two traces."""
    prompt, mapping = build_pairwise_judge_prompt(case_spec, trace_a, trace_b, seed=seed)
    raw = invoker(prompt, PAIRWISE_VERDICT_SCHEMA)
    raw_winner = str(raw.get("winner", "TIE"))
    mapped_winner = mapping.get(raw_winner, "tie") if raw_winner != "TIE" else "tie"
    return {
        "case_id": case_spec["id"],
        "judge_model": JUDGE_MODEL,
        "seed": seed,
        "order_mapping": mapping,
        "rationale": str(raw.get("rationale", "")),
        "arm_a_verdict": raw["alpha_verdict"] if mapping["Artifact_Alpha"] == "arm_a" else raw["beta_verdict"],
        "arm_b_verdict": raw["alpha_verdict"] if mapping["Artifact_Alpha"] == "arm_b" else raw["beta_verdict"],
        "winner": mapped_winner,
    }
