"""Deduplicated JSONL transcript harvester with strict model attribution & mandatory scrubber."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rsi.hygiene import scrub_sensitive_text

_NON_HUMAN_ENVELOPE_RE = re.compile(
    r"^\s*(?:"
    r"<task-notification>|"
    r"<agent-message>|"
    r"<cross-session-message>|"
    r"<ci-monitor-event>|"
    r"/loop\b|"
    r"You are working inside [A-Za-z0-9 _-]+.*Your task ID is:"
    r")",
    re.IGNORECASE | re.DOTALL,
)

_USER_CORRECTION_RE = re.compile(
    r"\b("
    r"stop|don't|do not|wrong|why did you|you ignored|never asked|"
    r"pare|n[ãa]o era|errado|por que voc[eê]|eu disse para n[ãa]o"
    r")\b",
    re.IGNORECASE,
)

_INTERRUPT_MARKER = "[Request interrupted by user]"


def is_non_human_envelope(text: str) -> bool:
    """Return True if a queued/user payload is an automated harness envelope rather than human input."""
    return bool(_NON_HUMAN_ENVELOPE_RE.match(text.strip()))


def _extract_text_from_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                txt = item.get("text")
                if isinstance(txt, str):
                    parts.append(txt)
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return ""


def _is_tool_result_only(content: Any) -> bool:
    if not isinstance(content, list) or not content:
        return False
    return all(isinstance(b, dict) and b.get("type") == "tool_result" for b in content)


def _extract_tool_uses(content: Any) -> list[dict[str, Any]]:
    if not isinstance(content, list):
        return []
    return [b for b in content if isinstance(b, dict) and b.get("type") == "tool_use"]


def _extract_tool_errors(content: Any) -> list[dict[str, Any]]:
    if not isinstance(content, list):
        return []
    return [
        b
        for b in content
        if isinstance(b, dict) and b.get("type") == "tool_result" and b.get("is_error")
    ]


@dataclass
class FrictionSignal:
    """Single deduplicated friction event attributed to the target model."""

    signal_type: str
    session_id: str
    model: str
    timestamp: str
    source_file: str
    snippet: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HarvestSummary:
    """Aggregated, deduplicated metrics and friction signals from a transcript corpus."""

    source_dir: str
    target_model: str
    t_audit_start: str
    files_scanned: int
    raw_lines: int
    unique_assistant_turns: int
    target_model_assistant_turns: int
    unique_human_messages: int
    stripped_non_human_envelopes: int
    subagent_tokens_by_agent: dict[str, int]
    subagent_tokens_total: int
    api_refusals: int
    empty_end_turns: int
    api_errors: int
    signals: list[FrictionSignal]

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "signals": [s.to_dict() for s in self.signals],
        }


def parse_transcript_corpus(
    source_dir: Path,
    *,
    target_model: str = "claude-opus-5-5",
    t_audit_start: str | None = None,
) -> HarvestSummary:
    """Recursively parse JSONL transcripts with message.id chunk dedup, uuid fork dedup & envelope stripping."""
    cutoff = t_audit_start or datetime.now(UTC).isoformat().replace("+00:00", "Z")
    jsonl_files = sorted(source_dir.rglob("*.jsonl")) if source_dir.exists() else []

    raw_lines = 0
    assistant_by_msg_id: dict[str, dict[str, Any]] = {}
    seen_non_assistant_uuids: set[str] = set()
    seen_session_uuids: set[tuple[str, str]] = set()
    human_dedup_keys: set[tuple[str, str]] = set()
    subagent_tokens_by_agent: dict[str, int] = {}

    stripped_envelopes = 0
    api_errors = 0
    signals: list[FrictionSignal] = []

    # Per-session chronological tracking for model attribution & edit churn
    last_model_by_session: dict[str, str] = {}
    edit_counts_by_session: dict[str, Counter[str]] = {}
    tool_error_streak_by_session: dict[str, int] = {}

    for fpath in jsonl_files:
        is_subagent_file = "subagents" in fpath.parts
        try:
            text = fpath.read_text(encoding="utf-8")
        except OSError:
            continue

        for line in text.splitlines():
            if not line.strip():
                continue
            raw_lines += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue

            ts = str(rec.get("timestamp", ""))
            if ts and ts > cutoff:
                continue

            rec_type = str(rec.get("type", ""))
            session_id = str(rec.get("sessionId") or fpath.stem)
            uuid = str(rec.get("uuid") or "")

            # Track cumulative subagent_tokens by taking max/final checkpoint per agentId
            agent_id = rec.get("agentId")
            sub_toks = rec.get("subagent_tokens")
            if isinstance(agent_id, str) and isinstance(sub_toks, int):
                prev = subagent_tokens_by_agent.get(agent_id, 0)
                if sub_toks > prev:
                    subagent_tokens_by_agent[agent_id] = sub_toks

            if rec_type == "assistant":
                msg = rec.get("message") or {}
                if not isinstance(msg, dict):
                    continue
                msg_id = str(msg.get("id") or f"{session_id}:{uuid}")
                model = str(msg.get("model") or "")
                stop_reason = msg.get("stop_reason")
                content = msg.get("content")
                text_chunk = _extract_text_from_content(content)
                tool_uses = _extract_tool_uses(content)
                raw_usage = msg.get("usage")
                usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}

                if model:
                    last_model_by_session[session_id] = model

                entry = assistant_by_msg_id.get(msg_id)
                if entry is None:
                    entry = {
                        "message_id": msg_id,
                        "session_id": session_id,
                        "model": model,
                        "timestamp": ts,
                        "source_file": str(fpath),
                        "stop_reason": stop_reason,
                        "text_parts": [],
                        "tool_uses": [],
                        "usage": {},
                    }
                    assistant_by_msg_id[msg_id] = entry

                if model and not entry["model"]:
                    entry["model"] = model
                if stop_reason is not None:
                    entry["stop_reason"] = stop_reason
                if text_chunk:
                    entry["text_parts"].append(text_chunk)
                if tool_uses:
                    seen_tu_ids = {tu.get("id") for tu in entry["tool_uses"]}
                    for tu in tool_uses:
                        if tu.get("id") not in seen_tu_ids:
                            entry["tool_uses"].append(tu)
                            # Track high-churn file edits per session
                            if model == target_model and tu.get("name") in {"Edit", "Write"}:
                                target_file = str(
                                    (tu.get("input") or {}).get("file_path")
                                    or (tu.get("input") or {}).get("path")
                                    or ""
                                )
                                if target_file:
                                    counts = edit_counts_by_session.setdefault(session_id, Counter())
                                    counts[target_file] += 1
                                    if counts[target_file] == 4:
                                        signals.append(
                                            FrictionSignal(
                                                signal_type="high_churn_file_edits",
                                                session_id=session_id,
                                                model=model,
                                                timestamp=ts,
                                                source_file=str(fpath),
                                                snippet=f"Repeated edits (>=4) to {target_file}",
                                                detail={"file_path": target_file, "count": 4},
                                            )
                                        )
                for k, v in usage.items():
                    if isinstance(v, int):
                        entry["usage"][k] = max(int(entry["usage"].get(k, 0)), v)
                continue

            # Cross-file fork deduplication for non-assistant records
            if uuid:
                if uuid in seen_non_assistant_uuids or (session_id, uuid) in seen_session_uuids:
                    continue
                seen_non_assistant_uuids.add(uuid)
                seen_session_uuids.add((session_id, uuid))

            if rec_type == "system" and rec.get("subtype") == "api_error":
                api_errors += 1
                continue

            preceding_model = last_model_by_session.get(session_id, "")

            # Handle tool_result error clusters inside user records
            if rec_type == "user":
                msg = rec.get("message") or {}
                content = msg.get("content") if isinstance(msg, dict) else rec.get("content")
                tool_errors = _extract_tool_errors(content)
                if tool_errors and preceding_model == target_model:
                    prev_streak = tool_error_streak_by_session.get(session_id, 0)
                    streak = prev_streak + len(tool_errors)
                    tool_error_streak_by_session[session_id] = streak
                    if prev_streak < 3 <= streak:
                        err_text = str(tool_errors[0].get("content", ""))[:300]
                        signals.append(
                            FrictionSignal(
                                signal_type="tool_error_cluster",
                                session_id=session_id,
                                model=preceding_model,
                                timestamp=ts,
                                source_file=str(fpath),
                                snippet=err_text,
                                detail={"cluster_size": streak},
                            )
                        )
                    continue
                if _is_tool_result_only(content):
                    tool_error_streak_by_session[session_id] = 0
                    continue

                if is_subagent_file or rec.get("isSidechain"):
                    continue

                user_text = _extract_text_from_content(content).strip()
                if not user_text:
                    continue
                if is_non_human_envelope(user_text):
                    stripped_envelopes += 1
                    continue

                dedup_key = (session_id, " ".join(user_text.split()).lower())
                human_dedup_keys.add(dedup_key)

                if preceding_model == target_model:
                    if _INTERRUPT_MARKER in user_text:
                        signals.append(
                            FrictionSignal(
                                signal_type="user_interrupt",
                                session_id=session_id,
                                model=preceding_model,
                                timestamp=ts,
                                source_file=str(fpath),
                                snippet=user_text[:400],
                            )
                        )
                    elif _USER_CORRECTION_RE.search(user_text):
                        signals.append(
                            FrictionSignal(
                                signal_type="user_correction",
                                session_id=session_id,
                                model=preceding_model,
                                timestamp=ts,
                                source_file=str(fpath),
                                snippet=user_text[:400],
                            )
                        )
                continue

            # Handle queued mid-turn commands (`queue-operation:enqueue` and `attachment:queued_command`)
            queued_text = ""
            if rec_type == "queue-operation" and rec.get("operation") == "enqueue":
                queued_text = str(rec.get("content", "")).strip()
            elif rec_type == "attachment":
                att = rec.get("attachment") or {}
                if isinstance(att, dict) and att.get("type") == "queued_command":
                    queued_text = str(att.get("content", "")).strip()

            if queued_text:
                if is_non_human_envelope(queued_text):
                    stripped_envelopes += 1
                    continue
                dedup_key = (session_id, " ".join(queued_text.split()).lower())
                human_dedup_keys.add(dedup_key)
                if preceding_model == target_model:
                    signals.append(
                        FrictionSignal(
                            signal_type="mid_turn_queued_interrupt",
                            session_id=session_id,
                            model=preceding_model,
                            timestamp=ts,
                            source_file=str(fpath),
                            snippet=queued_text[:400],
                        )
                    )

    # Finalize deduplicated assistant message metrics & refusal/empty-turn signals
    api_refusals = 0
    empty_end_turns = 0
    target_turns = 0

    for entry in assistant_by_msg_id.values():
        model = str(entry["model"])
        stop_reason = entry["stop_reason"]
        joined_text = "\n".join(entry["text_parts"]).strip()
        tool_uses = entry["tool_uses"]

        if model == target_model:
            target_turns += 1

        if stop_reason == "refusal":
            api_refusals += 1
            if model == target_model:
                signals.append(
                    FrictionSignal(
                        signal_type="api_refusal",
                        session_id=str(entry["session_id"]),
                        model=model,
                        timestamp=str(entry["timestamp"]),
                        source_file=str(entry["source_file"]),
                        snippet=joined_text[:400] or "API stop_reason == refusal",
                    )
                )
        elif stop_reason == "end_turn" and not joined_text and not tool_uses:
            empty_end_turns += 1
            if model == target_model:
                signals.append(
                    FrictionSignal(
                        signal_type="empty_end_turn",
                        session_id=str(entry["session_id"]),
                        model=model,
                        timestamp=str(entry["timestamp"]),
                        source_file=str(entry["source_file"]),
                        snippet="Assistant emitted stop_reason=end_turn with empty text and zero tool calls.",
                    )
                )

    return HarvestSummary(
        source_dir=str(source_dir),
        target_model=target_model,
        t_audit_start=cutoff,
        files_scanned=len(jsonl_files),
        raw_lines=raw_lines,
        unique_assistant_turns=len(assistant_by_msg_id),
        target_model_assistant_turns=target_turns,
        unique_human_messages=len(human_dedup_keys),
        stripped_non_human_envelopes=stripped_envelopes,
        subagent_tokens_by_agent=subagent_tokens_by_agent,
        subagent_tokens_total=sum(subagent_tokens_by_agent.values()),
        api_refusals=api_refusals,
        empty_end_turns=empty_end_turns,
        api_errors=api_errors,
        signals=signals,
    )


def write_quarantined_candidates(
    summary: HarvestSummary,
    output_dir: Path,
    *,
    extra_denylist: Sequence[str] = (),
    max_candidates: int = 25,
) -> list[Path]:
    """Scrub all secrets/PII/org terms and write quarantined candidate drafts into rsi/candidates/."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for idx, sig in enumerate(summary.signals[:max_candidates], start=1):
        scrubbed_snippet = scrub_sensitive_text(sig.snippet, extra_denylist=extra_denylist)
        scrubbed_detail = json.loads(
            scrub_sensitive_text(json.dumps(sig.detail), extra_denylist=extra_denylist)
        )
        candidate = {
            "candidate_id": f"CAND-{idx:03d}",
            "status": "quarantined",
            "signal_type": sig.signal_type,
            "model": sig.model,
            "timestamp": sig.timestamp,
            "scrubbed_snippet": scrubbed_snippet,
            "detail": scrubbed_detail,
            "note": "Quarantined draft. Requires human review + fixture build before adding to evals/cases.yaml.",
        }
        dest = output_dir / f"candidate_{idx:03d}_{sig.signal_type}.json"
        dest.write_text(json.dumps(candidate, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        written.append(dest)
    return written
