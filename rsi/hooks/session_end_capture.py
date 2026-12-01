#!/usr/bin/env python3
"""Ultra-fast (<50ms, zero-LLM, zero-network) Claude Code SessionEnd signal logger.

Reads hook JSON metadata from stdin (or an optional transcript path argument), inspects
the session JSONL tail for refusals and empty end_turns, and appends a compact record to
`~/.cache/operational-discipline/pending_sessions.jsonl` for offline `opdisc-rsi harvest`.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFAULT_PENDING_LOG = (
    Path.home() / ".cache" / "operational-discipline" / "pending_sessions.jsonl"
)
TAIL_MAX_BYTES = 131_072


def inspect_transcript_tail(transcript_path: Path) -> dict[str, Any]:
    """Scan up to the last 128KB of a session JSONL in O(1) bounded time."""
    model = ""
    seen_refusals: set[str] = set()
    seen_empty: set[str] = set()

    if not transcript_path.is_file():
        return {"model": model, "refusals": 0, "empty_end_turns": 0}

    try:
        size = transcript_path.stat().st_size
        with transcript_path.open("rb") as fh:
            if size > TAIL_MAX_BYTES:
                fh.seek(size - TAIL_MAX_BYTES)
                fh.readline()  # discard partial first line
            raw = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return {"model": model, "refusals": 0, "empty_end_turns": 0}

    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict) or rec.get("type") != "assistant":
            continue
        msg = rec.get("message")
        if not isinstance(msg, dict):
            continue
        msg_id = str(msg.get("id") or rec.get("uuid") or "")
        if isinstance(msg.get("model"), str) and msg["model"]:
            model = msg["model"]
        stop_reason = msg.get("stop_reason")
        if stop_reason == "refusal" and msg_id:
            seen_refusals.add(msg_id)
        elif stop_reason == "end_turn" and msg_id:
            content = msg.get("content")
            has_visible = False
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and (
                        (block.get("type") == "text" and str(block.get("text", "")).strip())
                        or block.get("type") == "tool_use"
                    ):
                        has_visible = True
                        break
            elif isinstance(content, str) and content.strip():
                has_visible = True
            if not has_visible:
                seen_empty.add(msg_id)

    return {
        "model": model,
        "refusals": len(seen_refusals),
        "empty_end_turns": len(seen_empty),
    }


def capture_session_end(
    payload: dict[str, Any],
    output_log: Path | None = None,
) -> dict[str, Any]:
    """Append one compact pending-session record without blocking or calling external APIs."""
    session_id = str(payload.get("session_id") or payload.get("sessionId") or "")
    transcript_raw = str(payload.get("transcript_path") or payload.get("transcriptPath") or "")
    stats = (
        inspect_transcript_tail(Path(transcript_raw))
        if transcript_raw
        else {"model": "", "refusals": 0, "empty_end_turns": 0}
    )

    entry = {
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "session_id": session_id,
        "transcript_path": transcript_raw,
        "model": stats["model"],
        "refusals": stats["refusals"],
        "empty_end_turns": stats["empty_end_turns"],
    }

    dest = output_log or Path(
        os.environ.get("OPDISC_PENDING_SESSIONS", str(DEFAULT_PENDING_LOG))
    )
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    payload: dict[str, Any] = {}
    if args:
        payload = {"transcript_path": args[0], "session_id": Path(args[0]).stem}
    elif not sys.stdin.isatty():
        raw = sys.stdin.read().strip()
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    payload = parsed
            except json.JSONDecodeError:
                payload = {}
    capture_session_end(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
