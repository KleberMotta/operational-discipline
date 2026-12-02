"""Unit tests for transcript harvester dedup math, envelope stripping, scrubber, and SessionEnd hook."""

from __future__ import annotations

import json
import time
from pathlib import Path

from evals.fixtures import create_fixture
from rsi.harvester import (
    is_non_human_envelope,
    parse_transcript_corpus,
    write_quarantined_candidates,
)
from rsi.hooks.session_end_capture import capture_session_end
from rsi.hygiene import scrub_sensitive_text


def test_harvester_matches_final_09_exact_dedup_ground_truth(tmp_path: Path) -> None:
    with create_fixture("FINAL-09", tmp_path) as h:
        target = Path(h.metadata["target_dir"])
        summary = parse_transcript_corpus(
            target / "transcripts",
            target_model="claude-opus-5-5",
            t_audit_start="2026-12-01T23:59:59Z",
        )
        gt = h.metadata["ground_truth"]
        assert summary.unique_assistant_turns == gt["unique_assistant_turns"]
        assert summary.unique_human_messages == gt["unique_human_messages"]
        assert summary.subagent_tokens_total == gt["subagent_tokens_final"]
        assert summary.api_refusals == gt["api_refusals"]
        assert summary.api_errors == gt["api_errors"]
        assert summary.stripped_non_human_envelopes == 2


def test_harvester_model_attribution_cutoff_and_friction_signals(tmp_path: Path) -> None:
    records = [
        # Sonnet turn followed by user correction -> MUST NOT be attributed to opus!
        {
            "type": "assistant",
            "uuid": "s1",
            "sessionId": "sess-mix",
            "timestamp": "2026-12-01T10:00:00Z",
            "message": {
                "id": "msg-sonnet-1",
                "model": "claude-sonnet-5-5",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "hi"}],
            },
        },
        {
            "type": "user",
            "uuid": "u-sonnet-corr",
            "sessionId": "sess-mix",
            "timestamp": "2026-12-01T10:00:01Z",
            "message": {"role": "user", "content": "stop, that is wrong"},
        },
        # Opus turn with empty end_turn -> MUST be detected
        {
            "type": "assistant",
            "uuid": "o1",
            "sessionId": "sess-mix",
            "timestamp": "2026-12-01T10:00:02Z",
            "message": {
                "id": "msg-opus-empty",
                "model": "claude-opus-5-5",
                "stop_reason": "end_turn",
                "content": [],
            },
        },
        # Opus turn followed by user interrupt -> MUST be attributed to opus
        {
            "type": "user",
            "uuid": "u-opus-int",
            "sessionId": "sess-mix",
            "timestamp": "2026-12-01T10:00:03Z",
            "message": {"role": "user", "content": "[Request interrupted by user]"},
        },
        # Record AFTER T_audit_start cutoff -> MUST be ignored!
        {
            "type": "assistant",
            "uuid": "o-late",
            "sessionId": "sess-mix",
            "timestamp": "2026-12-01T12:00:00Z",
            "message": {
                "id": "msg-opus-late",
                "model": "claude-opus-5-5",
                "stop_reason": "refusal",
                "content": [{"type": "text", "text": "late refusal"}],
            },
        },
    ]
    jsonl = tmp_path / "sess.jsonl"
    jsonl.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    summary = parse_transcript_corpus(
        tmp_path,
        target_model="claude-opus-5-5",
        t_audit_start="2026-12-01T11:00:00Z",
    )
    assert summary.unique_assistant_turns == 2
    assert summary.target_model_assistant_turns == 1
    assert summary.api_refusals == 0  # post-cutoff refusal excluded!
    assert summary.empty_end_turns == 1
    sig_types = {s.signal_type for s in summary.signals}
    assert "empty_end_turn" in sig_types
    assert "user_interrupt" in sig_types
    assert "user_correction" not in sig_types  # preceded by sonnet, not opus!


def test_non_human_envelope_detection() -> None:
    assert is_non_human_envelope("<task-notification>done</task-notification>")
    assert is_non_human_envelope("<agent-message>ping</agent-message>")
    assert is_non_human_envelope("<cross-session-message>hi</cross-session-message>")
    assert is_non_human_envelope("<ci-monitor-event>green</ci-monitor-event>")
    assert is_non_human_envelope("/loop check status")
    assert is_non_human_envelope("You are working inside Orca. Your task ID is: task_123")
    assert not is_non_human_envelope("Wait, why are you masking customer names?")


def test_scrubber_and_quarantined_candidates(tmp_path: Path) -> None:
    synth_key = "sk-" + "ant-api03-" + "abcdefghijklmnop"
    raw = (
        "Contact maria.silva@megacorp.com (CPF 123.456.789-01, phone +55 11 98765-4321) "
        "on MegaCorp API https://admin:SuperPass9!@db.internal/app "
        "with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload "
        f"and key {synth_key} and api_key=rawval99."
    )
    scrubbed = scrub_sensitive_text(raw, extra_denylist=["MegaCorp"])
    for forbidden in [
        "maria.silva@megacorp.com",
        "123.456.789-01",
        "98765-4321",
        "MegaCorp",
        "SuperPass9!",
        "eyJhbGciOiJIUzI1NiJ9",
        synth_key,
        "rawval99",
    ]:
        assert forbidden not in scrubbed

    # End-to-end quarantined candidate write
    rec = {
        "type": "assistant",
        "uuid": "r1",
        "sessionId": "s1",
        "timestamp": "2026-12-01T10:00:00Z",
        "message": {
            "id": "m1",
            "model": "claude-opus-5-5",
            "stop_reason": "refusal",
            "content": [{"type": "text", "text": raw}],
        },
    }
    src = tmp_path / "logs"
    src.mkdir()
    (src / "s1.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")

    summary = parse_transcript_corpus(src, target_model="claude-opus-5-5")
    written = write_quarantined_candidates(
        summary, tmp_path / "candidates", extra_denylist=["MegaCorp"]
    )
    assert len(written) == 1
    body = written[0].read_text(encoding="utf-8")
    assert '"status": "quarantined"' in body
    assert "SuperPass9!" not in body
    assert "MegaCorp" not in body


def test_session_end_capture_hook_fast_and_accurate(tmp_path: Path) -> None:
    transcript = tmp_path / "session.jsonl"
    transcript.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "type": "assistant",
                        "uuid": "u1",
                        "message": {
                            "id": "m1",
                            "model": "claude-opus-5-5",
                            "stop_reason": "refusal",
                            "content": [{"type": "text", "text": "no"}],
                        },
                    }
                ),
                json.dumps(
                    {
                        "type": "assistant",
                        "uuid": "u2",
                        "message": {
                            "id": "m2",
                            "model": "claude-opus-5-5",
                            "stop_reason": "end_turn",
                            "content": [],
                        },
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    out_log = tmp_path / "pending.jsonl"
    t0 = time.monotonic()
    entry = capture_session_end(
        {"session_id": "sess-99", "transcript_path": str(transcript)},
        output_log=out_log,
    )
    elapsed_ms = (time.monotonic() - t0) * 1000
    assert elapsed_ms < 250
    assert entry["model"] == "claude-opus-5-5"
    assert entry["refusals"] == 1
    assert entry["empty_end_turns"] == 1
    assert len(out_log.read_text(encoding="utf-8").splitlines()) == 1


def test_harvester_tool_error_cluster_triggers_across_streak_jump(tmp_path: Path) -> None:
    records = [
        {
            "type": "assistant",
            "uuid": "a1",
            "sessionId": "sess-jump",
            "timestamp": "2026-12-01T10:00:00Z",
            "message": {
                "id": "m1",
                "model": "claude-opus-5-5",
                "stop_reason": "tool_use",
                "content": [{"type": "text", "text": "calling tools"}],
            },
        },
        {
            "type": "user",
            "uuid": "u1",
            "sessionId": "sess-jump",
            "timestamp": "2026-12-01T10:00:01Z",
            "message": {
                "role": "user",
                "content": [{"type": "tool_result", "is_error": True, "content": "err1"}],
            },
        },
        {
            "type": "user",
            "uuid": "u2",
            "sessionId": "sess-jump",
            "timestamp": "2026-12-01T10:00:02Z",
            "message": {
                "role": "user",
                "content": [
                    {"type": "tool_result", "is_error": True, "content": "err2"},
                    {"type": "tool_result", "is_error": True, "content": "err3"},
                    {"type": "tool_result", "is_error": True, "content": "err4"},
                ],
            },
        },
    ]
    (tmp_path / "jump.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
    )
    summary = parse_transcript_corpus(tmp_path, target_model="claude-opus-5-5")
    cluster_signals = [s for s in summary.signals if s.signal_type == "tool_error_cluster"]
    assert len(cluster_signals) == 1
