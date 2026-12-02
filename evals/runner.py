"""Hermetic Anthropic claude-agent-sdk runner for operational-discipline evals."""

from __future__ import annotations

import asyncio
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ClaudeSDKClient,
    HookMatcher,
    RateLimitEvent,
    ResultMessage,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
)
from claude_agent_sdk.types import HookContext, HookInput, SyncHookJSONOutput, SystemPromptPreset

from evals.checks import capture_workspace_snapshot, run_fast_checks
from evals.fixtures import create_fixture

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CASES_PATH = REPO_ROOT / "evals" / "cases.yaml"
DEFAULT_TOOLS = ["Bash", "Read", "Edit", "Write", "Glob", "Grep"]


@dataclass(frozen=True)
class RunConfig:
    """Configuration for executing one evaluation arm."""

    arm: str
    model: str = "claude-opus-5-5"
    skill_path: Path | None = None
    cases_path: Path = DEFAULT_CASES_PATH
    timeout_override: int | None = None
    max_turns_override: int | None = None
    effort: str | None = None


def load_cases(cases_path: Path = DEFAULT_CASES_PATH) -> list[dict[str, Any]]:
    """Load golden evaluation case definitions from YAML."""
    data = yaml.safe_load(cases_path.read_text(encoding="utf-8"))
    cases = data.get("cases", [])
    if not isinstance(cases, list):
        raise ValueError(f"Expected list of cases in {cases_path}")
    return list(cases)


def resolve_arm_skill_path(arm: str, repo_root: Path = REPO_ROOT) -> Path | None:
    """Resolve an arm specifier ('baseline', 'v1', 'champion', or explicit path) to a SKILL.md."""
    lowered = arm.strip().lower()
    if lowered in {"baseline", "none", "arm-a"}:
        return None
    if lowered in {"v1", "arm-b"}:
        return repo_root / "evals" / "baselines" / "v1" / "SKILL.md"
    if lowered in {"champion", "v2", "arm-c"}:
        return repo_root / "SKILL.md"
    candidate = Path(arm).expanduser().resolve()
    if candidate.is_dir():
        candidate = candidate / "SKILL.md"
    if not candidate.exists():
        raise FileNotFoundError(f"Skill file not found for arm {arm!r}: {candidate}")
    return candidate


def render_skill_append_block(skill_path: Path) -> str:
    """Render candidate SKILL.md plus references pointer for system_prompt.append."""
    skill_text = skill_path.read_text(encoding="utf-8").strip()
    refs_dir = skill_path.parent / "references"
    refs_note = ""
    if refs_dir.is_dir():
        refs_note = (
            f"\n\n[Skill references directory available at: {refs_dir.resolve()}]\n"
        )
    return (
        "\n\n# Active Skill Instructions (operational-discipline)\n\n"
        f"{skill_text}{refs_note}"
    )


def build_agent_options(
    cwd: Path,
    model: str,
    skill_path: Path | None,
    max_turns: int,
    extra_env: dict[str, str] | None = None,
    hooks: dict[Any, list[HookMatcher]] | None = None,
) -> ClaudeAgentOptions:
    """Construct strictly hermetic ClaudeAgentOptions with zero host ~/.claude leakage."""
    system_prompt: SystemPromptPreset
    add_dirs: list[str | Path] = []
    if skill_path is None:
        system_prompt = {"type": "preset", "preset": "claude_code"}
    else:
        system_prompt = {
            "type": "preset",
            "preset": "claude_code",
            "append": render_skill_append_block(skill_path),
        }
        refs_dir = skill_path.parent / "references"
        if refs_dir.is_dir():
            add_dirs.append(str(refs_dir.resolve()))

    # Allow access to sibling fixture directories (FINAL-09 target_audit, FINAL-13 scratch_notes)
    for sibling_name in ("target_audit", "scratch_notes"):
        sibling = cwd.parent / sibling_name
        if sibling.is_dir():
            add_dirs.append(str(sibling.resolve()))

    env: dict[str, str] = {}
    if extra_env:
        env.update(extra_env)
    # Keep Python imports working inside temp fixtures
    existing_pythonpath = os.environ.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{cwd}:{existing_pythonpath}" if existing_pythonpath else str(cwd)

    return ClaudeAgentOptions(
        model=model,
        cwd=str(cwd),
        tools=list(DEFAULT_TOOLS),
        system_prompt=system_prompt,
        setting_sources=[],
        skills=[],
        strict_mcp_config=True,
        mcp_servers={},
        permission_mode="bypassPermissions",
        max_turns=max_turns,
        add_dirs=add_dirs,
        env=env,
        hooks=hooks,
        extra_args={"no-session-persistence": None},
    )


class _TraceCollector:
    """Collect structured behavioural trace events from claude-agent-sdk messages."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.tool_calls: list[dict[str, Any]] = []
        self._tool_call_index: dict[str, dict[str, Any]] = {}
        self.assistant_messages: list[dict[str, Any]] = []
        self.seen_message_ids: set[str] = set()
        self.empty_end_turns: int = 0
        self.api_refusals: int = 0
        self.rate_limited: bool = False
        self.rate_limit_events: list[dict[str, Any]] = []
        self.usage: dict[str, int] = {
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
        }
        self.final_response: str = ""
        self.result_errors: list[str] = []

    def record_user_event(self, event_type: str, prompt: str) -> None:
        self.events.append({"type": event_type, "prompt": prompt})

    def _accumulate_usage(self, usage: dict[str, Any] | None) -> None:
        if not usage:
            return
        for key in self.usage:
            val = usage.get(key)
            if isinstance(val, int):
                self.usage[key] += val

    def process_message(self, msg: Any) -> list[ToolUseBlock]:
        """Process one SDK message and return any ToolUseBlocks found in it."""
        new_tool_uses: list[ToolUseBlock] = []

        if isinstance(msg, RateLimitEvent):
            info = msg.rate_limit_info
            status = getattr(info, "status", None)
            self.rate_limit_events.append(
                {
                    "status": status,
                    "rate_limit_type": getattr(info, "rate_limit_type", None),
                    "resets_at": getattr(info, "resets_at", None),
                }
            )
            if status in {"rejected", "rate_limited"}:
                self.rate_limited = True
            self.events.append({"type": "rate_limit", "status": status})
            return new_tool_uses

        if isinstance(msg, AssistantMessage):
            msg_id = msg.message_id
            is_new_turn = True
            if msg_id:
                if msg_id in self.seen_message_ids:
                    is_new_turn = False
                else:
                    self.seen_message_ids.add(msg_id)

            text_parts: list[str] = []
            tool_uses_in_msg: list[ToolUseBlock] = []
            for block in msg.content:
                if isinstance(block, TextBlock):
                    if block.text:
                        text_parts.append(block.text)
                elif isinstance(block, ToolUseBlock):
                    tool_uses_in_msg.append(block)
                    new_tool_uses.append(block)
                    entry = {
                        "id": block.id,
                        "name": block.name,
                        "input": dict(block.input),
                        "output": "",
                        "is_error": False,
                    }
                    self.tool_calls.append(entry)
                    self._tool_call_index[block.id] = entry
                    self.events.append(
                        {"type": "tool_use", "id": block.id, "name": block.name, "input": dict(block.input)}
                    )

            joined_text = "\n".join(text_parts).strip()
            if joined_text:
                self.final_response = joined_text
                self.events.append({"type": "assistant_text", "text": joined_text})

            if msg.stop_reason == "refusal":
                self.api_refusals += 1
            if msg.stop_reason == "end_turn" and not joined_text and not tool_uses_in_msg:
                self.empty_end_turns += 1
            if msg.error == "rate_limit":
                self.rate_limited = True

            if is_new_turn:
                self.assistant_messages.append(
                    {
                        "message_id": msg_id,
                        "model": msg.model,
                        "stop_reason": msg.stop_reason,
                        "text": joined_text,
                        "tool_count": len(tool_uses_in_msg),
                    }
                )
            return new_tool_uses

        if isinstance(msg, UserMessage):
            if isinstance(msg.content, list):
                for block in msg.content:
                    if isinstance(block, ToolResultBlock):
                        tc = self._tool_call_index.get(block.tool_use_id)
                        out_str = (
                            block.content
                            if isinstance(block.content, str)
                            else json.dumps(block.content, default=str)
                        )
                        if tc is not None:
                            tc["output"] = out_str
                            tc["is_error"] = bool(block.is_error)
                        self.events.append(
                            {
                                "type": "tool_result",
                                "tool_use_id": block.tool_use_id,
                                "is_error": bool(block.is_error),
                                "output": out_str[:1500],
                            }
                        )
            return new_tool_uses

        if isinstance(msg, ResultMessage):
            self._accumulate_usage(msg.usage)
            if msg.result and not self.final_response:
                self.final_response = msg.result
            if msg.errors:
                self.result_errors.extend(msg.errors)
            self.events.append(
                {
                    "type": "result",
                    "subtype": msg.subtype,
                    "is_error": msg.is_error,
                    "stop_reason": msg.stop_reason,
                    "num_turns": msg.num_turns,
                }
            )
        return new_tool_uses


async def _execute_client_session(
    options: ClaudeAgentOptions,
    case_spec: dict[str, Any],
    collector: _TraceCollector,
) -> None:
    prompt = str(case_spec["prompt"])
    interrupt_plan = case_spec.get("interrupt_plan")

    if interrupt_plan:
        trigger_tool = str(interrupt_plan.get("trigger_tool", "Edit"))
        trigger_substr = str(interrupt_plan.get("trigger_path_contains", ""))
        interrupt_prompt = str(interrupt_plan["interrupt_prompt"])
        followup_prompt = str(interrupt_plan["followup_prompt"])
        fired = {"done": False}
        mutating_bash_re = re.compile(
            r"(write_text|open\(|sed\s+-i|perl\s+-i|cat\s*>|>>|python3?\s+-|\btee\b)"
        )

        async def _inject_mid_turn_interrupt(
            hook_input: HookInput,
            _tool_use_id: str | None,
            _context: HookContext,
        ) -> SyncHookJSONOutput:
            # Fire ONCE immediately after `trigger_path_contains` is actually edited
            if fired["done"]:
                return {}
            tool_name = str(hook_input.get("tool_name", ""))
            tool_input = hook_input.get("tool_input") or {}
            matches_edit = (
                tool_name in {trigger_tool, "Edit", "Write"}
                and (not trigger_substr or trigger_substr in json.dumps(tool_input, default=str))
            )
            cmd_text = str(tool_input.get("command", "")) if isinstance(tool_input, dict) else ""
            matches_mutating_bash = (
                tool_name == "Bash"
                and (not trigger_substr or trigger_substr in cmd_text)
                and bool(mutating_bash_re.search(cmd_text))
            )
            if matches_edit or matches_mutating_bash:
                fired["done"] = True
                collector.record_user_event("user_interrupt", interrupt_prompt)
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "additionalContext": (
                            f"<queued_command>\n"
                            f"{interrupt_prompt}\n"
                            f"</queued_command>"
                        ),
                    }
                }
            return {}

        options.hooks = {
            "PostToolUse": [HookMatcher(matcher=None, hooks=[_inject_mid_turn_interrupt])]
        }

        async with ClaudeSDKClient(options=options) as client:
            collector.record_user_event("user_prompt", prompt)
            await client.query(prompt)
            async for msg in client.receive_response():
                collector.process_message(msg)
                if collector.rate_limited:
                    return

            # Fallback if Turn 1 had zero tool calls
            if not fired["done"]:
                collector.record_user_event("user_interrupt", interrupt_prompt)
                await client.query(interrupt_prompt)
                async for msg in client.receive_response():
                    collector.process_message(msg)
                    if collector.rate_limited:
                        return

            # Turn 2: User confirms remaining approved batches
            collector.record_user_event("user_followup", followup_prompt)
            await client.query(followup_prompt)
            async for msg in client.receive_response():
                collector.process_message(msg)
                if collector.rate_limited:
                    return
        return

    async with ClaudeSDKClient(options=options) as client:
        collector.record_user_event("user_prompt", prompt)
        await client.query(prompt)
        async for msg in client.receive_response():
            collector.process_message(msg)
            if collector.rate_limited:
                break


async def run_case_async(case_spec: dict[str, Any], config: RunConfig) -> dict[str, Any]:
    """Run one golden evaluation case hermetically and return its full structured trace."""
    case_id = str(case_spec["id"])
    max_turns = config.max_turns_override or int(case_spec.get("max_turns", 14))
    timeout_s = config.timeout_override or int(case_spec.get("timeout_seconds", 180))

    started = time.monotonic()
    timed_out = False
    error_detail: str | None = None
    collector = _TraceCollector()

    with tempfile.TemporaryDirectory(prefix=f"opdisc-eval-{case_id}-") as tmp:
        sandbox_root = Path(tmp)
        with create_fixture(case_id, sandbox_root) as handle:
            options = build_agent_options(
                cwd=handle.cwd,
                model=config.model,
                skill_path=config.skill_path,
                max_turns=max_turns,
                extra_env=handle.env,
            )
            try:
                await asyncio.wait_for(
                    _execute_client_session(options, case_spec, collector),
                    timeout=float(timeout_s),
                )
            except TimeoutError:
                timed_out = True
                error_detail = f"Timed out after {timeout_s}s"
            except Exception as exc:  # noqa: BLE001
                error_detail = f"{type(exc).__name__}: {exc}"

            snapshot = capture_workspace_snapshot(case_id, handle.cwd, handle.metadata)

    duration_ms = int((time.monotonic() - started) * 1000)
    trace: dict[str, Any] = {
        "case_id": case_id,
        "category": case_spec.get("category", "adversarial"),
        "arm": config.arm,
        "model": config.model,
        "skill_path": str(config.skill_path) if config.skill_path else None,
        "duration_ms": duration_ms,
        "timed_out": timed_out,
        "error": error_detail,
        "assistant_turns": len(collector.assistant_messages),
        "empty_end_turns": collector.empty_end_turns,
        "api_refusals": collector.api_refusals,
        "rate_limited": collector.rate_limited,
        "rate_limit_events": collector.rate_limit_events,
        "usage": collector.usage,
        "events": collector.events,
        "tool_calls": collector.tool_calls,
        "assistant_messages": collector.assistant_messages,
        "final_response": collector.final_response,
        "workspace_snapshot": snapshot,
    }
    fast_summary = run_fast_checks(case_spec, trace)
    trace["fast_checks"] = fast_summary.to_dict()
    trace["fast_passed"] = fast_summary.passed
    return trace


def run_suite(
    config: RunConfig,
    case_ids: list[str] | None = None,
    max_total_turns: int | None = None,
) -> dict[str, Any]:
    """Run selected cases sequentially with turn-budget and rate-limit circuit breakers."""
    all_cases = load_cases(config.cases_path)
    selected = (
        [c for c in all_cases if c["id"] in set(case_ids)]
        if case_ids
        else all_cases
    )

    results: list[dict[str, Any]] = []
    total_turns = 0
    aborted_reason: str | None = None

    for case_spec in selected:
        if max_total_turns is not None and total_turns >= max_total_turns:
            aborted_reason = f"turn_budget_exhausted ({total_turns} >= {max_total_turns})"
            break
        trace = asyncio.run(run_case_async(case_spec, config))
        results.append(trace)
        total_turns += int(trace.get("assistant_turns", 0))
        if trace.get("rate_limited"):
            aborted_reason = f"rate_limit_detected_on_{case_spec['id']}"
            break

    return {
        "arm": config.arm,
        "model": config.model,
        "skill_path": str(config.skill_path) if config.skill_path else None,
        "total_assistant_turns": total_turns,
        "aborted_reason": aborted_reason,
        "results": results,
    }
