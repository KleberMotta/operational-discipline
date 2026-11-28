# Auditing Agent JSONL Transcripts Safely

> **Critical boundary:** Use this reference **only** when inspecting transcripts for tasks that are **not** an audit of your own agent behavior. In any self-audit, the **independent auditor** selects, reads, filters, and counts the raw transcripts (`SKILL.md`, Section 7).

---

## 1. Layout and Safe UTF-8 Reading

- **Typical layout (Claude Code and similar harnesses):**
  - Session transcripts live as `<session-id>.jsonl` under the harness's project transcript directory.
  - Subagent transcripts live under `<session-id>/subagents/` and `<session-id>/subagents/workflows/`. Omitting these subdirectories silently drops subagent tool calls, tokens, and errors.
- **Explicit UTF-8 reading:** always read `.jsonl` and accented text files with explicit UTF-8 in Node (`fs.readFileSync(p, 'utf8')`) or Python (`open(p, encoding='utf-8')`). Avoid default-encoding shell commands (such as PowerShell `Get-Content` without `-Encoding utf8`) that corrupt multibyte characters into mojibake.
- **Mojibake sanity check:** after writing non-ASCII text derived from logs or transcripts, scan with UTF-8 literals in Node or Python for `Ã`, `Â`, `â€`, and `\uFFFD` instead of crafting manual hex escapes in shell grep.

---

## 2. Capturing All User Messages (Avoiding False Completeness)

Filtering only `type === "user"` and `type === "assistant"` silently drops user messages sent mid-turn (queued commands/interrupts), which are often where critical user corrections occur.

Check **all** record types in the file first, and look for user input across:

1. `type === "user"` without `tool_result`;
2. `type === "queue-operation"` with `operation === "enqueue"`;
3. `type === "attachment"` with `attachment.type === "queued_command"` (excluding internal harness/agent notifications such as `<task-notification>` or `<agent-message>`).

Because the same user message can appear in more than one record type, deduplicate by `uuid` and normalized content, and always report the exact record types included and excluded.

---

## 3. Subagents, Cumulative Counters, and Fork Deduplication

- **Subagent `user` records:** inside subagent `.jsonl` files, `user` entries represent the prompt sent by the orchestrator, not direct human messages. Keep them distinct when counting user turns.
- **Cumulative token counters:** fields such as `subagent_tokens` are **cumulative per `agentId`** across resumes. Never sum successive readings for the same `agentId` (doing so inflates totals by 2× or more). Take the final cumulative value per `agentId`, or explicitly compute deltas between consecutive checkpoints.
- **Forked/branched sessions (`fork` / `btw`):** forks copy parent history with identical `uuid` values. Always deduplicate across files by `uuid` (and report both raw lines and unique turns/events) before quoting counts.
- **Orthogonal classification axes:** if every error is tagged with both a *Category* (what went wrong) and a *Root Cause* (why it went wrong), never add counts across the two axes. Report each axis separately or compute the deduplicated set union.
- **Usage vs. billing:** transcript `usage` fields measure model/token activity and do not equate directly to subscription billing or invoice totals. State explicitly what was measured and what sits outside the transcript (e.g., shell-invoked `claude -p` calls).

---

## 4. System Events, Refusals, and Hooks

Keep external harness/API layers strictly separated from model errors when analyzing transcripts:

- **API hard refusals:** `stop_reason === "refusal"` or `system` (`subtype: "informational"`) safeguard stop records.
- **API transport/rate errors:** `system` (`subtype: "api_error"`).
- **Hook events:** `attachment` records of types `hook_success`, `hook_non_blocking_error`, `hook_cancelled`, and `hook_additional_context`.
- **Non-interactive CLI permission/sandbox blocks:** record these as environment/permission constraints rather than voluntary model refusals.
