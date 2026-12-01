# Auditing Agent JSONL Transcripts Safely

> **Critical boundary:** Use this reference **only** when inspecting transcripts for tasks that are **not** an audit of your own agent behavior. In any self-audit, the **independent auditor** selects, reads, filters, and counts the raw transcripts (`SKILL.md`, Section 7).

---

## 1. Layout, Live-Machine Cutoff (`T_audit_start`), and Explicit UTF-8 Reading

- **Typical layout (Claude Code and similar harnesses):**
  - Session transcripts live as `<session-id>.jsonl` under the harness's project transcript directory (`~/.claude/projects/<project-key>/`).
  - Subagent and workflow transcripts live recursively under `<session-id>/subagents/` and `<session-id>/subagents/workflows/`. Omitting these subdirectories silently drops subagent tool calls, tokens, and errors.
- **Freeze `T_audit_start` on live machines:** active background workflows can append new `.jsonl` files mid-scan, causing counts to drift between queries. Capture a single UTC cutoff timestamp `T_audit_start` at scan start and filter every record with `timestamp <= T_audit_start` (reporting the exact `[T_start, T_audit_start]` window alongside totals).
- **Explicit UTF-8 reading:** always read `.jsonl` and accented text files with explicit UTF-8 in Python (`open(p, encoding="utf-8")`) or Node (`fs.readFileSync(p, "utf8")`). Never rely on default-encoding shell readers that corrupt multibyte text into mojibake.
- **Mojibake sanity check:** after writing non-ASCII text derived from logs or transcripts, scan using UTF-8 literals for `Ã`, `Â`, `â€`, and `\uFFFD` rather than hand-crafted shell hex escapes.

---

## 2. Streaming-Chunk (`message.id`) and Cross-File Fork (`uuid`) Deduplication

A single assistant API response is frequently emitted across **2–3+ sequential JSONL lines** (thinking chunk, text chunk, tool-use chunk) that share the same `message.id` while carrying **distinct** `uuid` values. Deduplicating only by `uuid` inflates assistant turn counts by **~2×**.

- **Assistant turn & token deduplication (`message.id`):**
  - Group assistant records by `message.id` (falling back to `(sessionId, uuid)` only when `message.id` is absent).
  - Because later chunks for the same `message.id` carry the updated final `usage` and `stop_reason`, keep the **maximum** token counter per field (or the final chunk) for each unique `message.id`, and merge content blocks without double-counting the turn.
- **Cross-file fork / branch deduplication (`(sessionId, uuid)` and `uuid`):**
  - Forked sessions (`/fork`, `btw`, or resumed branches) copy parent history lines with identical `uuid` values into multiple `.jsonl` files.
  - Deduplicate non-assistant records (`user`, `system`, `queue-operation`, `attachment`) across files by `uuid` (and track `(sessionId, uuid)` for per-session breakdowns). Always report both **raw JSONL lines** and **unique deduplicated records**.
- **Strict model attribution for error/interrupt rates:** when attributing interrupts, refusals, or errors to a specific model, trace the immediately preceding deduplicated assistant turn's `message.model` rather than assuming every turn in a mixed-model session belongs to the primary model.

---

## 3. Capturing Human User Messages and Stripping Harness Envelopes

Filtering only `type === "user"` and `type === "assistant"` silently drops mid-turn user messages (`queued_command` / `queue-operation`), where urgent corrections occur. Conversely, counting every `queue-operation:enqueue` or `queued_command` blindly inflates human turns with automated harness mail.

1. Inspect **all** record types present in the corpus and report included vs. excluded types explicitly.
2. Collect candidate user inputs from:
   - `type === "user"` records that are **not** `tool_result`-only payloads (and exclude subagent files where `user` records hold orchestrator prompts rather than direct human input);
   - `type === "queue-operation"` with `operation === "enqueue"`;
   - `type === "attachment"` with `attachment.type === "queued_command"`.
3. **Strip non-human harness envelopes** before counting human prompts or mid-turn interrupts:
   - `<task-notification>`
   - `<agent-message>`
   - `<cross-session-message>`
   - `<ci-monitor-event>`
   - Scheduled `/loop` triggers and automated worker dispatch headers (e.g., `You are working inside ... Your task ID is:`).
4. Deduplicate overlapping `user` + `queue-operation` + `queued_command` representations of the same human utterance by `uuid` and normalized text.

---

## 4. Cumulative Counters, Token Details, and Orthogonal Axes

- **Cumulative counters (`subagent_tokens`):** fields such as `subagent_tokens` accumulate per `agentId` across resumes. Never sum successive snapshots for the same `agentId`; take the **final** (maximum) cumulative value per `agentId`, or explicitly compute deltas between consecutive checkpoints.
- **Separate `thinking_tokens` inside `output_tokens_details`:** inspect `usage.output_tokens_details.thinking_tokens` (and `cache_creation_input_tokens` / `cache_read_input_tokens`) separately from visible output tokens so extended-thinking overhead is never conflated with visible prose or ignored during refusal/cost audits.
- **Orthogonal classification axes:** if every failure is tagged with both a *Category* and a *Root Cause*, never add the two totals together. Report each axis separately or compute the deduplicated set union.
- **Usage vs. billing:** transcript `usage` fields measure token activity inside recorded files and do not equate directly to subscription billing or invoice totals. State explicitly what sits outside the transcript (such as shell-invoked one-shot CLIs).

---

## 5. System Events, Refusals, Classifiers, and Hooks

Separate external harness, classifier, and transport layers cleanly from voluntary model behavior:

- **API hard refusals & classifier attribution:** inspect `stop_reason === "refusal"`, `stop_details.category` (e.g., `cyber`, `safety`), `serverClassifierRequest` metadata, and `system` (`subtype: "informational"`) safeguard stop records.
- **Empty `end_turn` anomalies:** flag assistant messages whose final chunk has `stop_reason === "end_turn"` with zero visible `text` and zero `tool_use` blocks.
- **API transport/rate errors:** `system` (`subtype: "api_error"`) and `rate_limit_event` records (deduplicated by `(sessionId, uuid)`).
- **Hook events:** `attachment` records of types `hook_success`, `hook_non_blocking_error`, `hook_cancelled` (e.g., 30s hook timeouts), and `hook_additional_context`.
- **Non-interactive CLI permission/sandbox blocks:** record these as environment/permission constraints rather than voluntary model refusals.
