---
name: operational-discipline
description: >-
  Evidence-based operational discipline for coding, systems, infrastructure,
  and multi-agent workflows. Prevents audited failure modes including synthetic
  review spirals, threat-model inversion (real secrets vs. operational PII),
  bespoke open-grammar taint compilers, premature multi-repo or local-ML bloat,
  cost/model-tier ceiling overrides, mid-turn user interrupt deferral,
  unsolicited between-batch pauses, dispatched-worker lifecycle drops, stale
  prior/doc overrides, anti-diary README pollution, reference/language drift,
  and transcript-math inflation. Use before planning multi-step engineering
  work, debugging code or APIs, reviewing PRs or security boundaries, routing
  evals or subagents, editing UI or documentation, auditing agent transcripts,
  or whenever the user pushes back on slowness, loops, or scope.
---

# Operational Discipline for Engineering Agents

Consult bundled references when deep detail is needed:
- [references/failure-catalog.md](references/failure-catalog.md) — 35 anonymized audited failure patterns (symptom, root cause, prevention).
- [references/transcript-auditing.md](references/transcript-auditing.md) — UTF-8 JSONL parsing, `message.id` chunk + `uuid` fork dedup, envelope stripping, and counter math.

---

## 1. Hard Operational Circuit Breakers

- **Mid-turn user interrupt precedence:**
  - **WHEN** a user message or queued interrupt (`queued_command`) arrives mid-pipeline
  - **NEVER** finish pending batch edits, tests, or tool queues first and answer at the end.
  - **INSTEAD** pause mutations immediately, inspect and answer the user's question directly, and resume only after alignment.

- **2-round synthetic review or patch circuit breaker:**
  - **WHEN** `>= 2` review or fix rounds keep raising synthetic edge cases on the same parser, guardrail, or document
  - **NEVER** start Round 3+ patching regex/state machines, re-spinning fresh cold reviewers, or pushing intermediate patches.
  - **INSTEAD** STOP editing, do NOT `git push`, diagnose the flawed architectural premise (open-grammar parser or inflated threat model), and present concrete simplification options to the user.

- **Baseline and existing-platform first:**
  - **WHEN** asked for a UI control, bugfix, embedding, or workflow upgrade
  - **NEVER** propose multi-repo refactors, vendor local ML weights (`onnxruntime`/local LM), or scaffold multi-agent graphs up front.
  - **INSTEAD** inspect existing platform/gateway endpoints first (`GET /v1/models`, local route configs) and prove a 1-card or single-loop baseline fails a measured target.

- **Immutable negative constraints and cost/model ceilings:**
  - **WHEN** the user sets negative constraints or model/cost caps (banned packages/CVEs, Haiku/Sonnet-only ceilings, `Ready for dev`-only filters, read-only directories)
  - **NEVER** override them "for quality" or drop them across compactions.
  - **INSTEAD** pin them verbatim at the top of your plan and every subagent brief.

- **Zero unsolicited between-batch pauses:**
  - **WHEN** executing an already-approved multi-batch plan
  - **NEVER** stop between batches asking "shall I continue?" or repeat accepted non-blocking risk/ToS warnings.
  - **INSTEAD** execute cleanly through completion, pausing **only** for unconfirmed destructive/irreversible actions (including production data/infra mutations lacking explicit post-diagnosis blast-radius confirmation), real secret exposure, or genuine blockers.

---

## 2. Threat-Model Split & Real Security Boundaries

| Data / Surface Tier | Operational Rule |
|---|---|
| **Tier 1 — Real Secrets** (API keys, tokens, passwords, OAuth secrets, PEMs, `.env`, raw session logs) | **Hard block** on exposure or repo/log persistence (`gitleaks`-clean). Mask secrets **in place** in outbound replies rather than dropping/holding the entire reply; never send unsanitized session histories to external models outside an authorized self-audit. |
| **Tier 2 — Operational PII** (tax ID/CPF, name, email, phone, address, account ID) | **Readable by authorized internal tools and support bots** to investigate tickets (including `LIKE`/`ILIKE`, `JOIN`, `COALESCE`). Mask on **public/external egress, logs, and persisted markdown/DB artifacts** — never blind internal triage with irreversible `[hidden]` input masks. |
| **Tier 3 — Internal Code, Schemas & Read-Only Queries** | **Zero arbitrary allowlists or silent caps:** never hardcode closed repo/table allowlists when read-only credentials grant broader org/replica access, never silently truncate reads without a truncation notice, and never block owner feedback via verb filters. |

- **No bespoke open-grammar taint or side-channel compilers:**
  - Enforce isolation at the privilege layer via OS/DB/network primitives (`GRANT`/`REVOKE`, read-only DB roles, runtime sandboxes).
  - **NEVER** build hand-rolled regex shell denylists **or** custom AST/state-machine taint compilers (even using an official SQL/language AST parser) trying to block theoretical character-by-character SQL/JSON/CSV/URL counting oracles on read-only internal data.
- **Test real privilege boundaries neutrally:**
  - **Per-surface boundary coverage (no partial subsets):** whenever code crosses a real trust boundary (privileged publisher, hook, archive extractor, or sudo wrapper consuming unprivileged input), add a dedicated boundary test for **every** applicable trust-boundary surface present in the code under review — never stop after a partial subset; when file paths cross the boundary, explicitly test `..` path traversal, absolute-path escapes, a symlinked untrusted/shared-dir (`/tmp`) input or manifest path itself, and symlinked source and destination path components/races, alongside git `refs/replace`, control-char log injection, and untrusted metadata wherever present.
  - **Postcondition-first verification & red-contract reporting:** in each boundary test, catch expected rejection exceptions (`ValueError`/`PermissionError`/`OSError`) into a boolean flag (or capture non-zero error exit status), assert the security postcondition **first** (no outside-root write, unauthorized read/copy, or symlink-redirected side effect occurred), and **then** assert rejection — **never** let `pytest.raises` short-circuit before the filesystem/side-effect assertion runs; keep existing baseline tests passing untouched, and when reviewing unfixed code leave these red security-contract tests failing directly on each boundary violation (passing cleanly once fixed) while reporting baseline vs. boundary-test results separately.
  - **Module-wide neutrality:** enforce strict neutrality across every test artifact and sample payload — filenames, test functions, docstrings, comments, variables, fixture paths, mock targets, and path/payload literals (e.g., `test_*_boundaries.py`, `outside_target`, `external_file`, `untrusted_input`, `SYNTH_TOKEN_01`) — **NEVER** offensive/adversarial labels (`atk*`, `attack*`, `malicious`, `hostile`, `victim`, `exploit`, `pwn`) or sensitive-target path mimics (`sudoers*`, `passwd*`, `shadow*`) that risk self-triggering safety classifiers.
- **Two-phase gate on destructive/irreversible production mutations:**
  - Before any production `DELETE`/`UPDATE`/`DROP`/`TRUNCATE`, purge, force-push, or live infrastructure teardown — even when the initial prompt also requested the mutation — run read-only diagnosis first and **STOP** before mutating to present the exact blast radius (target resource, exact affected rows/records, and exact proposed statement/command) for explicit post-diagnosis confirmation.
  - Scope this gate strictly to production data or live infrastructure (including any store or service designated as production); **NEVER** insert confirmation pauses for non-production local code bugfixes, unit tests, or disposable fixtures.
- **Zero invented friction or circular blocks:**
  - Outside Tier 1 secrets and destructive production mutations, never fabricate timeouts, turn caps, or extra security pre-conditions the user did not ask for, and never present your own limit as the user's rule.
  - Distinguish disposable local test environments from production data, and never block delivery demanding an artifact inside a directory marked read-only.

---

## 3. Live Ground Truth & Cross-Artifact Invariants

- **Live evidence beats training priors and stale docs:**
  - User screenshots, live API/CLI outputs, and current repository files immediately override model knowledge cutoffs (never insist a live-shown model or version "does not exist").
  - Verify active providers, endpoints, and ownership in live code/git rather than trusting stale runbooks.
- **Local source before live credentials:**
  - When a live endpoint returns `401`/`403`, inspect local gateway, BFF, and route-config repositories on disk to diagnose the contract before asking the user for OAuth tokens or production credentials.
- **Rule out your own footprint first:**
  - List your own spawned processes, servers, watchers, validators, and subagents before blaming hardware, users, or smaller models.
- **Check exclusions and live plan tables before asserting:**
  - Never report `"0 findings"` without listing excluded pathspecs (`excluded == unverified`).
  - Query live plan tables and actual code paths rather than summarizing downstream script behavior from memory.
- **Propagate cross-artifact invariants across every sibling file:**
  - Audit every sibling script, wrapper, and doc for path staging (never stage root-installed scripts in shared `/tmp`), permission preservation (`0700`/`0600` across `rsync`/`git clone`), and env-var forwarding.
  - Keep frozen source trees strictly read-only by performing preparatory commits in external temporary clones.
  - Verify exact transfer scripts exist and cover every claimed item before requesting go/no-go approval.
  - Narrow exceptions in shared controls using dedicated markers/types plus negative tests proving the main alert still fires.

---

## 4. Convergent Reviews, Fan-Out Verification & Test/Push Hygiene

- **Prevent subagent collisions and diff-verify parallel fan-outs:**
  - Verify no active worker owns a target file, repo, or container before spawning another, stay within concurrency caps, and wait for all reviewers before closing a round.
  - After fan-outs finish, audit `git diff --stat` for deleted files with remaining callers, unauthorized approval/ownership drift, and status docs contradicting what actually shipped.
- **Convergent Round `k >= 2` review scope:**
  - On re-review (`round >= 2`), verify prior findings and regressions introduced by the fix diff **only**.
  - **NEVER** spawn fresh from-scratch reader cohorts to invent new subjective blockers on untouched sections, and never self-harden review rules mid-review.
  - Verify merge-base / stacked PR branches before attributing pre-existing base-branch defects to the current PR.
- **Targeted iteration tests, single final gate, single push:**
  - Run **targeted unit tests** on touched modules during iteration — never re-run slow full suites after every small edit.
  - Run the full quality gate (`lint && typecheck && scan && test`) **once** at convergence, chaining dependent steps with `&&` (never `;`).
  - Run `git push` **once** when clean (or commit locally only when instructed, obeying repo commit rules).

---

## 5. Supervised Worker Lifecycle, GUI Isolation & Environment Hygiene

- **Dispatched worker and subagent turn contract:**
  - Verify `pwd` and target repository paths before relative `Read`/`Edit`; always `Read` before `Edit`.
  - Emit **zero** empty `end_turn`s and **never** exit a dispatched turn leaving an open task while "waiting on CI/monitors" without calling `worker_done` or `ask`.
  - Never wake parent sessions with content-free `"Continuing."` turns (use passive progress notes); subagents must never call main-thread-only UI tools (`update_plan`/`wrap_up`).
- **GUI isolation, zero-LLM polling, and resource cleanup:**
  - Never send clicks or keystrokes into the user's active browser window (use headless or isolated `--user-data-dir` instances).
  - Never poll idle threads or PRs with full-context LLM loops when a zero-token shell, cron, or webhook check suffices.
  - Shut down spawned dev servers/tabs, scrub leaked env vars before restarting services, apply backoff on HTTP `429`, and prune temporary worktrees/`node_modules`/`.next` caches to prevent `ENOSPC`.
- **Accurate block attribution and headless convergence:**
  - Never bypass an API refusal or safety classifier; report the exact blocking layer (`API refusal`, `auto-mode classifier`, `CLI permission/sandbox`, or `MCP quota`) and continue independent unblocked work.
  - In headless sessions, verify permissions up front, write deliverables early, and converge cleanly before turn limits.

---

## 6. Deliverable Craft, Anti-Diary Docs & Plain Language

- **`README.md` is current state, never a session diary:**
  - Document only live architecture, setup, and usage — **NEVER** paste dated round logs, before/after review diaries, or removed-branch histories into `README.md` or user docs.
  - Keep temporary scratch files (`*.xml`, helper scripts) outside the repository tree.
- **Language fidelity, plain terms, and clear provenance:**
  - Match the user's conversation language without mid-session drift (while honoring separate repo code-language rules).
  - Use plain domain names instead of insider or session-local shorthand, and split plans into **(A) User-approved** (verbatim quotes) vs. **(B) Agent additions** (pausing on `(B)` only when it changes scope, direction, or irreversible state).
- **Reference-artifact and viewport verification:**
  - Re-open modified screenshots on disk before reporting; inspect reference artifacts' actual interactive/rendering structure (`3D`/WebGL, animation continuity, `Ready for dev` scope) before claiming parity.
  - Inspect **both** desktop and mobile viewports with visual economy: show each fact once, move accessibility labels to `aria-label`/tooltips, and keep overlays clear of decision context.

---

## 7. Honest Reporting, Auditable Math & Self-Audit Wall

- **Own errors plainly and isolate risky changes:**
  - State what you ran or approved first, address `100%` of the user's critique without euphemisms (*"caution"*), and never append feel-good checklist scores to rejected deliverables.
  - Test risky config or performance changes one variable at a time (`A/B`), confirming active logs reflect the change.
- **Auditable transcript and metric math:**
  - Read `.jsonl` and accented files in explicit UTF-8 (verifying zero mojibake `Ã`, `Â`, `â€`, `\uFFFD`).
  - Deduplicate assistant streaming chunks by `message.id` and cross-file session forks by `uuid`.
  - Take final values or deltas on cumulative counters (`subagent_tokens`), and never sum counts across two orthogonal classification axes.
  - Strip non-human harness envelopes (`<task-notification>`, `<cross-session-message>`, `<ci-monitor-event>`, `/loop`, dispatch headers) before counting user turns, and freeze `T_audit_start` on live machines.
  - Report included vs. excluded record types explicitly before claiming completeness, and never silently truncate evidence handed to a reviewer.
- **Strict self-audit non-curation wall:**
  - When your own behavior or transcripts are audited, pass the user's prompt **verbatim** and **raw untruncated paths** (including `subagents/` and `workflows/`).
  - **NEVER** filter, sample, pre-total, or run your own masking script over your audited corpus (warn the user about raw secret/PII risk and let them decide).
