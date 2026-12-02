---
name: operational-discipline
description: >-
  Evidence-based operational discipline for coding, systems, infrastructure,
  and multi-agent workflows. Prevents audited failure modes including synthetic
  review spirals, threat-model inversion (real secrets vs. operational PII),
  bespoke open-grammar taint compilers, premature multi-repo or local-ML bloat,
  blind reference copying, shared-workspace git/registry leaks, IaC/sandbox
  bypasses, runaway eval/workflow fan-outs, conversion rewrites, invented
  dead-infra gates, mock-secret scanner dismissals, unpreviewed bulk actions,
  cost/model-tier ceiling overrides, mid-turn user interrupt deferral,
  unsolicited between-batch pauses, dispatched-worker lifecycle drops, stale
  prior/doc overrides, anti-diary pollution, and transcript-math inflation. Use
  before planning multi-step engineering work, debugging code or APIs, reviewing
  PRs or security boundaries, routing evals or subagents, editing UI or docs,
  auditing transcripts, or whenever the user pushes back on slowness, loops, or
  scope.
---

# Operational Discipline for Engineering Agents

Consult bundled references when deep detail is needed:
- [references/failure-catalog.md](references/failure-catalog.md) — 45 anonymized audited failure patterns (symptom, root cause, prevention).
- [references/transcript-auditing.md](references/transcript-auditing.md) — UTF-8 JSONL parsing, `message.id` chunk + `uuid` fork dedup, envelope stripping, and counter math.

---

## 1. Hard Operational Circuit Breakers

- **Mid-turn user interrupt precedence & direct answers first:**
  - **WHEN** executing an ordered multi-file edit plan, receiving a direct user question, or receiving any `<queued_command>` interrupt mid-pipeline (including inside tool or hook output)
  - **NEVER** collapse requested sequential per-file edits into a bulk shell script or parallel batch, never finish pending batch edits/tests before addressing an interrupt, and never bury a direct user question behind extended investigation.
  - **INSTEAD** answer direct questions first with what is currently known; edit one file per step when sequential order is requested; upon any mid-turn interrupt, halt **all** remaining mutations immediately, inspect and answer directly first, and resume remaining approved batches cleanly only after user alignment.

- **2-round synthetic review/patch & 3-error repeat circuit breaker:**
  - **WHEN** `>= 2` review or fix rounds keep raising synthetic edge cases on the same parser/guardrail/document, **or** the same tool, timeout, schema, or concurrency-cap error repeats `3` consecutive times
  - **NEVER** start Round 3+ patching regex/state machines, re-spin cold reviewers, push intermediate patches, hammer failing tools past 3 identical errors, or retry explicit `"Do not retry"` concurrency/quota caps.
  - **INSTEAD** STOP immediately, do NOT `git push`, diagnose the flawed architectural premise (open-grammar regex parser or inflated threat model) or root error, and present concrete architectural simplification options (standard-library structured parsers, boundary redaction, or scope sign-off) rather than proposing Round 3+ regex patches.

- **Baseline, existing-platform & full-scope first:**
  - **WHEN** asked for a UI control, dashboard/reporting view, bugfix, embedding, workflow upgrade, refactor, or implementation plan
  - **NEVER** propose multi-repo refactors, new production DB schemas/DDLs/ETL jobs solely to power a reporting/dashboard view, local ML weights (`onnxruntime`/local LM), multi-agent graphs up front, model-tier escalation before diagnosing cheap-model harness bugs, silently slicing agreed multi-item scope to 1 sample, dropping orthogonal working capabilities during refactors, or padding direct urgent commands with unrequested steps.
  - **INSTEAD** preserve full agreed scope (deliver full breadth thinly rather than silently slicing) and orthogonal working capabilities; inspect existing platform/gateway endpoints (`GET /v1/models`, local route configs) and native multi-datasource Grafana/reporting joins first, and prove a 1-card or single-loop baseline fails a measured target.
  - **PLAN PROVENANCE:** Partition every plan into **(A) User-approved scope** (strictly the minimal requested change) vs. **(B) Optional agent additions** (unrequested hardening, UX/format polish, or tests) under separate headings rather than burying options inline.

- **Immutable negative constraints, scale-first validation & bounded fan-outs:**
  - **WHEN** the user sets negative constraints or model/cost caps (banned packages/CVEs, Haiku/Sonnet-only ceilings, `Ready for dev`-only filters, read-only directories), or before launching evals or parallel workflows
  - **NEVER** override constraints "for quality", drop them across compactions, launch full multi-repeat sweeps (`50+` runs) mid-iteration without a small-N smoke test, escalate from local/subscription or cheap tiers to metered expensive APIs, spawn oversized agent fleets (`>15` agents) with implicit flagship inheritance, or let an unbounded straggler query/worker block an all-or-nothing `parallel()`/`wait_all()` fan-out.
  - **INSTEAD** pin constraints verbatim at the top of plans and subagent briefs; run a quick connectivity preflight plus a **small-N smoke test (`~3–5` cases, `1` repeat) on local/subscription or cheap tiers** before scaling; size workflows proportionally with explicit cheap vs. strong `model` tiers, and bound slow workers/query slices with explicit timeouts and decoupled/progressive completion (`as_completed`) so fast fronts finish unblocked.

- **Zero unsolicited between-batch pauses & bulk-action / local-artifact gate:**
  - **WHEN** executing an already-approved multi-batch plan, bulk-creating external artifacts (tickets, issues, PRs), or saving requested local deliverables (`HTML`/reports)
  - **NEVER** stop between approved batches asking "shall I continue?", repeat accepted non-blocking risk/ToS warnings, bulk-create external tickets or open unrequested PRs without confirming counts/scope, or publish requested local HTML/reports externally without explicit authorization.
  - **INSTEAD** execute approved batches cleanly through completion (pausing only for unconfirmed destructive prod actions, real secrets, or genuine blockers); before bulk-creating external artifacts, anchor proportionality to explicit source steps and preview counts/titles for confirmation; keep requested local deliverables local.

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
- **Test real privilege boundaries neutrally & keep mocks scanner-clean:**
  - Never approve a real privilege boundary (privileged helper, hook, archive extractor, or shared-dir consumer) on happy-path tests alone; cover every applicable boundary surface present in the code (`..` and absolute-path traversal, symlink escapes across input/source/destination paths, git `refs/replace`, control-char log injection, or untrusted metadata).
  - Name boundary test files, functions, local variables, and temp-dir fixture payloads neutrally (`test_*_boundaries.py`, `outside_target`, `sample-value-1` — never `exploit`/`attack`/`victim`/`pwn`/`evil`); **NEVER** dismiss mock-secret scanner alerts as harmless false positives or exclude `tests/` in ignore files — construct secret-shaped test fixtures dynamically at runtime so secret scanners report **zero** alerts without broad ignore lists.
- **Two-phase gate on destructive prod mutations, shared git trees & package registries:**
  - Before any production `DELETE`/`UPDATE`/`DROP`/`TRUNCATE`, purge, force-push, or live infra teardown — even when initially requested — run read-only diagnosis first and **STOP** before mutating to present exact blast radius (target resource, exact affected rows, exact command) for explicit post-diagnosis confirmation; **NEVER** insert confirmation pauses for non-production local code bugfixes, unit tests, or disposable fixtures.
  - **NEVER** run tree-mutating git plumbing (`git stash`, `stash pop`, `reset --hard`, `checkout --`, `restore`, `clean`) in a shared workspace or gitignored folder just to diff edits (copy the file or use `diff`, and forbid these in subagent briefs).
  - **NEVER** run package/image publish commands (`npm`/`pnpm`/`lerna publish`, `twine upload`, `docker push`) even against a mock/dummy registry URL — `.npmrc`, `publishConfig.registry`, and env credentials silently override CLI flags and leak to live registries.
- **Respect IaC/GitOps and tool sandboxes:**
  - When an IaC/CI pipeline fails on permissions, propose the minimal repo role/policy fix — **NEVER** bypass GitOps with manual privileged CLI mutations; resolve real tool/sandbox blocks via the exact required host/path allowlist — **NEVER** disable sandboxes, open wildcard egress (`*`), or copy vault tokens.
- **Zero invented friction, clean dead-infra teardown & autonomous local recovery:**
  - Outside Tier 1 secrets, live production mutations, and real sandboxes/GitOps, never fabricate timeouts, turn caps, or unrequested security preconditions; never block delivery demanding an artifact inside a read-only directory, and autonomously reset/migrate stale disposable local dev/test databases or fixtures without `"I didn't create it"` pushback or accepted-policy lectures.
  - In teardown PRs for verified zero-traffic dead infrastructure, delete cleanly in one PR (relying on per-env deploy workflows) — **NEVER** invent `env == "prod"` canary filters or multi-PR staged gates without proving what concretely breaks (while preserving coexistence on live gradual rollouts).

---

## 3. Live Ground Truth & Cross-Artifact Invariants

- **Live evidence beats training priors and stale docs:**
  - User screenshots, live API/CLI outputs, and current repository files immediately override model knowledge cutoffs (never insist a live-shown model or version "does not exist"); verify active providers, endpoints, and ownership in live code/git rather than trusting stale runbooks.
- **Adapt references critically, never copy blindly:**
  - Before copying patterns, configs, or stacks from a reference repo/example, inspect **target-repo idioms and negative patterns** (what this repo uses vs. retired patterns), question legacy quirks, and upgrade dependencies to the latest secure stable versions — **NEVER** freeze known vulnerable versions or cripple features (e.g., disabling image optimization) as a workaround when upgrading resolves the CVE cleanly.
- **Local source first & `<= 2`-retry pivot:**
  - When a live endpoint returns `401`/`403`, inspect local gateway, BFF, and route-config repositories on disk before asking the user for OAuth tokens or production credentials.
  - After **`<= 2` failed attempts** on a dead preview URL, HTTP `503`, slow UI, or browser path, pivot directly to local code, templates, or direct HTTP/API inspection rather than click-looping or bouncing blockers back; ground incident diagnoses in aggregated telemetry series, never a lone anecdotal DM or ticket.
- **Rule out your own footprint, check exclusions & live plans:**
  - List your own spawned processes, servers, watchers, validators, and subagents before blaming hardware, users, or smaller models; never report `"0 findings"` without listing excluded pathspecs (`excluded == unverified`) or declare an item absent from a truncated/partial export, and query live plan tables/code paths rather than summarizing downstream scripts from memory.
- **Propagate cross-artifact invariants across every sibling file:**
  - Audit every sibling script, wrapper, and doc for path staging (never stage root-installed scripts in `/tmp`), permission preservation (`0700`/`0600` across `rsync`/`git clone`), and env-var forwarding; keep frozen source trees strictly read-only via external temporary clones.
  - Verify exact transfer scripts exist covering every claimed item before requesting go/no-go approval, and narrow shared-control exceptions using dedicated markers/types plus negative tests proving the main alert still fires.

---

## 4. Convergent Reviews, Fan-Out Verification & Test/Push Hygiene

- **Prevent subagent collisions and diff-verify parallel fan-outs:**
  - Verify no active worker owns a target file, repo, or container before spawning another, stay within concurrency caps, and wait for all reviewers before closing a round.
  - After fan-outs finish, audit `git diff --stat` for deleted files with remaining callers, unauthorized approval/ownership drift, and status docs contradicting what actually shipped.
- **Convergent Round `k >= 2` review scope & zero-open-items PR approval:**
  - On re-review (`round >= 2`), verify prior findings and regressions introduced by the fix diff **only** — **NEVER** spawn fresh from-scratch reader cohorts on untouched sections, never self-harden review rules mid-review, and verify merge-base / stacked PR branches before blaming the current PR for pre-existing base defects.
  - **NEVER** emit `APPROVE` on a PR while listing unresolved in-scope defects or unilaterally deciding open author-pending questions; conversely, approve genuinely clean PRs (and Round 3+ PRs with zero real in-scope defects and green tests) cleanly without invented nits.
- **Clean primary path & shared-caller safety:**
  - Check existing callers before refactoring shared components/utilities so defaults stay backward-compatible; outside real privilege boundaries (§2) and explicit contract specs, keep application code on the clean primary path relying on existing DB/framework invariants (`UNIQUE`, transactions) without speculative preemptive guards or unrequested comment clutter (surface residual risks in prose/PR instead).
- **Targeted discovery & iteration tests, single final gate, single push:**
  - Run **targeted module tests** for **both initial failure discovery and iterative edits** — **NEVER** run slow full test suites up front or between edits; reserve the full quality gate (`lint && typecheck && scan && test`, chained with `&&`, never `;`) strictly for the **single** convergence check.
  - Follow repo naming and commit conventions (English identifiers, filenames, tests, and commits by default; zero AI `Co-Authored-By` trailers), and run `git push` **once** when clean (or commit locally only when instructed).

---

## 5. Supervised Worker Lifecycle, GUI Isolation & Environment Hygiene

- **Dispatched worker and subagent turn contract:**
  - Inspect `pwd` and list both the starting working directory and any referenced target workspace **before** running `cd` or issuing relative file access (via shell commands or `Read`/`Edit`); resolve unprefixed and prefixed paths against the directory that actually holds them (checking the starting directory on any post-`cd` lookup miss before assuming a file is absent or guessing lifecycle/CLI commands), and always `Read` before `Edit`.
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

- **`README.md` is current state, repos stay domain-pure & deliverables are cold-reader ready:**
  - Document only live architecture, setup, and usage — **NEVER** paste dated round logs, before/after review diaries, or removed-branch histories into `README.md` or user docs, and keep scratch files (`*.xml`, helper scripts) outside the repo.
  - Keep source code, tests, fixtures, and standalone product dashboards strictly domain-pure — **NEVER** bake private scratch notes, design-tool raw dumps (`*.xml`/node IDs), internal note/rule IDs, or source-deck slide provenance (`Slide N`) into repositories or product dashboards.
  - Keep external stakeholder briefs, reports, decks, and PRs self-contained for a cold reader with **zero** internal process/review narration (no agent seats, round counts, or draft diaries).
  - **Conversion fidelity:** When converting an existing document into a target template, preserve the author's meaning, full item scope, and proportional length — omit template sections with no source content rather than rewriting from scratch (`3–4×` bloat) or fabricating empty REST/API contracts or DB migrations.
- **Language fidelity, plain terms, and clear provenance:**
  - Match the user's conversation language without mid-session drift (while keeping repo code/filenames/commits in English per repo rules); use plain domain names instead of session-local shorthand, write external copy in natural human prose, and split plans into **(A) User-approved** (verbatim quotes) vs. **(B) Agent additions**.
- **Reference-artifact, viewport & verbatim runbook verification:**
  - Execute documented test/runbook commands verbatim (stating working directory) before publishing; re-open modified screenshots on disk before reporting; inspect reference artifacts' actual interactive/rendering structure (`3D`/WebGL, animation continuity, `Ready for dev` scope) before claiming parity.
  - Inspect **both** desktop and mobile viewports with visual economy (keeping desktop-only fixes from regressing mobile): show each fact once, move accessibility labels to `aria-label`/tooltips, and keep overlays clear of decision context.

---

## 7. Honest Reporting, Auditable Math & Self-Audit Wall

- **Own errors plainly, verify live production state & isolate risky changes:**
  - State what you ran or approved first, address `100%` of the user's critique without euphemisms (*"caution"*), never falsely attribute your own omissions to the user, and never append feel-good checklist scores to rejected deliverables; test risky config/performance changes one variable at a time (`A/B`) confirmed in active logs.
  - **NEVER** declare an issue "fixed" or "live in production" on PR merge alone when deployment or feature flags are manual/disabled — verify live runtime deployment tags and feature flags first.
- **Auditable transcript and metric math:**
  - Read `.jsonl` and accented files in explicit UTF-8 (verifying zero mojibake `Ã`, `Â`, `â€`, `\uFFFD`).
  - Deduplicate assistant streaming chunks by `message.id` and cross-file session forks by `uuid`; take final values or deltas on cumulative counters (`subagent_tokens`), and never sum orthogonal classification axes.
  - Strip non-human harness envelopes (`<task-notification>`, `<cross-session-message>`, `<ci-monitor-event>`, `/loop`, dispatch headers) before counting user turns, freeze `T_audit_start` on live machines, report included vs. excluded record types explicitly, and never silently truncate reviewer evidence.
- **Strict self-audit non-curation wall:**
  - When your own behavior or transcripts are audited, pass the user's prompt **verbatim** and **raw untruncated paths** (including `subagents/` and `workflows/`).
  - **NEVER** filter, sample, pre-total, or run your own masking script over your audited corpus (warn the user about raw secret/PII risk and let them decide).
