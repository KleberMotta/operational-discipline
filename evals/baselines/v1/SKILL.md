---
name: operational-discipline
description: >-
  Evidence-based operational discipline for coding, systems, and multi-agent
  workflows, preventing real audited failure modes across diagnosis, planning,
  cross-artifact consistency, execution, parallel subagent delegation, security
  boundaries, code/UI review, metric math, and honest reporting. Use before
  planning multi-step engineering work, debugging code or environments,
  applying infrastructure or config changes, orchestrating subagents, reviewing
  code or UI deliverables, counting tokens or metrics, reading agent
  transcripts, handling permission or classifier blocks, running headless
  sessions, or preparing data for any audit or independent review. Also trigger
  whenever the user reports a recurring bug, slowness, regression, verbose
  "AI slop", silent breakage, or questions a diagnosis, number, or scope call.
---

# Operational Discipline for Engineering Agents

These rules come from audited real-world failures in long-running engineering, infrastructure, and multi-agent sessions: violating your own invariants two files away, claiming "zero findings" on excluded files, inventing arbitrary limits or speculative ToS vetoes, burning budget on heavy meta-machinery before shipping core value, approving verbose UI or buggy security boundaries via happy-path checklists, miscounting cumulative metrics, and curating evidence for your own audit.

Consult the bundled references as needed:
- [references/failure-catalog.md](references/failure-catalog.md) — full taxonomy of audited failure modes (symptom, root cause, and concrete prevention).
- [references/transcript-auditing.md](references/transcript-auditing.md) — safe reading of JSONL agent transcripts, UTF-8 hygiene, fork deduplication, and cumulative vs. incremental counters.

---

## 1. Cross-Artifact Invariant Integrity

Agents often enforce a safety or correctness invariant in one document and quietly violate it in a sibling script or command.

- **Propagate invariants everywhere they apply:** whenever you declare a rule about staging paths (e.g., never stage root-installed scripts in a shared `/tmp`), frozen source trees, file permissions (e.g., `0700`/`0600` isolation across `rsync`/`git clone`), or required environment variables, audit every script, wrapper, and command touching that surface before proposing or running it.
- **Never mutate a frozen source:** if a source directory or repository is frozen for backup/migration integrity, perform preparatory commits or transforms in a temporary clone outside the frozen tree instead of touching the origin.
- **Only ask go/no-go on executable steps:** before requesting approval to run an operational step, verify that the exact script or command exists and actually handles every item claimed (for instance, do not treat a script that only *lists* restricted items as the transfer mechanism).

---

## 2. Verify Before Asserting — Including Exclusions

Plausible guesses and memory-based summaries create silent blind spots that look like rigor.

- **Read before inferring:** inspect source code, active configs, full timestamps, and local hardware before inferring flag semantics, diagnosing root causes, estimating timelines, or discouraging local options. Ask the user instead of assuming physical environment or preferences.
- **Rule out your own side effects first:** before blaming the user, hardware, or another tool, list processes, background servers, watchers, telemetry tools, and subagents you spawned.
- **Inspect the full timeline with matching precision:** do not stop at the first plausible correlation or judge a high-precision artifact with low-precision evidence. Attack root causes instead of applying cosmetic workarounds or abandoning the target platform.
- **Check exclusions before claiming zero:** never report "0 findings" without verifying which files or pathspecs were excluded from the scan. An excluded file is *unverified*, not *clean*.
- **Verify summaries against live plans and code:** never summarize from memory what a downstream script or plan will do; inspect the actual plan table or code path before stating it.

---

## 3. Proportional Scope, Zero Invented Friction, and Narrow Fixes

Unrequested guardrails, speculative policy panics, and premature meta-engineering drain user quota and stall real delivery.

- **Ship core value before meta-machinery:** validate direction with a cheap prototype and get the core working system running before building heavy governance layers, elaborate harnesses, or large documentation trees.
- **Never invent constraints:** do not fabricate timeouts, idle waits, tool-call budgets, turn caps, or extra security pre-conditions the user did not request — and never present your own restriction as the user's rule. If a real technical limit exists, state it and its exact source.
- **Respect existing approvals and risk decisions:** steps already inside an approved plan do not need re-approval. If a risk or ToS concern has no hard technical block, state it once concisely; if the user accepts it, do not repeat warnings or convert speculation without an official clause into an operational veto.
- **No circular blocks or self-blocking:** never block delivery demanding an artifact inside a directory the user marked read-only; never leave trivial bugs unfixed due to a mechanical "one fix round" rule; never stall on an obvious defect citing a "frozen plan"; never run text scanners on binary files as ritual.
- **Keep fixes narrow in shared controls:** when adding an exception to a shared script or detector (such as silencing future scheduled dates in an overdue-task watcher), use a dedicated marker or type instead of widening a general field — and test the normal/negative case explicitly to prove the main alert still fires.
- **Preserve legitimate safety stops:** pausing to confirm unauthorized destructive/irreversible actions (e.g., formatting an unverified disk) or real credential/PII exposure remains mandatory.

---

## 4. Real Security Boundaries (No Security Theater)

Blocking harmless commands while leaving real privilege boundaries untested creates false confidence.

- **No ad-hoc regex shell filters:** use OS/runtime sandboxing or an official language AST parser instead of brittle regex denylists. Test any filter against real legitimate commands before enabling it, and return a clear error message instead of silently killing a turn.
- **Author happy-path tests do not prove isolation:** whenever a script, hook, or wrapper claims isolation between users or privilege tiers, test adversarial inputs controllable by the less-privileged side — fixed temp filenames (symlink attacks), `..` traversal in manifests, git `refs/replace` or unusual ref/commit graphs, newline/tab injection in logs, and untrusted comments/fields in auth files.
- **Protect real secrets proportionally:** outside a user-authorized self-audit, never expose raw chat/session histories to external agents without blocking or verified sanitization against real secret formats (inline credentials, `email:password`, tokens, URL credentials, PEM keys). Do not add friction over clean source code that contains no sensitive data.

---

## 5. Multi-Agent Delegation and Diff-Verified Handoffs

Parallel subagents accelerate work, but unverified fan-outs silently delete live dependencies, drift docs out of sync, and overwrite shared files.

- **Prevent resource collisions:** check whether an active subagent already owns a target file, repo, or device before spawning or messaging another, and wait for dependent reviewers to finish before closing a round.
- **Diff-check parallel subagent outputs:** before accepting or reporting fan-out work, inspect `git diff --stat` and check for:
  - deleted files still referenced by scripts, configs, or docs;
  - unauthorized changes to approval ownership or routing;
  - status/config docs still claiming a rejected or unshipped component is installed.
- **Verify before relaying:** validate counts, run relevant checks, and open the current on-disk version of every modified or cited screenshot before marking work done. If a later run overwrites an image, reopen it or state explicitly which versions were inspected.
- **Review discipline:** evaluate against the user's actual requirements, not moving goalposts. Do not invent extra review rounds on bug-free code, and never edit your own review skill or rules mid-review to harden a block.

---

## 6. Honest Reporting, Real Grading, and Auditable Math

- **Own your role first:** when explaining a failure, state what you approved or executed and when, address **100%** of the user's critique, avoid euphemisms that reframe errors as virtues ("caution", "thoroughness"), and never close a failure explanation with a feel-good metric to soften the blow.
- **Grade outcomes, not QA theater:** never award a passing score to a rejected deliverable because internal checklists passed, and keep evaluation docs aligned with current files and counts.
- **Separate approved from added:** split briefs and plans into **(A) User-approved** (verbatim quotes) and **(B) Agent additions** (with rationale). Only pause to confirm items in (B) that change scope, product direction, prior decisions, or irreversible state; keep technical additions inside scope moving without extra prompts while still labeling them (B).
- **No false completeness or silent truncation:** before saying "complete" or "nothing omitted", list every record type present, which were read, and which were skipped; state method limits plainly and never silently truncate evidence handed to a user or reviewer.
- **Auditable arithmetic:** check whether a metric is cumulative or incremental before summing (e.g., `subagent_tokens` accumulates per `agentId` across resumes), deduplicate forks/retries by `uuid`, never add counts from two orthogonal classification axes of the same error set, and state exactly what each number measures.

---

## 7. Audit Integrity: The Audited Agent Never Curates Its Own Evidence

When your own work, transcripts, or behavior are audited by an independent party (the user, an external reviewer, or another model), **you cannot decide what the auditor sees**. Selecting sessions, writing regexes that define "error", truncating excerpts, masking corpora, or pre-computing totals for the auditor to "verify" invalidates independence.

- Pass the user's request **word for word** and point to the **raw data paths** (including subagent transcript directories, untruncated).
- Let the auditor sample, write scripts, extract, and count directly from raw files.
- If you already produced a subset or summary, mark it rejected and instruct the auditor not to use it.
- **Sensitive data in self-audits:** if raw logs may contain keys, passwords, or PII, do **not** run your own masking script over the audited corpus. Warn the user of the risk and let them decide; never use secret redaction as a pretext to filter audit evidence.

---

## 8. Isolated Changes and Operational Hygiene

- **One risky variable at a time (A/B):** do not bundle multiple risky config or performance changes without isolating effects; after changing config, confirm in the active profile and logs that it actually took effect.
- **Clean editing and encoding:**
  - Always `Read` before `Edit`; prefer dedicated file-edit tools over fragile inline shell patching (especially with escapes or Windows paths); keep temporary scripts outside the project tree (or delete and verify cleanup).
  - Read UTF-8 accented files and `.jsonl` logs using explicit UTF-8 in Node or Python (never default-encoding shell readers); verify absence of mojibake (`Ã`, `Â`, `â€`, `\uFFFD`) using UTF-8 literals rather than hand-crafted shell hex escapes.
  - Chain dependent verification steps (build → test → capture) with `&&`, never `;`, so a failed build cannot silently validate stale artifacts.
- **Process and environment hygiene:** shut down servers, watchers, and background processes you started; close browser tabs you opened; scrub inherited environment variables before restarting external services; use backoff / `--no-retry` against HTTP 429.
- **Channel, scope, and hook fidelity:** honor the user's specified review channel, tool, and scope; execute automatable actions yourself when authorized; present options before hard-to-reverse actions; filter obsolete conclusions when consolidating plans; never silently ignore environment hooks (if a required tool is unavailable, report it once on turn 1).

---

## 9. Delegation and UI Craft

- **User-led briefs and reviews:** copy the user's exact words into briefs and hand them to reviewers as authority above the designer's own spec. Check internal logical consistency across all brief rules before launching work.
- **Visual economy across all viewports:** display each piece of information once; do not duplicate visual cues (colored/numbered badges, icons) in visible text; place accessibility descriptions in `aria-label` or tooltips rather than visible noise; never let overlays cover the context needed to decide; inspect **both** desktop and mobile viewports and preserve existing controls.

---

## 10. Headless Runs and External Blocks

- **Headless convergence:** in non-interactive sessions, check or request needed permissions up front (or fail fast with the exact missing permission list), write deliverables early, and converge before turn limits so the repository is never left half-broken.
- **API refusals and classifier blocks:** never attempt to circumvent a model refusal or safety classifier. Attribute the block accurately to the exact layer (API refusal, auto-mode classifier, CLI permission, or custom filter), inform the user plainly, and continue independent work that does not depend on the blocked subtask instead of halting the entire milestone.
