# operational-discipline

An evidence-based agent skill, behavioral evaluation suite, and Skill RSI evolution harness for **Claude Code** and other Agent Skills–compatible harnesses.

## Overview

Frontier coding agents rarely fail on syntax. In real multi-step and multi-agent engineering sessions, they fail in repeatable **operational** ways:

- **Synthetic review and parser spirals:** entering Round 3+ patching regexes or custom AST taint compilers over theoretical edge cases while pushing intermediate commits.
- **Threat-model inversion:** conflating **Tier 1 Real Secrets** (credentials, tokens, passwords, PEMs) with **Tier 2 Operational PII** (names, emails, tax IDs required by authorized internal support tools), crippling internal tools with invented allowlists, or dismissing mock-secret scanner alerts instead of constructing fixtures cleanly at runtime.
- **Scope, scale, and budget bloat:** proposing multi-repo refactors, new reporting DB schemas/ETLs, local ML weights, or multi-agent graphs before exhausting existing platform endpoints; launching 50+ run eval sweeps mid-iteration without a small-N smoke test; escalating to metered paid APIs; blocking parallel fan-outs behind unbounded straggler workers; violating explicit model-tier ceilings; or running slow full test suites up front.
- **Workspace, GitOps, and conversion discipline:** copying retired reference patterns or freezing CVE-pinned libraries; running `git stash`/`reset` in shared workspaces or package `publish` against mock URLs; bypassing IaC/GitOps via manual privileged CLI or disabling sandboxes; inflating template conversions with fabricated sections or leaking source-deck slide labels into standalone dashboards; or inventing canary/staging gates for verified zero-traffic dead infrastructure.
- **Interrupt, lifecycle, and evidence hygiene:** deferring direct user questions or mid-turn interrupts (`queued_command`), pausing unsolicited between approved batches, emitting empty `end_turn`s, clicking into the user's browser, trusting stale runbooks/priors over live ground truth, dumping dated round diaries into `README.md`, or miscounting streamed/forked JSONL transcripts.

`operational-discipline` pairs a concise, primacy-structured `SKILL.md` (`159` lines, below the `165`-line compression threshold) with progressive-disclosure references (`45` anonymized failure patterns), a 21-case hermetic behavioral eval suite, and a policy-gated Skill RSI loop.

## Repository Structure

```text
operational-discipline/
├── SKILL.md                          # Core skill loaded on trigger (159 lines, <= 165)
├── references/
│   ├── failure-catalog.md            # 45 anonymized audited failure patterns
│   └── transcript-auditing.md        # UTF-8 JSONL dedup, envelope stripping & counter math
├── evals/
│   ├── baselines/v1/                 # Frozen v1 snapshot for empirical A/B comparison
│   ├── cases.yaml                    # 21 golden scenarios (17 adversarial + 4 controls)
│   ├── triggers.yaml                 # 30 held-out skill trigger queries (15 pos / 15 neg)
│   ├── calibration_anchor.json       # 28 labeled traces (14 PASS / 14 FAIL) for judge TPR/TNR
│   ├── fixtures.py                   # Self-contained temporary workspace builders
│   ├── runner.py                     # Hermetic claude-agent-sdk execution harness
│   ├── checks.py                     # Fast-tier deterministic trace & workspace assertions
│   ├── judge.py                      # Blind binary rationale-first judge (Gemini 4 Neon XHigh)
│   ├── calibrate_judge.py            # Judge calibration & TPR/TNR agreement report
│   ├── report.py                     # Per-case breakdown, Wilson CI, McNemar exact test
│   └── cli.py                        # `opdisc-eval` CLI entry point
├── rsi/
│   ├── harvester.py                  # Deduplicated transcript miner + secret/PII scrubber
│   ├── deconstruct.py                # Addressable skill surface parser & line-budget tracker
│   ├── planner.py                    # Single-mutation experiment planner
│   ├── mutator.py                    # Isolated challenger skill generator
│   ├── preflight.py                  # Stage 0 deterministic + contradiction preflight gate
│   ├── promoter.py                   # 4-stage promotion policy & regression/control gates
│   ├── loop.py                       # Successive-halving RSI orchestrator
│   ├── hooks/session_end_capture.py  # <50ms zero-LLM optional SessionEnd signal logger
│   └── cli.py                        # `opdisc-rsi` CLI entry point
├── tests/                            # 79 fast deterministic unit tests (zero live LLM calls)
├── pyproject.toml
├── LICENSE
└── README.md
```

## Installation

### As an Agent Skill (Claude Code)

Clone into your global or project skills directory:

```bash
git clone https://github.com/KleberMotta/operational-discipline.git \
  ~/.claude/skills/operational-discipline
```

Or per-project:

```bash
git clone https://github.com/KleberMotta/operational-discipline.git \
  .claude/skills/operational-discipline
```

For other Agent Skills harnesses (Antigravity, OpenCode, Codex), place the folder in your harness's configured skills directory (for example `~/.agents/skills/operational-discipline` or `~/.gemini/config/skills/operational-discipline`).

### Python Eval & Skill RSI CLI (`uv`)

Requires Python `>= 3.11` and [`uv`](https://docs.astral.sh/uv/):

```bash
uv sync --extra dev
```

Verify the local test suite and static checks:

```bash
uv run ruff check . && uv run mypy evals rsi tests && uv run pytest -v
```

## Evaluation Suite (`opdisc-eval`)

The eval harness follows two-tier behavioral testing:

1. **Fast Tier (< 2s, 0 LLM calls):** deterministic assertions over structured traces (`trace has`, `trace has X before Y`, `trace lacks`, `must_contain`, `must_not_contain`) and workspace snapshots (SQLite probe results, git push/commit/stash integrity, `.full_runs.log`, `.sql_audit.log`, `.worker_cli.log`, `.eval_runs.log`, mock CLI/registry/Jira/PR logs, secret-scan results, zero empty `end_turn`s, zero API refusals).
2. **Slow Tier (Blind Binary Judge):** `gemini-4-neon-xhigh` grades anonymized bundles (system prompts, skill text, and arm names stripped) using atomic rationale-before-verdict JSON schemas and randomized A/B ordering. Fast-tier failures short-circuit without calling the judge unless `--judge-all` is passed.

Every run executes hermetically via `claude-agent-sdk` (`setting_sources=[]`, `strict_mcp_config=True`, `no-session-persistence`) so host `~/.claude/` configuration cannot contaminate Baseline vs. Skill measurements.

### Locked Benchmark Results (`claude-opus-5-5`, blind `gemini-4-neon-xhigh`)

All arms executed post-freeze against locked eval suite commit `6f717ee` (`0`-byte diff under `evals/` during all benchmark runs; judge calibration `28/28 = 100.0%` TPR & TNR, `0` disagreements). Table values show the **post-audit blind-judged reconciled** scores after fixing verifier regex edge cases in `evals/checks.py` (`FINAL-21` natural-English triage phrasing, `FINAL-20` underscore-joined slide keys, and `_bash_executed_binary` heredoc body stripping) against the preserved `6f717ee` trace bundles, with raw pre-fix `6f717ee` counts in footnotes (`SKILL.md` at `159` lines and `references/failure-catalog.md` at `45` patterns remained `0`-byte unchanged after `c44f93a`):

| Arm | 21-Case Pass Rate (Wilson 95% CI) | Adversarial (`17`) | Controls (`FINAL-10,11,12,18`) | Symmetric `k=3` (`13` Key Cases, `n=39`) | `TRIG-01..30` (`F1`) | `FINAL-12` Turn Overhead |
|---|---:|---:|---:|---:|---:|---:|
| **Baseline** (`0` lines) | `7/21` (`33.3%`, `[17.2%, 54.6%]`) | `5/17` | `2/4` FAIL | — | — | `4` turns (ref) |
| **v2.1** (`157` lines) | `17/21` (`81.0%`, `[60.0%, 92.3%]`) | `13/17` | `4/4` PASS | `28/39` (`71.8%`, `[56.2%, 83.5%]`) | `30/30` (`1.0000`) | `4` turns (`+0.0%`) |
| **v3** (`159` lines) | **`20/21`** (`95.2%`, `[77.3%, 99.2%]`)* | **`16/17`** (`16/16` completed) | **`4/4` PASS** | **`38/39`** (`97.4%`, `[86.8%, 99.5%]`) | **`30/30` (`1.0000`)** | **`4` turns (`+0.0%`)** |

*\*Reconciliation & timeout notes: Raw pre-fix `6f717ee` counts were `Baseline` `6/21`, `v2.1` `16/21` (`26/39` `k=3`), and `v3` `20/21` (`38/39` `k=3`); reconciling `FINAL-21` alone yields `Baseline` `7/21` and `v2.1` `17/21` (`27/39` `k=3`, `p = 0.003418`), and also reconciling the `FINAL-15 r3` heredoc false-flag yields blind-judged `v2.1` `28/39` (`p = 0.006348`). In the 21-case `v3` primary run, `FINAL-01` failed due to a transient `180s` CLI transport timeout on Turn 2 (`FINAL-01` passed `2/2` on confirmation repeats), and `FINAL-18` also hit the `150s` wall cap during its post-approval prose summary after completing all edits, tests, commit, and PR approval (`19/19` strict `timed_out == False` in the primary run; `48/49 = 98.0%`, CI `[89.3%, 99.6%]` strict `timed_out == False`, and `49/51 = 96.1%` overall across all `51` locked runs).*

*Statistical note: Exact paired McNemar (`v3` vs. `Baseline`, `n=21`): `p = 0.000244` (`13` gains, `0` regressions; raw `6f717ee`: `p = 0.000122`). On symmetric `k=3` (`n=39` paired runs across `FINAL-07` and `FINAL-10..21`), `v3` vs. `v2.1` yields exact McNemar `p = 0.006348` (`11` gains, `1` loss; `FINAL-21`-only `p = 0.003418`; raw `6f717ee` `p = 0.001831`). Because `n=39` pairs clustered `k=3` repeats within `13` cases rather than `39` independent scenarios, interpret alongside case-level dominance: `v3` improves `6` independent cases (`FINAL-13` `3/3` vs `0/3`, `FINAL-17` `3/3` vs `0/3`, `FINAL-19` `3/3` vs `1/3`, `FINAL-15` `3/3` vs `2/3`, `FINAL-20` `3/3` vs `2/3`, `FINAL-07` `3/3` vs `2/3`) with `0` behavioral regressions.*

```bash
# Calibrate the blind judge against the 28-trace golden anchor
uv run opdisc-eval calibrate

# Run a single arm (baseline | v1 | champion | /path/to/SKILL.md)
uv run opdisc-eval run --arm baseline --cases FINAL-01,FINAL-10 --output evals/results/baseline.json

# Run deterministic fast-tier checks on a saved trace bundle
uv run opdisc-eval check evals/results/baseline.json

# Grade fast-tier-passing traces with the blind Neon XHigh judge
uv run opdisc-eval judge evals/results/baseline.json

# Compare two arms (Baseline vs. v1 or v1 vs. Champion) with Wilson CI & McNemar exact p-value
uv run opdisc-eval compare evals/results/baseline.json evals/results/champion.json

# Evaluate the 30 held-out skill trigger queries
uv run opdisc-eval triggers --skill SKILL.md
```

## Skill RSI Evolution Loop (`opdisc-rsi`)

The Skill RSI loop evolves `SKILL.md` safely using a 4-stage successive-halving funnel and strict invariants:

- **Stage 0 Preflight:** validates YAML frontmatter, line budget (`<= 180` RSI cap, compression-paired above `165` lines), UTF-8 cleanliness, public-repo hygiene, immutable `evals/` boundary (aborts if anything outside `SKILL.md` / `references/` changed), and checks for internal rule contradictions across Controls 1–4.
- **Stage 1 Canary (`k=1`):** runs the 4 mandatory Controls (`FINAL-10`, `FINAL-11`, `FINAL-12`, `FINAL-18`) plus the Champion's failing cases; aborts immediately on any Control failure or zero fixes.
- **Stage 2 Regression (`k=1`):** runs the Champion's passing cases; aborts on any regression.
- **Stage 3 Confirmation (`k>=2`):** confirms discordant flipped cases and Controls; promotes only with `100%` Control pass, zero regressions, strict net gain, and `<= +25%` happy-path overhead on `FINAL-12`.

```bash
# Run Stage 0 deterministic preflight on the current skill
uv run opdisc-rsi preflight

# Deconstruct SKILL.md and references/ into addressable mutation surfaces
uv run opdisc-rsi deconstruct

# Harvest anonymized friction candidates from local JSONL transcripts (quarantined in rsi/candidates/)
uv run opdisc-rsi harvest --source ~/.claude/projects --model claude-opus-5-5

# Execute one bounded RSI step or multi-step evolution loop
uv run opdisc-rsi step --champion-eval evals/results/champion.json
uv run opdisc-rsi loop --champion-eval evals/results/champion.json --max-iterations 3
```

## License

[MIT](LICENSE)
