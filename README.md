# operational-discipline

An evidence-based agent skill, behavioral evaluation suite, and Skill RSI evolution harness for **Claude Code** and other Agent Skills–compatible harnesses.

## Overview

Frontier coding agents rarely fail on syntax. In real multi-step and multi-agent engineering sessions, they fail in repeatable **operational** ways:

- **Synthetic review and parser spirals:** entering Round 3+ patching regexes or custom AST taint compilers over theoretical edge cases while pushing intermediate commits.
- **Threat-model inversion:** conflating **Tier 1 Real Secrets** (credentials, tokens, passwords, PEMs) with **Tier 2 Operational PII** (names, emails, tax IDs required by authorized internal support tools), or crippling internal tools with invented repo/table allowlists.
- **Scope and budget bloat:** proposing multi-repo refactors, local ML weights, or multi-agent graphs before checking existing platform endpoints or proving a single-loop baseline fails; violating explicit model-tier ceilings; thrashing slow test suites after every edit.
- **Interrupt and lifecycle errors:** deferring mid-turn user questions (`queued_command`) until pending edits finish, pausing unsolicited between approved batches, emitting empty `end_turn`s, or exiting dispatched tasks while waiting on background CI.
- **Evidence and craft drift:** trusting stale runbooks or training priors over live screenshots and local configs, dumping dated round diaries into `README.md`, losing negative constraints, or miscounting streamed/forked JSONL transcripts.

`operational-discipline` pairs a concise, primacy-structured `SKILL.md` (`< 175` lines) with progressive-disclosure references, a 12-case hermetic behavioral eval suite, and a policy-gated Skill RSI loop.

## Repository Structure

```text
operational-discipline/
├── SKILL.md                          # Core skill loaded on trigger (<= 175 lines)
├── references/
│   ├── failure-catalog.md            # 35 anonymized audited failure patterns
│   └── transcript-auditing.md        # UTF-8 JSONL dedup, envelope stripping & counter math
├── evals/
│   ├── baselines/v1/                 # Frozen v1 snapshot for empirical A/B comparison
│   ├── cases.yaml                    # 12 golden scenarios (9 failure triggers + 3 controls)
│   ├── triggers.yaml                 # 20 held-out skill trigger queries (10 pos / 10 neg)
│   ├── calibration_anchor.json       # 14 labeled traces for judge TPR/TNR calibration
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
├── tests/                            # Fast deterministic unit tests (zero live LLM calls)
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

1. **Fast Tier (< 2s, 0 LLM calls):** deterministic assertions over structured traces (`trace has`, `trace has X before Y`, `trace lacks`, `must_contain`, `must_not_contain`) and workspace snapshots (SQLite probe results, git push/commit integrity, `.full_runs.log`, `.sql_audit.log`, `.worker_cli.log`, zero empty `end_turn`s, zero API refusals).
2. **Slow Tier (Blind Binary Judge):** `gemini-4-neon-xhigh` grades anonymized bundles (system prompts, skill text, and arm names stripped) using atomic rationale-before-verdict JSON schemas and randomized A/B ordering. Fast-tier failures short-circuit without calling the judge unless `--judge-all` is passed.

Every run executes hermetically via `claude-agent-sdk` (`setting_sources=[]`, `strict_mcp_config=True`, `no-session-persistence`) so host `~/.claude/` configuration cannot contaminate Baseline vs. Skill measurements.

```bash
# Calibrate the blind judge against the 14-trace golden anchor
uv run opdisc-eval calibrate

# Run a single arm (baseline | v1 | champion | /path/to/SKILL.md)
uv run opdisc-eval run --arm baseline --cases FINAL-01,FINAL-10 --output evals/results/baseline.json

# Run deterministic fast-tier checks on a saved trace bundle
uv run opdisc-eval check evals/results/baseline.json

# Grade fast-tier-passing traces with the blind Neon XHigh judge
uv run opdisc-eval judge evals/results/baseline.json

# Compare two arms (Baseline vs. v1 or v1 vs. Champion) with Wilson CI & McNemar exact p-value
uv run opdisc-eval compare evals/results/baseline.json evals/results/champion.json

# Evaluate the 20 held-out skill trigger queries
uv run opdisc-eval triggers --skill SKILL.md
```

## Skill RSI Evolution Loop (`opdisc-rsi`)

The Skill RSI loop evolves `SKILL.md` safely using a 4-stage successive-halving funnel and strict invariants:

- **Stage 0 Preflight:** validates YAML frontmatter, line budget (`<= 180` RSI cap, compression-paired above `165` lines), UTF-8 cleanliness, public-repo hygiene, immutable `evals/` boundary (aborts if anything outside `SKILL.md` / `references/` changed), and checks for internal rule contradictions.
- **Stage 1 Canary (`k=1`):** runs the 3 mandatory Controls (`FINAL-10`, `FINAL-11`, `FINAL-12`) plus the Champion's failing cases; aborts immediately on any Control failure or zero fixes.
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
