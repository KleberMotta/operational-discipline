# operational-discipline

An agent skill for **Claude Code** and other Agent Skills–compatible harnesses, built from real audited failure modes observed across long-running coding, systems, infrastructure, and multi-agent engineering sessions.

## Why this skill exists

Frontier coding agents rarely fail because they cannot write syntax. In real production and multi-agent work, they fail in repeatable **operational** ways:

- **Cross-artifact contradiction:** documenting a security or immutability rule in one file ("never stage root-installed scripts in `/tmp`", "keep the source tree frozen", "preserve `0700` permissions") and violating it two scripts later.
- **False confidence on excluded or unsummarized checks:** reporting "0 findings" on files excluded by a scan pathspec, or summarizing from memory what a downstream script does without checking its actual plan table.
- **Invented friction and speculative policy panics:** fabricating timeouts, turn caps, or extra safety gates the user never asked for, or turning speculative Terms-of-Service guesses without an official clause into operational vetoes after the user accepted the risk.
- **Premature meta-machinery:** burning token quota on elaborate governance layers, wrappers, or scaffolding before the core system is running — and treating author happy-path tests as proof of security boundaries while leaving symlink, traversal, or ref-injection flaws untested.
- **Over-broad fixes in shared controls:** relaxing a general field to fix one edge case and silently disarming the primary detector.
- **Unverified parallel subagent fan-outs:** letting subagents silently delete live referenced files, swap approval ownership, or leave status docs contradicting what actually shipped.
- **QA theater and metric math bugs:** grading checklist compliance instead of the actual deliverable, softening failures with unrelated metrics, summing cumulative token counters across resumes, double-counting forks, or adding counts across orthogonal error axes.
- **Self-curated audits:** filtering, sampling, or pre-calculating evidence when the agent itself is under independent review.

`operational-discipline` encodes concrete, low-bloat engineering habits to prevent these failure modes — explaining *why* each rule matters so capable models apply judgment rather than brittle literalism.

## Structure

```text
operational-discipline/
├── SKILL.md                          # Core skill (loaded on trigger)
├── references/
│   ├── failure-catalog.md            # Detailed taxonomy of 27 audited failure patterns
│   └── transcript-auditing.md        # Safe JSONL transcript reading, dedup & counter math
├── LICENSE
└── README.md
```

## Installation

### Claude Code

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

### Other Agent Skills harnesses (Antigravity, OpenCode, Codex, etc.)

Place the `operational-discipline/` folder in your harness's configured skills directory (for example `~/.agents/skills/operational-discipline` or `~/.gemini/config/skills/operational-discipline`).

## Design principles

- **Lean context:** `SKILL.md` stays concise (< 200 lines) with progressive disclosure into `references/` only when needed.
- **Judgment over robotic literalism:** distinguishes real irreversible/security stops (mandatory) from invented constraints and security theater (prohibited).
- **Evidence-driven:** every rule maps back to concrete failure patterns documented in [`references/failure-catalog.md`](references/failure-catalog.md).

## Roadmap (Backlog)

- **Automated eval suite:** deterministic + LLM-as-a-judge evaluation harness powered by the Anthropic SDK for baseline vs. with-skill runs across adversarial engineering scenarios (cross-artifact invariant traps, exclusion-blind scan claims, subagent diff regressions, cumulative metric traps, and self-audit integrity).
- **Trigger description benchmarks:** held-out should-trigger / near-miss should-not-trigger query suite.

## License

[MIT](LICENSE)
