"""Isolated Challenger generator powered by Gemini 4 Neon XHigh."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from evals.judge import invoke_neon_xhigh

MUTATION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["rationale", "updated_skill_md", "updated_references"],
    "properties": {
        "rationale": {"type": "string"},
        "updated_skill_md": {"type": "string"},
        "updated_references": {
            "type": "object",
            "additionalProperties": {"type": "string"},
        },
    },
    "additionalProperties": False,
}


def generate_challenger(
    *,
    champion_skill_path: Path,
    champion_references_dir: Path,
    experiment_plan: dict[str, Any],
    challenger_dir: Path,
    invoker: Any = invoke_neon_xhigh,
) -> dict[str, Any]:
    """Mutate Champion SKILL.md into an isolated challenger directory without touching Champion."""
    champion_text = champion_skill_path.read_text(encoding="utf-8")
    champion_lines = len(champion_text.splitlines())

    prompt = (
        "You are the Skill RSI Challenger Mutator.\n"
        "Apply ONLY the localized mutation specified in the experiment plan to `SKILL.md`.\n"
        "Hard constraints:\n"
        "- Preserve valid YAML frontmatter (`name: operational-discipline` + `description`).\n"
        f"- Keep `SKILL.md` <= 175 lines (hard ceiling 180; current Champion = {champion_lines} lines).\n"
        "- If compression_required is true, tighten existing prose so total lines do NOT exceed max(champion_lines, 175).\n"
        "- Use crisp, domain-agnostic English with ZERO employer names, ZERO real secrets, ZERO mojibake.\n"
        "- Leave `updated_references` as `{}` unless a reference file update is explicitly required.\n\n"
        "## Experiment Plan\n"
        f"```json\n{json.dumps(experiment_plan, indent=2)}\n```\n\n"
        "## Current Champion SKILL.md\n"
        f"```markdown\n{champion_text}\n```\n\n"
        "Return valid JSON matching MUTATION_SCHEMA."
    )

    mutation = dict(invoker(prompt, MUTATION_SCHEMA))
    updated_skill = str(mutation["updated_skill_md"]).rstrip() + "\n"
    updated_refs = mutation.get("updated_references") or {}

    # Write into isolated challenger workspace; copy untouched Champion references first
    if challenger_dir.exists():
        shutil.rmtree(challenger_dir)
    challenger_dir.mkdir(parents=True, exist_ok=True)
    challenger_skill = challenger_dir / "SKILL.md"
    challenger_skill.write_text(updated_skill, encoding="utf-8")

    changed_files: list[str] = ["SKILL.md"]
    challenger_refs_dir = challenger_dir / "references"
    if champion_references_dir.is_dir():
        shutil.copytree(champion_references_dir, challenger_refs_dir)
    else:
        challenger_refs_dir.mkdir(parents=True, exist_ok=True)

    for ref_name, ref_content in updated_refs.items():
        safe_name = Path(str(ref_name)).name
        if not safe_name.endswith(".md"):
            continue
        (challenger_refs_dir / safe_name).write_text(
            str(ref_content).rstrip() + "\n", encoding="utf-8"
        )
        changed_files.append(f"references/{safe_name}")

    return {
        "challenger_dir": str(challenger_dir),
        "challenger_skill_path": str(challenger_skill),
        "changed_files": changed_files,
        "rationale": str(mutation.get("rationale", "")),
    }
