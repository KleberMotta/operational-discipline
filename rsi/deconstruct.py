"""Deconstruct SKILL.md and references/ into addressable RSI mutation surfaces."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

COMPRESSION_THRESHOLD = 165
TARGET_LINE_LIMIT = 175
RSI_HARD_LINE_CAP = 180
ABSOLUTE_LINE_CAP = 200


def deconstruct_skill(
    skill_path: Path,
    references_dir: Path | None = None,
) -> dict[str, Any]:
    """Parse YAML frontmatter, sections, individual rule bullets, table rows, and line budgets."""
    raw = skill_path.read_text(encoding="utf-8")
    lines = raw.splitlines()
    total_lines = len(lines)

    fm_match = re.match(r"^---\n(.*?)\n---\n?", raw, re.DOTALL)
    frontmatter: dict[str, Any] = {}
    fm_end_line = 0
    if fm_match:
        parsed = yaml.safe_load(fm_match.group(1))
        if isinstance(parsed, dict):
            frontmatter = parsed
        fm_end_line = len(fm_match.group(0).splitlines())

    sections: list[dict[str, Any]] = []
    current_section: dict[str, Any] | None = None

    for lineno, line in enumerate(lines, start=1):
        if lineno <= fm_end_line:
            continue
        sec_match = re.match(r"^##\s+(.+)$", line)
        if sec_match:
            if current_section is not None:
                current_section["end_line"] = lineno - 1
                sections.append(current_section)
            current_section = {
                "id": f"section_{len(sections) + 1}",
                "heading": sec_match.group(1).strip(),
                "start_line": lineno,
                "end_line": total_lines,
                "rules": [],
                "table_rows": [],
            }
            continue

        if current_section is None:
            continue

        if re.match(r"^- \*\*", line):
            current_section["rules"].append(
                {
                    "id": f"{current_section['id']}_rule_{len(current_section['rules']) + 1}",
                    "line": lineno,
                    "text": line.strip(),
                }
            )
        elif line.startswith("|") and not line.startswith("|---") and "| Data / Surface" not in line:
            current_section["table_rows"].append(
                {
                    "line": lineno,
                    "text": line.strip(),
                }
            )

    if current_section is not None:
        current_section["end_line"] = total_lines
        sections.append(current_section)

    refs_dir = references_dir if references_dir is not None else (skill_path.parent / "references")
    references: list[dict[str, Any]] = []
    if refs_dir.is_dir():
        for ref_file in sorted(refs_dir.glob("*.md")):
            ref_lines = ref_file.read_text(encoding="utf-8").splitlines()
            headings = [ln.lstrip("# ").strip() for ln in ref_lines if ln.startswith(("## ", "### "))]
            references.append(
                {
                    "file": ref_file.name,
                    "line_count": len(ref_lines),
                    "headings_count": len(headings),
                    "headings": headings,
                }
            )

    return {
        "skill_path": skill_path.name,
        "name": frontmatter.get("name", ""),
        "description": str(frontmatter.get("description", "")).strip(),
        "line_count": total_lines,
        "line_budget": {
            "compression_threshold": COMPRESSION_THRESHOLD,
            "target_limit": TARGET_LINE_LIMIT,
            "rsi_hard_cap": RSI_HARD_LINE_CAP,
            "absolute_cap": ABSOLUTE_LINE_CAP,
            "compression_required": total_lines > COMPRESSION_THRESHOLD,
            "headroom_to_compression": COMPRESSION_THRESHOLD - total_lines,
            "headroom_to_rsi_cap": RSI_HARD_LINE_CAP - total_lines,
        },
        "sections": sections,
        "references": references,
    }


def write_parameters_state(
    skill_path: Path,
    output_path: Path,
    references_dir: Path | None = None,
) -> dict[str, Any]:
    """Deconstruct the skill and persist addressable surfaces to `output_path`."""
    params = deconstruct_skill(skill_path, references_dir=references_dir)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(params, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return params
