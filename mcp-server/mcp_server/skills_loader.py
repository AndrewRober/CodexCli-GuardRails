from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Dict, List, Optional


FRONT_MATTER_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)


@dataclass
class Skill:
    key: str
    name: str
    path: str
    cli: Optional[str]
    description: str


def _parse_front_matter(text: str) -> Dict[str, str]:
    match = FRONT_MATTER_RE.match(text)
    if not match:
        return {}
    body = match.group(1)
    data: Dict[str, str] = {}
    for line in body.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        data[key.strip()] = value.strip().strip('"')
    return data


def load_skills(root: Path) -> List[Skill]:
    skills_dir = root / "skills"
    if not skills_dir.exists():
        return []

    out: List[Skill] = []
    for folder in sorted([p for p in skills_dir.iterdir() if p.is_dir() and p.name.startswith("guard-users-")]):
        md = folder / "SKILL.md"
        if not md.exists():
            continue
        raw = md.read_text(encoding="utf-8")
        fm = _parse_front_matter(raw)
        key = folder.name
        out.append(
            Skill(
                key=key,
                name=fm.get("name", key),
                path=str(md),
                cli=fm.get("cli"),
                description=fm.get("description", ""),
            )
        )
    return out


def load_skill_text(name: str, root: Path) -> Optional[str]:
    skills_dir = root / "skills"
    target = skills_dir / name / "SKILL.md"
    if target.exists():
        return target.read_text(encoding="utf-8")
    for folder in skills_dir.iterdir():
        if not folder.is_dir():
            continue
        if folder.name == name and (folder / "SKILL.md").exists():
            return (folder / "SKILL.md").read_text(encoding="utf-8")
    return None

