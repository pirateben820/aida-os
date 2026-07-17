"""Skills — loadable abilities, the way real harnesses do it.

A skill is a Markdown file in ``skills/<name>.md`` with front-matter:

    ---
    name: check-health
    description: Report on system health — services, memory, models.
    triggers: [health, status, how are you, slow, broken]
    capability: read_system_metrics
    ---
    When invoked, gather metrics and report plainly...

Front-matter ``triggers`` let Alex *route* a user request to the right
skill by keyword overlap. ``capability`` ties the skill to the existing
default-deny capability model — a skill cannot run unless the agent is
granted that capability. The body is the instruction block injected into
the model prompt when the skill fires.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from . import frontmatter

_SKILLS_DIR = Path(__file__).resolve().parent.parent / "skills"
_WORD = re.compile(r"[a-z0-9]+")


@dataclass
class Skill:
    name: str
    description: str = ""
    triggers: list[str] = field(default_factory=list)
    capability: str | None = None
    instructions: str = ""

    def score(self, query: str) -> float:
        q = query.lower()
        words = set(_WORD.findall(q))
        hits = 0
        for trig in self.triggers:
            trig = trig.lower().strip()
            if not trig:
                continue
            # phrase match counts stronger than single-word overlap
            if " " in trig and trig in q:
                hits += 2
            elif trig in words:
                hits += 1
        return hits


class SkillBook:
    """The set of skills available to the Pantheon."""

    def __init__(self, skills_dir: Path | None = None) -> None:
        self.dir = skills_dir or _SKILLS_DIR
        self._skills: dict[str, Skill] = {}
        self._load()

    def _load(self) -> None:
        if not self.dir.exists():
            return
        for path in sorted(self.dir.glob("*.md")):
            meta, body = frontmatter.load(path)
            triggers = meta.get("triggers", [])
            if isinstance(triggers, str):
                triggers = [triggers]
            name = meta.get("name", path.stem)
            self._skills[name] = Skill(
                name=name,
                description=meta.get("description", ""),
                triggers=triggers,
                capability=meta.get("capability") or None,
                instructions=body,
            )

    def all(self) -> list[Skill]:
        return list(self._skills.values())

    def get(self, name: str) -> Skill | None:
        return self._skills.get(name)

    def match(self, query: str) -> Skill | None:
        """Best skill for a request, or None if nothing scores."""
        ranked = sorted(self._skills.values(), key=lambda s: s.score(query), reverse=True)
        if ranked and ranked[0].score(query) > 0:
            return ranked[0]
        return None

    def __len__(self) -> int:
        return len(self._skills)
