"""Soul — the persona and values an agent carries.

A soul is a Markdown file in ``souls/<name>.md`` with front-matter:

    ---
    name: aida
    title: The Conductor
    voice: calm, precise, honest
    values: [honesty, local-first, do-no-harm]
    ---
    You are AIDA, the mind of AIDA OS...

The body becomes the agent's system prompt. The front-matter gives Alex
machine-readable persona so other parts of the system (cards, logs, UI)
can introspect *who* an agent is without parsing prose.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import frontmatter

_SOULS_DIR = Path(__file__).resolve().parent.parent / "souls"


@dataclass
class Soul:
    name: str
    title: str = ""
    voice: str = ""
    values: list[str] = field(default_factory=list)
    system_prompt: str = ""

    @classmethod
    def load(cls, name: str, souls_dir: Path | None = None) -> "Soul":
        souls_dir = souls_dir or _SOULS_DIR
        path = souls_dir / f"{name}.md"
        if not path.exists():
            raise FileNotFoundError(
                f"No soul for '{name}'. Expected {path}. "
                f"Give the agent a soul by creating that file."
            )
        meta, body = frontmatter.load(path)
        values = meta.get("values", [])
        if isinstance(values, str):
            values = [values]
        return cls(
            name=meta.get("name", name),
            title=meta.get("title", ""),
            voice=meta.get("voice", ""),
            values=values,
            system_prompt=body,
        )

    def banner(self) -> str:
        bits = [self.title or self.name]
        if self.voice:
            bits.append(f"voice: {self.voice}")
        if self.values:
            bits.append("values: " + ", ".join(self.values))
        return " · ".join(bits)
