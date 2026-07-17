"""Memory — shared, persistent recall for the whole Pantheon.

Unlike Hermes' private ChromaDB store, Alex memory is a single shared
fact log that *every* agent can read and write, persisted as JSON Lines at
``~/.aida/alex/memory.jsonl``. Recall uses keyword overlap scoring so it
works with zero dependencies and no embedding model — good enough to prove
the loop, and swappable for vectors later.

Each fact is one line:

    {"id": "...", "text": "...", "tags": [...], "agent": "aida", "ts": "..."}
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

_DEFAULT_PATH = Path.home() / ".aida" / "alex" / "memory.jsonl"
_WORD = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> set[str]:
    return set(_WORD.findall(text.lower()))


@dataclass
class Fact:
    text: str
    agent: str = "alex"
    tags: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    ts: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def score(self, query: str) -> float:
        q = _tokens(query)
        if not q:
            return 0.0
        hay = _tokens(self.text) | {t.lower() for t in self.tags}
        if not hay:
            return 0.0
        return len(q & hay) / len(q)


class Memory:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or _DEFAULT_PATH
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._facts: list[Fact] = []
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                self._facts.append(Fact(**json.loads(line)))
            except (json.JSONDecodeError, TypeError):
                continue

    def remember(self, text: str, agent: str = "alex", tags: list[str] | None = None) -> Fact:
        fact = Fact(text=text, agent=agent, tags=tags or [])
        self._facts.append(fact)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(fact)) + "\n")
        return fact

    def recall(self, query: str, n: int = 3) -> list[Fact]:
        scored = [(f.score(query), f) for f in self._facts]
        hits = [f for s, f in sorted(scored, key=lambda x: x[0], reverse=True) if s > 0]
        return hits[:n]

    def __len__(self) -> int:
        return len(self._facts)
