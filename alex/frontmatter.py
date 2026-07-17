"""Tiny zero-dependency front-matter parser.

Parses files of the form:

    ---
    name: aida
    title: The Conductor
    triggers: [health, status, how are you]
    ---
    Body text starts here.

Supports scalars and simple inline lists (`[a, b, c]`) or block lists:

    triggers:
      - health
      - status

This is deliberately minimal so Alex needs no PyYAML to run.
"""
from __future__ import annotations

from pathlib import Path


def _coerce(value: str):
    value = value.strip()
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [v.strip().strip("'\"") for v in inner.split(",")]
    if value.lower() in {"true", "false"}:
        return value.lower() == "true"
    return value.strip("'\"")


def parse(text: str) -> tuple[dict, str]:
    """Return (metadata, body)."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text

    meta: dict = {}
    i = 1
    pending_key: str | None = None
    while i < len(lines):
        line = lines[i]
        if line.strip() == "---":
            i += 1
            break
        # block-list item belonging to the previous key
        if pending_key and line.lstrip().startswith("- "):
            meta.setdefault(pending_key, [])
            if not isinstance(meta[pending_key], list):
                meta[pending_key] = []
            meta[pending_key].append(line.lstrip()[2:].strip().strip("'\""))
        elif ":" in line:
            key, _, raw = line.partition(":")
            key = key.strip()
            raw = raw.strip()
            if raw == "":
                # value may follow as a block list
                pending_key = key
                meta[key] = []
            else:
                pending_key = None
                meta[key] = _coerce(raw)
        i += 1

    body = "\n".join(lines[i:]).strip()
    return meta, body


def load(path: str | Path) -> tuple[dict, str]:
    return parse(Path(path).read_text(encoding="utf-8"))
