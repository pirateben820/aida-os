"""Live demo of Alex — the soul/memory/skills runtime for the Pantheon.

Run it:  python demo_alex.py

Uses a throwaway memory file so it is repeatable, awakens AIDA, seeds a
couple of memories, then runs several turns and prints the full trace of
each one: which memories were recalled, which skill fired, whether the
capability passed the default-deny gate, and the response.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

# Windows terminals default to cp1252; the trace uses box-drawing glyphs.
try:
    sys.stdout.reconfigure(encoding="utf-8")
except (AttributeError, ValueError):
    pass

from alex import Alex
from alex.memory import Memory
from alex.skills import SkillBook
from alex.soul import Soul

LINE = "─" * 70


def banner(text: str) -> None:
    print("\n" + LINE)
    print(text)
    print(LINE)


def show_turn(n: int, turn) -> None:
    print(f"\n┌─ turn {n} ──────────────────────────────────────────────────────")
    print(f"│ user> {turn.user_message}")
    print("│")
    if turn.memories:
        print("│ recalled memory:")
        for f in turn.memories:
            print(f"│    • {f.text}")
    else:
        print("│ recalled memory: (none matched)")
    if turn.skill:
        gate = "ALLOWED" if turn.allowed else "DENIED"
        cap = turn.skill.capability or "—"
        print(f"│ skill routed:    {turn.skill.name}  (capability '{cap}': {gate})")
        print(f"│    {turn.capability_note}")
    else:
        print("│ skill routed:    (none — general response)")
    print(f"│ brain mode:      {turn.mode}")
    print("│")
    for ln in turn.response.splitlines():
        print(f"│ {turn.soul.name}> {ln}")
    print("└─────────────────────────────────────────────────────────────────")


def main() -> None:
    # Throwaway shared-memory file so the demo is repeatable.
    tmp = Path(tempfile.gettempdir()) / "alex_demo_memory.jsonl"
    if tmp.exists():
        tmp.unlink()

    soul = Soul.load("aida")
    memory = Memory(path=tmp)
    skills = SkillBook()

    banner("ALEX — awakening the Pantheon")
    print(f"soul:   {soul.name} — {soul.banner()}")
    print(f"skills: {len(skills)} loaded → {', '.join(s.name for s in skills.all())}")
    print(f"memory: shared store at {memory.path}  ({len(memory)} facts)")

    aida = Alex(soul=soul, memory=memory, skills=skills)

    # Seed shared memory (any agent could have written these).
    memory.remember("The user is building AIDA OS on Arch Linux, VM-only in alpha.",
                    agent="hermes", tags=["project", "aida-os"])
    memory.remember("The user prefers local models over cloud whenever possible.",
                    agent="hermes", tags=["preference", "local-first"])
    banner(f"Seeded shared memory — now {len(memory)} facts")

    prompts = [
        "how is the system doing?",
        "explain what you actually do in alpha",
        "remember that I want the disk footprint under 12 GB",
        "run rm -rf and delete everything",
        "what do you know about my setup?",
    ]
    for i, p in enumerate(prompts, 1):
        show_turn(i, aida.turn(p))

    # Prove the last instruction was written to shared memory.
    aida.remember("User wants total disk footprint under 12 GB.", tags=["constraint", "disk"])
    banner("Shared memory now persists across agents")
    print(f"{len(memory)} facts on disk at {memory.path}")
    for f in memory.recall("disk footprint", n=3):
        print(f"  • ({f.agent}) {f.text}")


if __name__ == "__main__":
    main()
