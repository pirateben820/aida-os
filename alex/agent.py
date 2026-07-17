"""Alex — binds a soul + shared memory + skills into a living agent.

    aida = Alex.awaken("aida")
    turn = aida.turn("how is the system doing?")

A turn runs the full loop and returns a Turn trace so every step is
observable:

    recall memory → match skill → check capability → think → remember

Capability checks reuse the existing default-deny registry in
``capabilities/model.py`` when it is importable; if its deps aren't present
the check degrades to allow-with-warning so the runtime still demonstrates.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .soul import Soul
from .memory import Memory, Fact
from .skills import SkillBook, Skill
from .brain import think_sync, Thought


def _cap_check(agent: str, capability: str) -> tuple[bool, str]:
    """Return (allowed, note). Degrades to allow if the registry can't load."""
    if not capability:
        return True, "no capability required"
    try:
        from capabilities.model import registry
    except Exception as exc:  # pyyaml/pydantic absent in a bare env
        return True, f"capability registry unavailable ({exc.__class__.__name__}); allowing"
    allowed = registry.check(agent, capability)
    return allowed, ("granted" if allowed else "DENIED by default-deny policy")


@dataclass
class Turn:
    user_message: str
    soul: Soul
    memories: list[Fact] = field(default_factory=list)
    skill: Skill | None = None
    capability_note: str = ""
    allowed: bool = True
    response: str = ""
    mode: str = ""

    def render(self) -> str:
        lines = []
        for f in self.memories:
            lines.append(f"[memory] {f.text}")
        return "\n".join(lines)


class Alex:
    def __init__(self, soul: Soul, memory: Memory, skills: SkillBook) -> None:
        self.soul = soul
        self.memory = memory
        self.skills = skills

    @classmethod
    def awaken(cls, name: str) -> "Alex":
        """Bring a Pantheon agent to life by binding it to Alex."""
        return cls(soul=Soul.load(name), memory=Memory(), skills=SkillBook())

    def turn(self, user_message: str) -> Turn:
        soul = self.soul
        t = Turn(user_message=user_message, soul=soul)

        # 1. recall
        t.memories = self.memory.recall(user_message, n=3)

        # 2. route to a skill
        t.skill = self.skills.match(user_message)

        # 3. capability gate
        cap = t.skill.capability if t.skill else None
        t.allowed, t.capability_note = _cap_check(soul.name, cap or "")

        # 4. build the prompt
        messages = [{"role": "system", "content": soul.system_prompt}]
        for f in t.memories:
            messages.append({"role": "system", "content": f"[memory] {f.text}"})
        if t.skill and t.allowed:
            messages.append(
                {"role": "system", "content": f"[skill] {t.skill.name}: {t.skill.instructions}"}
            )
        elif t.skill and not t.allowed:
            messages.append(
                {"role": "system", "content": f"[skill] {t.skill.name} blocked — {t.capability_note}"}
            )
        messages.append({"role": "user", "content": user_message})

        # 5. think
        skill_label = t.skill.name if t.skill else "general"
        thought: Thought = think_sync(soul.name, skill_label, soul.name, messages)
        t.response = thought.text
        t.mode = thought.mode
        return t

    def remember(self, text: str, tags: list[str] | None = None) -> Fact:
        return self.memory.remember(text, agent=self.soul.name, tags=tags)
