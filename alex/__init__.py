"""Alex — the runtime soul of the Pantheon.

Alex is the layer that turns a static agent definition into something that
*carries itself across turns*: a *soul* (persona + values), shared *memory*,
and loadable *skills*. Any Pantheon agent (aida, hermes, archon, …) can be
brought to life by binding it to Alex.

    from alex import Alex

    aida = Alex.awaken("aida")
    trace = aida.turn("how is the system doing?")
    print(trace.response)

Pure standard library — runs with no NATS, no models, no pip installs.
If the real model stack (mpi/LiteLLM) is reachable it is used automatically;
otherwise Alex falls back to a transparent offline composer so it always runs.
"""
from __future__ import annotations

from .soul import Soul
from .memory import Memory, Fact
from .skills import Skill, SkillBook
from .agent import Alex, Turn

__all__ = ["Alex", "Turn", "Soul", "Memory", "Fact", "Skill", "SkillBook"]
