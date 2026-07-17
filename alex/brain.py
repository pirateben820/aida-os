"""Brain — the thinking step, with graceful degradation.

Alex prefers the *real* model stack: it calls ``mpi.client.mpi_chat`` which
routes through the aidad scheduler + LiteLLM. If that stack is unreachable
(no aidad, no models, no network — e.g. on a dev laptop) Alex does NOT crash:
it falls back to a transparent offline composer so the loop still runs and
can be demonstrated. Every response is tagged with the mode that produced it.
"""
from __future__ import annotations

import asyncio
import json
import os
import urllib.request
from dataclasses import dataclass

# Default local model engine (Ollama). Override with env vars.
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
ALEX_MODEL = os.environ.get("ALEX_MODEL", "llama3.2:1b")


@dataclass
class Thought:
    text: str
    mode: str  # "model" | "offline"
    model: str | None = None


def _try_ollama(messages: list[dict]) -> str:
    """Talk straight to a local Ollama server — stdlib only, no extra deps.

    This is the fast path that makes Alex a *real* AI with nothing running
    but Ollama: no aidad, no NATS, no LiteLLM needed.
    """
    payload = json.dumps(
        {"model": ALEX_MODEL, "messages": messages, "stream": False}
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{OLLAMA_URL}/api/chat", data=payload, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["message"]["content"]


async def _try_model(agent: str, skill: str, messages: list[dict]) -> str:
    # 1. Direct local model (Ollama) — primary, zero-infra path.
    try:
        return await asyncio.to_thread(_try_ollama, messages)
    except Exception:
        pass
    # 2. Full MPI/LiteLLM stack via aidad, if it happens to be running.
    from mpi.client import mpi_chat  # imported lazily so offline mode needs no deps

    return await mpi_chat(skill=skill, agent=agent, messages=messages)


def _offline_compose(soul_name: str, messages: list[dict]) -> str:
    """Deterministic stand-in response built from the prompt context.

    Not an LLM — it composes a plain, honest answer from the soul, the
    injected memories, the active skill and the user's question so the
    full Alex loop is observable without any model running.
    """
    system_bits = [m["content"] for m in messages if m["role"] == "system" and m["content"]]
    user = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")

    skill_line = next((b for b in system_bits if b.startswith("[skill]")), "")
    mem_lines = [b for b in system_bits if b.startswith("[memory]")]

    out = [f"({soul_name}, offline mode — no model is running, so this is a composed reply.)", ""]
    out.append(f"You asked: {user}")
    if mem_lines:
        out.append("")
        out.append("From what I remember:")
        out.extend("  • " + m.replace("[memory]", "").strip() for m in mem_lines)
    if skill_line:
        out.append("")
        out.append("Skill I'd use: " + skill_line.replace("[skill]", "").strip().splitlines()[0])
    out.append("")
    out.append("Bring up the model stack (aidad + a local model) and this same call returns a real answer.")
    return "\n".join(out)


async def think(agent: str, skill: str, soul_name: str, messages: list[dict]) -> Thought:
    try:
        text = await _try_model(agent, skill, messages)
        return Thought(text=text, mode="model", model=skill)
    except Exception:
        text = _offline_compose(soul_name, messages)
        return Thought(text=text, mode="offline")


def think_sync(agent: str, skill: str, soul_name: str, messages: list[dict]) -> Thought:
    return asyncio.run(think(agent, skill, soul_name, messages))
