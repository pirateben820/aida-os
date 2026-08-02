# Hermes → Odysseus — feature parity map

Goal: merge Hermes into Odysseus **without losing anything Hermes has.** This maps every
Hermes capability to where it lands in Odysseus, so nothing falls through the cracks.

## Everything Hermes has (from the code in this repo)

| # | Hermes feature | Source | Status in code |
|---|---|---|---|
| 1 | **Long-term semantic memory** (ChromaDB at `~/.aida/hermes/memory/`) — `remember(text,id,meta)` / `recall(query,n)` | `agents/hermes.py` | ✅ implemented |
| 2 | **Memory-augmented chat** — recall relevant memories → inject as context → respond | `agents/hermes.py` `handle()` | ✅ implemented |
| 3 | **Local-only / privacy** — never shares personal info externally | system prompt | ✅ by design |
| 4 | **Capability-gated, default-deny** — read/write_user_memory | `config/agents.yaml` + `capabilities/model.py` | ✅ enforced |
| 5 | **Calendar** (read_calendar) | `config/agents.yaml` | ⚠️ declared, not yet coded |
| 6 | **Reminders** (write_reminders) | `config/agents.yaml` | ⚠️ declared, not yet coded |
| 7 | **Projects** (read/write_projects) | `config/agents.yaml` | ⚠️ declared, not yet coded |

## Where each lands in Odysseus (nothing lost, gaps filled)

| Hermes feature | Odysseus home | Action |
|---|---|---|
| 1 Memory (ChromaDB) | Odysseus **also uses ChromaDB** for memory | **Migrate** Hermes's memory dir into Odysseus's Chroma so old memories carry over |
| 2 Memory-augmented chat | Odysseus chat does RAG over its memory natively | Native — becomes automatic |
| 3 Local-only / privacy | Odysseus is self-hosted, local-first | Native — aligns |
| 4 Default-deny capabilities | Odysseus has its own auth; your identity/cap model is extra | **Extension** — layer the `.id` + capability system on top |
| 5 Calendar | Odysseus workspace **has a calendar** | Native — Hermes's unfinished feature arrives built |
| 6 Reminders | Odysseus **ntfy** notifications + calendar | Native-ish |
| 7 Projects | Odysseus **notes / documents / workspace** | Native-ish |
| Hermes persona | Odysseus **agents** (personas) | Recreate Hermes as an Odysseus agent |

**Bonus Odysseus gives you for free:** deep research (SearXNG), MCP servers, skills, tools, shell,
email, notes, documents, a real chat UI. Much of the Pantheon/`alex` runtime overlaps this — so we
build ON Odysseus and add only the Pantheon's unique parts (identity, capabilities, Themis council).

## The one real "don't lose data" item
**Migrate Hermes's ChromaDB memory** (`~/.aida/hermes/memory/`) into Odysseus's Chroma volume, so every
memory Hermes has ever stored survives the merge. Everything else is re-wiring, not data loss.

## ⚠️ Open question — is THIS the full Hermes?
The Hermes in this repo is fairly minimal (mostly memory). If the *fuller* Hermes ("all the functions")
lives elsewhere — on the **main computer (Zeus, in repair)** or in the **Pi's (Alex) Gitea "pantheon"
space** — we must pull that source to inventory it completely. This map covers what's verifiable here;
confirm the real Hermes location so "everything" truly means everything.
