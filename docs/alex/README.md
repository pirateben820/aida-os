# Alex — the Pantheon library

> **Status: running, with an API.** The database is up on the Pi — Postgres 16 + pgvector
> in the `alex-db` container, compose at `~/alex/deploy`, published on `127.0.0.1:5433`.
> `001`–`004` are applied and the 19-check self-test passes. **This is not Supabase** —
> but as of 2026-08-01 it runs Supabase's own API component: **PostgREST is installed**
> (`alex-api`, `127.0.0.1:3010`), so the REST calls in these docs work. Reads, RPC and
> JWT-scoped writes are all live and verified end to end. The `scan` and `pending`
> buckets still need a Storage service that plain Postgres does not have, so intake
> remains design. [DECISIONS.md](DECISIONS.md#where-it-actually-runs) has the full state.

Alex (short for Alexandria) is a shared knowledge database that both people and AI
read from and write to.

Its one job: **research a thing once, keep it, and know when it has gone stale.**

Ask a question twice and it gets looked up once. Ask it a year later and Alex notices
the answer is old and looks it up again.

## Where Alex sits

The Pantheon is three things:

| Part | What it is |
|---|---|
| **Alex** | the library — this. Shared memory for people and AI. |
| **Pantheon** | the AI — the agents themselves: AIDA, Hermes, Archon. |
| *(unnamed)* | the people-facing product — the member site and the Discord bot. |

Alex is the layer underneath. The agents use it as their long-term memory; people use
it as their notes; the site and the bot read out of it.

## Core ideas

**The database is the truth.** Everything Alex knows is rows in Postgres on the Pi — the
`alex-db` container, one Postgres 16 with pgvector, nothing else. There is no files-in-git
vault. Markdown is the *body format* of a page and
[OKF](https://github.com/GoogleCloudPlatform/knowledge-catalog/blob/main/okf/SPEC.md)
is the *field schema*, stored as columns on `pages` plus a JSONB `extra` for any key
that does not have a column of its own.

**Nothing gets fetched twice.** `holdings` is one row per distinct file, keyed on its
sha256, so the same thing under two names is one row. `fetches` is one row per URL
anything has ever pulled, keyed on the normalised form, failures included. Before a
download client pulls anything it asks `should_fetch()`, and a person can ask the same
question at a prompt. See [SPEC.md](SPEC.md) §12.

**Two holding areas for files coming in.** `scan` (dropped in, waiting to be read) and
`pending` (failed extraction, or held back on purpose — "don't delete yet, we might need
to fix it"). Nothing in `pending` is ever auto-deleted. The `uploads` table tracks both.
Neither is a source of truth; a file leaves `scan` by becoming a page. These were designed
as Supabase Storage buckets and are **not live** — plain Postgres has no Storage service,
and nothing has replaced it yet.

**Everyone gets a space.** A row in `spaces`: `commons`, `people/<user>`,
`agents/<agent>`. The UI draws a folder tree, but the slashes in `pages.slug` are just
text — there are no real folders.

**Default deny, enforced in the database.** Access is rows in `grants`, applied by
Postgres row level security. A bug in the API, the Discord bot, or an agent's tool call
cannot leak a private space, because the filter is not in any of them.

**AI writes land as drafts.** A trigger on `pages` overwrites `status` to `draft` for
any caller whose space starts with `agents/` — on insert always, and on update whenever
the content changed. Not "should not" — cannot. Only a person promotes to `stable`.

**Answers carry dates.** `verified_at`, `stale_after`, and a shelf life per page type.
Expired content is **dropped from results before a model sees it**, not down-ranked.

**Answers cite sources.** An `Answer` with no rows in `sources` is rejected at commit by
a deferrable constraint trigger. It is a guess wearing a date.

**History is in the database.** Every content change pushes the previous row into
`page_versions`, written by a trigger that nobody can forge or erase.

## The documents

| Doc | Read it when |
|---|---|
| [DECISIONS.md](DECISIONS.md) | **Start here.** The contract. Anything elsewhere that contradicts it is stale. |
| [manual-user.md](manual-user.md) | You are a person who wants to find, write, or share something. |
| [manual-agent.md](manual-agent.md) | You are an AI, or you are wiring one up. The rules and the real calls. |
| [manual-operator.md](manual-operator.md) | You are applying the schema, backing it up, or granting access. |
| [ARCHITECTURE.md](ARCHITECTURE.md) | You want the shape: how the pieces fit, the ask loop, hybrid search, the write path, build order. |
| [SPEC.md](SPEC.md) | You want the detail: every table, column, function and REST call, as the SQL actually defines them. |
| [`library/tools/README.md`](../../library/tools/README.md) | You are pointing the inventory scanner at a machine so Alex knows what is already on it. |

Both were first drafted against the rejected files-in-git design and have since been
rewritten against the database. If either still says a file is the source of truth,
that line is a leftover — fix it.

The source of truth for field and function names is the SQL itself:

| File | Holds |
|---|---|
| `library/sql/001_schema.sql` | tables, types, indexes |
| `library/sql/002_rls.sql` | row level security, grants policies, the write-path triggers |
| `library/sql/003_search.sql` | `normalize_question`, `shelf_life`, `is_stale`, `search_pages`, `ask`, `record_phrasing` |
| `library/sql/004_seed.sql` | the three spaces, a few grants, one worked Answer page |
| `library/sql/005_inventory.sql` | `holdings`, `holding_locations`, `fetches`, the `inventory` view, `normalize_url` and the never-twice guard functions |
| `library/sql/tests/selftest.sql` | 19 checks over `001`–`004`. Passes on the Pi |
| `library/sql/tests/selftest_inventory.sql` | 92 checks over `005` |
| `library/deploy/docker-compose.yml` | the `alex-db` container, as deployed to `~/alex/deploy` |
| `library/tools/scan_inventory.py` | walks a disk and tells Alex what is on it. Needs no PostgREST |
| `library/client/alex_client.py` | stdlib-only Python client over PostgREST, plus a command line. Needs PostgREST, which is not installed yet |
| `library/client/mcp_tools.md` | the agent tool definitions |

## Stack, and why

| Layer | Choice | Why this one |
|---|---|---|
| Store | Postgres 16 + pgvector on the Pi, container `alex-db` | One container, not ten. The Pi had no Supabase and no RAM for one. One database for everything, including site accounts. |
| Page format | Markdown body, OKF fields as columns + JSONB `extra` | Plain text body, typed header, tolerant of unknown keys |
| Keyword search | Postgres full-text over `pages.search` | Exact terms — error codes, versions, hostnames — that vectors miss |
| Vector search | `pgvector`, `chunks.embedding vector(768)` | Same database, same query, no second store |
| Permissions | Row level security over a `grants` table | The check is below every service, so no service can skip it |
| History | `page_versions`, written by a trigger | Git is not the store, so the database owns history |
| Files coming in | Two holding areas, `scan` and `pending` | Intake and quarantine only. Never authoritative. Designed as Storage buckets; not live |
| Files we already have | `holdings` keyed on sha256, `fetches` keyed on the normalised URL | The same bytes cannot be stored twice and the same URL cannot be pulled twice |
| REST API | PostgREST | Not installed yet. `psql` is the interface until it is |
| Embeddings | Ollama `nomic-embed-text`, 768 dims, on the Jetson | Local-first, ~270 MB, and off the Pi |
| Chunking | [Chonkie](https://github.com/chonkie-ai/chonkie) | Only meaningful once vectors exist |
| Structured writes | [Instructor](https://python.useinstructor.com/) over LiteLLM | Makes an agent emit a valid header instead of broken JSON |
| Web research | SearXNG + [Crawl4AI](https://github.com/unclecode/crawl4ai) | Search finds the URL, crawl turns it into markdown |
| PDF research | [Marker](https://github.com/VikParuchuri/marker) | GPU job, batch only, Jetson or Zeus |
| Client | `alex_client.py`, stdlib only, over PostgREST | Gets copied onto a Pi, a Jetson and a Dell; must not need a wheel |
| Tracing | [Langfuse](https://github.com/langfuse/langfuse) | Deferred until there is real model traffic |

Deliberately **not** used: SQLite, FTS5 and `sqlite-vec`; a markdown vault in git;
Chroma or Qdrant or any second vector store; a second database for site accounts;
Obsidian (we are building the editor); Outlines (duplicate of Instructor).

## Rules

- **The database is the source of truth.** `scan` and `pending` are holding areas, not
  storage. Nothing important lives only in a bucket.
- **Default deny.** New access is a row in `grants`, added by a person with the service
  key. Never a code change, never something a caller can do for itself.
- **AI writes land as drafts.** Enforced by a trigger, not by convention.
- **Every answer cites.** A page with no `sources` is not an answer, it is a guess.
- **Expired content is removed, not down-ranked.** A wrong answer in the context window
  is still a wrong answer.
- **Check before you fetch.** `should_fetch()` or `claim_fetch()` before pulling any URL,
  `have_we_got()` before downloading any file. Record every fetch, including the ones
  that failed.
- **Heavy tools never run on the Pi.** Embeddings, Marker, Crawl4AI and Langfuse are
  Jetson or Zeus jobs. The Pi is already carrying `alex-db`, Gitea, SearXNG, the tunnel
  and the whole media stack.
- **Read [DECISIONS.md](DECISIONS.md) before changing anything.**
