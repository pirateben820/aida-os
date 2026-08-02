# Alex — decisions of record

> **Status: partly running.** The database is up on the Pi and `001`–`004` are applied
> and self-tested. PostgREST and the Storage buckets are not installed, so everything in
> the other documents that goes over HTTP is still design. See *Where it actually runs*,
> immediately below, before trusting any command anywhere in `docs/alex/`.

Settled 2026-07-27, deployment corrected 2026-07-28. This file is the contract. Anything
in the other docs that contradicts it is stale and should be corrected to match this.

## Where it actually runs

**Alex is not on Supabase.** It was going to be; the Pi turned out not to have Supabase
installed, and a ten-container stack was the wrong thing to add to a box with ~3 GB of
RAM free. What runs is plain Postgres with pgvector, in one container, carrying the
identical schema. Any document that says otherwise is stale, not a plan.

| Piece | State |
|---|---|
| Postgres 16.14 + pgvector 0.8.5, container `alex-db` | **running** on the Pi. Compose in `~/alex/deploy` (the copy in the repo is `library/deploy/docker-compose.yml`), published on `127.0.0.1:5433` only, initdb locale `C.UTF-8` |
| Databases `alex` (real) and `alex_test` (scratch) | **running** |
| `001_schema.sql` … `004_seed.sql` | **applied**, clean, in that order |
| `library/sql/tests/selftest.sql` | **passes** — 19 checks, covering normalisation, the ask loop, freshness, the draft trigger, the sources rule and RLS |
| `005_inventory.sql`, and `tests/selftest_inventory.sql` | written, 92 checks. Check whether it is on the box with `\d holdings` |
| PostgREST | **installed 2026-08-01** — `postgrest/postgrest:v12.2.3`, container `alex-api`, published on `127.0.0.1:3010` only. Schema cache loads 13 relations and 31 functions. Verified: anon reads `pages`, anon writes are refused 401, a JWT carrying `role` + `alex_space` writes successfully, and `should_fetch` → `record_fetch` → `should_fetch` returns `already fetched` over HTTP. This is the same component Supabase uses for its API layer — adopted on its own rather than pulling in the nine other containers |
| Role `authenticator` | **created 2026-08-01.** `LOGIN NOINHERIT`, granted `anon`, `authenticated`, `service_role`. NOINHERIT is load-bearing: with inheritance the connection would carry every grant of every role it can switch to, and RLS would be bypassed by the connection itself. Password in `~/alex/deploy/.env` as `ALEX_AUTHENTICATOR_PASSWORD` |
| `ALEX_JWT_SECRET` | in `~/alex/deploy/.env`. Signs the JWT whose `alex_space` claim `current_space()` reads. Anything holding it can act as any space — treat it like the database password |
| Storage buckets `scan` and `pending` | **not available.** Plain Postgres has no Storage service. Intake is design, not deployment |
| Roles `anon`, `authenticated`, `service_role` | **may not exist.** Every `GRANT` to them is wrapped in a `pg_roles` existence check, and the self-tests create them |

The only working interface today is `psql`:

```bash
psql -h 127.0.0.1 -p 5433 -U postgres -d alex     # from the Pi, or through an SSH tunnel
docker exec -it alex-db psql -U postgres -d alex  # on the Pi, no client needed
```

Postgres is bound to loopback and is deliberately **not** on the Cloudflare tunnel. From
anywhere else: `ssh -N -L 5433:127.0.0.1:5433 pi`.

Identity is unchanged and still comes from `current_space()`, which reads the
`alex_space` claim out of `request.jwt.claims`. With nothing in front to set that claim,
a caller sets it by hand for the transaction:

```sql
set local request.jwt.claims = '{"alex_space":"people/pirateben"}';
```

Setting the claim by hand is now only needed at a `psql` prompt. Through `alex-api`,
PostgREST sets it from the JWT, exactly as designed — nothing about the schema changed to
make that work. The remaining gap is Storage for `scan`/`pending`.

### Using it — the config that actually works

`alex_client.py` runs against this unchanged apart from one variable. Supabase mounts
PostgREST under `/rest/v1`; a bare PostgREST serves the same API at the root, so:

```bash
export ALEX_URL=http://127.0.0.1:3010
export ALEX_REST_PATH=            # empty. The default is /rest/v1, for Supabase
export ALEX_SPACE=people/pirateben
export ALEX_KEY=<HS256 JWT signed with ALEX_JWT_SECRET>
```

The JWT payload needs two claims: `role` (the Postgres role to become) and `alex_space`
(what `current_space()` reads).

Verified 2026-08-01, over HTTP, through the real client: `search()` returns the seeded
commons page, `get()` reports it fresh, `should_fetch()` answers *"do not fetch — already
fetched on 2026-08-01"*, and `write()` lands a page at `status = draft` that reads back.

### Two traps that cost an hour, so nobody pays it twice

**`service_role` had BYPASSRLS and no grants — fixed by `008_service_role.sql`.**
`002_rls.sql` grants to `anon` and `authenticated` only, assuming Supabase provisions the
third role; on plain Postgres nothing did. The result was the most misleading state
available: the role existed, bypassed every policy, and held no table privilege, so a
valid token failed with `permission denied for table pages` — which reads like an RLS
problem and is the exact opposite of one.

Worth keeping straight: **BYPASSRLS skips row policies and grants nothing; GRANT gives
privileges and skips no policies.** You need both. `008` also sets default privileges, so
the next migration that adds a table does not silently repeat it — which is how `005` and
`007` each reintroduced it.

Which role to use: agents and people get **`authenticated`** plus a space claim.
`service_role` is operator-only (the disk scanner, the capacity sampler, a restore) and a
token minted for it reads every private space and writes anywhere — **treat it like the
database password**, not like a smaller credential.

**Re-run `002_rls.sql` after creating the roles.** Every `GRANT` in it is wrapped in a
`pg_roles` existence check so the file also applies to a plain Postgres. That means if
the roles are created *after* `002` first ran — which is exactly what happened here, the
self-tests create them — the grants were silently skipped and never retried. The file is
idempotent; re-running it is the fix.

## What Alex is

Alex (short for Alexandria) is the Pantheon's shared knowledge database — one store that
both people and AI read from and write to.

Its one job: **research a thing once, keep it, and know when it has gone stale.**
Ask the same question twice and it gets looked up once. Ask it a year later and Alex
notices the answer is old and looks it up again.

The Pantheon is three things: **Alex** (this, the library), **Pantheon** (the AI —
AIDA, Hermes, Archon), and the people-facing product (member site + Discord bot, name
undecided).

## Decided

| Area | Decision |
|---|---|
| **Store** | **Postgres 16 + pgvector, running on the Pi** as the `alex-db` container (`~/alex/deploy`, bound to `127.0.0.1:5433`). Supabase turned out **not** to be installed on the Pi — 25 other containers were, with ~3 GB RAM free, so a 10-container Supabase stack was the wrong fit. Plain Postgres runs the identical schema in 1 container instead of 10. PostgREST is added next for the REST API; Storage buckets and Studio are the only things given up, and the schema ports to full Supabase unchanged if ever wanted. |
| **Everything is in the database** | Not files. There is no files-in-git vault. |
| **Vectors** | `pgvector`, same database. Not Chroma, not Qdrant, not a second store. |
| **Keyword search** | Postgres full-text (`tsvector`), same query as the vector search |
| **Files coming in** | Exactly two holding areas: `scan` (dropped in, waiting to be read) and `pending` (failed extraction, or held — "don't delete yet, we might need to fix it"). Nothing in `pending` is auto-deleted. These were designed as Supabase Storage buckets and **there is no Storage service on plain Postgres**, so they are not live. The `uploads` table that tracks them exists; the buckets do not. Two directories on the Pi plus the same table is the obvious replacement, and is not built. |
| **Files we already have** | A separate thing from intake, and it is built: `holdings` (one row per distinct file, keyed on its sha256), `holding_locations` (where each one is), `fetches` (every URL anything ever pulled, keyed on the normalised form). See *Nothing gets fetched twice*, below. |
| **Page format** | Body is markdown text. OKF fields become columns plus a JSONB `extra`. Files are not the source of truth. |
| **Spaces** | `commons`, `people/<user>`, `agents/<agent>` |
| **Permissions** | Default deny. A `grants` table, enforced by **Postgres RLS** so a bug in any service cannot leak a private space. |
| **AI writes** | Always land as `status = 'draft'`, enforced by a database trigger. Only a person promotes to `stable`. |
| **Freshness** | `verified_at` + `stale_after` + a shelf life per page type. Expired content is **removed before the model sees it**, not merely down-ranked. |
| **Dedupe before embeddings** | A `questions` table of every phrasing that landed on a page. Grows on every ask. |
| **Miss list** | Rows in `asks` with a null `page_id`. That is the list of what the library still needs to learn. No separate log file. |
| **History** | A `page_versions` table. Git is not the store any more, so the database owns history. |
| **Embeddings** | Ollama `nomic-embed-text`, 768 dimensions, generated on the Jetson |
| **Chunking** | Chonkie |
| **Structured writes** | Instructor over LiteLLM. Outlines rejected — same job, needs logit access. |
| **Web research** | SearXNG (already self-hosted) finds URLs, Crawl4AI (Apache 2.0) converts them |
| **PDFs** | Marker, batch job, Jetson or Zeus only — never the Pi |
| **Tracing** | Langfuse deferred until there is real model traffic |
| **UI** | Our own. Shows a folder tree, but it is rows in the database. **Not Obsidian.** |
| **Right now** | `psql`, and nothing else — PostgREST is not installed. When it is, agents read and write through it directly. The Alex service (the ask loop) is a later layer in front of the same database and the same policies. |
| **Everything self-hosted** | No cloud dependency anywhere. Embeddings, vectors, search, and web search are all local. |

## Explicitly not doing

- Not building a chat UI (Open WebUI exists), a document parser, or our own vector store
- Not forking any AGPL app as the base of a product — the Pantheon is meant to ship to
  other people, and AGPL would follow it
- Not adding a second database for anything, including site accounts

## The ask loop

```
ask(question)
  1. normalise the question
  2. hybrid search (full-text + vector), filtered by RLS to what the caller may read
  3. hit and fresh   -> return the page, cite it. No model call at all.
     hit and stale   -> re-check its sources. Unchanged? re-stamp verified_at.
                        Changed? research, update the page, return it.
     miss            -> research once, write a new page, return it
  4. record the ask: usage_count += 1, append the exact phrasing to `questions`
```

Most asks should cost one SQL query and zero tokens. The full RAG pipeline is the
fallback for misses and stale pages, not the main path.

## Nothing gets fetched twice

Settled 2026-07-28, in the owner's words: *"we need to make sure all data isnt pulled or
downloaded 2 time and libery can see what we have and keep helping"*.

The Pi runs Sonarr, Radarr, qBittorrent, jdownloader, Immich and Jellyfin, all pulling
things down independently with no shared idea of what exists. Alex becomes the thing that
knows.

| Area | Decision |
|---|---|
| **Identity of a file** | Its sha256, and nothing else. Not the filename, not the path, not which app pulled it. The same film ripped twice under two names is one row in `holdings`. |
| **Identity of a URL** | Its normalised form. `fetches.url_normalized` is unique, and the normal form is computed by a trigger, never by the caller. The rule is stated once in `005_inventory.sql` and in SPEC.md §12. |
| **Check before you pull** | `should_fetch(url)` to ask, `claim_fetch(url)` to ask and reserve in one atomic step. More than one downloader runs at a time on the Pi, so check-then-act is not enough. |
| **Failures are recorded too** | A URL that 500'd four times is as worth remembering as one that worked, or every crawl re-walks the same dead links. Retries back off an hour per attempt and stop after five. |
| **Where a thing is, is separate from what it is** | The same file on two disks is one holding with two `holding_locations`. A location that has gone keeps its row with `present = false` — "we used to have this" is what stops it being downloaded again. |
| **Reads are open, writes go through functions** | `holdings`, `holding_locations` and `fetches` are readable by anyone who can reach the database, because the download clients have to be able to consult them. Every write is a `SECURITY DEFINER` function, so the digest is validated and the URL is normalised in one place. |
| **A person must be able to check** | Not an AI-only feature. `have_we_got()`, `have_we_fetched()`, `should_fetch()` and the `inventory` view are written to be typed at a `psql` prompt and read aloud. |
| **Knowing what is on the disks** | `library/tools/scan_inventory.py`, run nightly per machine. It reads and hashes; it never writes, moves or deletes anything on disk. |

The cost of the open reads, stated plainly: a filename, a path, a size and a URL are
visible to anyone who can reach the database, even when the thing itself is private. The
bytes are not exposed and the page made from it is still behind the usual policies. If
that has to change, add a `space` column to `holdings` — do not turn the reads off, which
would break the deduplication and quietly bring the double downloads back.

## Shelf life by content kind

| Kind | Shelf life |
|---|---|
| Software versions, prices, model names, vendor-published facts | 30 days |
| How-to and install steps | 6 months |
| People, roles, decisions, project state | 1 year |
| Concepts, definitions, maths | never |

## Page types

| `type` | What it is | Needs `questions`? | Needs `sources`? |
|---|---|---|---|
| `Answer` | Something looked up once and kept. The cache. | yes | **yes — enforced** |
| `Reference` | Raw material: a crawled page, a converted PDF, a spec | no | yes |
| `Note` | A person's own thinking | no | no |
| `Decision` | A choice that was made, and why | no | optional |
| `Person` | A member, agent, or contact | no | optional |
| `Project` | An ongoing piece of work | no | optional |

An `Answer` with no sources is invalid — it is a guess wearing a date.

## Still open

- Name for the member site + Discord bot (Agora suggested, not chosen)
- Whether a dedicated agent-memory layer (Letta, Mem0) sits alongside Alex or Alex covers it
- Login: there is no auth service now that Supabase is out, so it is the planned bot-link
  flow against a table in this database, or PostgREST plus something that mints JWTs
- Whether to trial Khoj or AnythingLLM — blocked on the Jetson being flashed
- Priority order against the member site build

## Hardware

| Machine | Role |
|---|---|
| **Pi** (192.168.88.9) | Alex's database (`alex-db`), Gitea, SearXNG, the tunnel, and the media stack — Sonarr, Radarr, qBittorrent, jdownloader, Immich, Jellyfin. Already busy — nothing heavy goes here. |
| **Jetson** | Ollama and embeddings, Crawl4AI, Marker. Not flashed yet — this is the real blocker for anything heavy. |
| **Zeus** (Dell) | Spare batch capacity. In repair. |

## Target layout

```
library/
  deploy/
    docker-compose.yml   the alex-db container, as deployed to ~/alex/deploy
  sql/
    001_schema.sql       tables, types, indexes
    002_rls.sql          row level security, grants, triggers
    003_search.sql       hybrid search + freshness functions
    004_seed.sql         spaces, a worked example page
    005_inventory.sql    holdings, fetches, the never-twice guards
    README.md            how to apply it
    tests/
      selftest.sql            19 checks over 001-004
      selftest_inventory.sql  92 checks over 005
  client/
    alex_client.py       thin Python client over the REST API, plus a command line
    mcp_tools.md         tool definitions for agents
  tools/
    scan_inventory.py    walks a disk and tells Alex what is on it
    README.md            how to run the scanner
docs/alex/
  README.md  DECISIONS.md  ARCHITECTURE.md  SPEC.md
  manual-user.md  manual-agent.md  manual-operator.md
```
