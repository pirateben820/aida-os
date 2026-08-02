# Alex — architecture

> **Status: the database is running; the API is not.**
>
> `001`–`004` are applied to the `alex` database on the Pi and the 19-check self-test
> passes. The store is **plain Postgres 16 + pgvector in the `alex-db` container** —
> compose at `~/alex/deploy`, published on `127.0.0.1:5433` — **not Supabase**. PostgREST
> is not installed, so every arrow in this document that goes over HTTP is still design;
> today the interface is `psql`. The `scan` and `pending` buckets need a Storage service
> that plain Postgres does not have, so section 5 is design too. Section 6 — never
> fetching the same thing twice — is built.

Everything Alex knows is in one Postgres database. There is no files-in-git vault.
Markdown is the body format of a page; OKF is the field schema, expressed as columns
plus a JSONB `extra`. Two holding areas, `scan` and `pending`, were designed to take
files arriving to be read; separately, `holdings` and `fetches` record what we already
have and everything we have already pulled. [DECISIONS.md](DECISIONS.md) is the contract;
[SPEC.md](SPEC.md) is the column-by-column detail behind this document. If any of the
three disagree, DECISIONS wins.

## 1. System map

Several front doors, one API, one database. Nothing has a private back channel: if an
agent can do it, a person can do it from the UI, and both go through the same gate —
row level security inside Postgres, not a check in a service.

```mermaid
flowchart TB
    subgraph doors["Front doors"]
        UI["Web UI — reader and editor, not built"]
        DIS["Discord bot"]
        AGENTS["Agents — AIDA, Hermes, Archon"]
        PSQL["psql — operator, and the only door open today"]
    end

    subgraph later["Alex service — later layer, not built"]
        SVC["Ask loop with research behind it"]
    end

    subgraph api["One API — not installed yet"]
        REST["PostgREST"]
        RLS["Row level security — default deny"]
    end

    subgraph pg["Postgres 16 + pgvector on the Pi — container alex-db"]
        TABLES[("spaces, pages, page_versions, questions,<br/>sources, asks, grants, chunks, uploads")]
        INVT[("holdings, holding_locations, fetches")]
        FNS["ask, search_pages, record_phrasing,<br/>is_stale, shelf_life, normalize_question"]
        GUARD["should_fetch, claim_fetch, have_we_got,<br/>have_we_fetched, record_fetch, normalize_url"]
        TRG["Triggers: force agent drafts, stamp version,<br/>Answer needs sources, normalise every URL"]
    end

    subgraph areas["Files arriving to be read — designed, not live"]
        SCAN[("scan")]
        PEND[("pending")]
    end

    subgraph pullers["Things that pull, on the Pi"]
        DL["Sonarr, Radarr, qBittorrent,<br/>jdownloader, Immich, Jellyfin"]
        SCANNER["scan_inventory.py — nightly per machine"]
    end

    subgraph arm["Research arm — on demand, off the Pi"]
        SEARX["SearXNG"]
        CRAWL["Crawl4AI"]
        MARKER["Marker — PDFs"]
        OLLAMA["Ollama nomic-embed-text"]
    end

    PSQL --> pg
    UI -.->|"needs PostgREST"| REST
    DIS -.->|"needs PostgREST"| REST
    AGENTS -.->|"needs PostgREST"| REST
    SVC -.->|"later"| REST
    AGENTS -.->|"later"| SVC

    REST --> RLS
    RLS --> TABLES
    RLS --> FNS
    FNS --> TABLES
    TABLES --> TRG

    SCANNER -->|"record_holding, record_missing"| GUARD
    DL -.->|"should_fetch before pulling — not wired in yet"| GUARD
    GUARD --> INVT
    INVT --> TABLES

    SCAN -.-> INTAKE["Intake job — not built"]
    INTAKE -.-> TABLES
    INTAKE -.->|"extraction failed"| PEND
    MARKER -.-> INTAKE
    SVC -.->|"miss or stale"| arm
    OLLAMA -.-> TABLES
```

Read the dotted lines as "not yet", and there are more of them than there were. **Nothing
reaches the database over HTTP today** — PostgREST is not installed, so `psql` is the only
door. When it arrives, agents and scripts talk to it directly through
`library/client/alex_client.py` and RLS is the permission gate; the Alex service is a
later layer in front of the same database and the same policies. Nothing built now gets
thrown away when either arrives.

The inventory guards are the exception that is already running: `scan_inventory.py`
reaches Postgres directly, over psycopg or by shelling out to `psql`, and needs no API at
all. The download clients are drawn dotted because consulting Alex before they pull is the
next piece of wiring, not something they do yet.

`psql` is drawn straight onto Postgres on purpose. It connects as `postgres`, the table
owner, which is exempt from RLS. That is the operator, and it never goes to an agent.

| Piece | Where it runs | Why |
|---|---|---|
| Postgres + pgvector (`alex-db`) | Pi | One container, always on. Text and rows are cheap |
| PostgREST | Pi, when installed | The REST API. Not there yet |
| SearXNG | Pi | already self-hosted, cheap |
| `scan_inventory.py` | every machine that holds files | I/O bound, nightly, off-peak |
| Ollama embeddings, Crawl4AI | Jetson | the Pi has no headroom |
| Marker, PDF batches | Jetson or Zeus | never the Pi |

## 2. Spaces

A space is a row in `spaces`, not a folder. Three kinds, matching the `space_kind` enum:
`commons`, `person`, `agent`. The id doubles as the first part of a page's path.

```mermaid
flowchart LR
    subgraph rows["What is actually stored"]
        S1["spaces: id 'commons', kind commons"]
        S2["spaces: id 'people/ben', kind person"]
        S3["spaces: id 'agents/hermes', kind agent"]
        P1["pages: space 'commons', slug 'answers/jetpack-flash-orin-nano'"]
        P2["pages: space 'commons', slug 'references/jetson-linux-notes'"]
        P3["pages: space 'people/ben', slug 'notes/pi-rebuild'"]
    end

    subgraph tree["What the UI draws"]
        T["commons/<br/>&nbsp;&nbsp;answers/<br/>&nbsp;&nbsp;&nbsp;&nbsp;jetpack-flash-orin-nano<br/>&nbsp;&nbsp;references/<br/>&nbsp;&nbsp;&nbsp;&nbsp;jetson-linux-notes<br/>people/ben/<br/>&nbsp;&nbsp;notes/<br/>&nbsp;&nbsp;&nbsp;&nbsp;pi-rebuild<br/>agents/hermes/"]
    end

    rows -->|"split slug on '/'"| tree
```

The folder tree is a rendering of `pages.space` plus the slashes in `pages.slug`. There
is no folder table, no `index.md`, no `access.yml`. Renaming a "folder" is an UPDATE.

Who can see what is `grants` plus one rule that costs nothing: the commons is readable
by everyone, and your own space is yours.

```mermaid
flowchart LR
    BEN["people/ben"]
    HERMES["agents/hermes"]
    OTHER["people/other"]
    COMMONS[("commons")]

    COMMONS -->|"read — grants row who = '*'"| BEN
    COMMONS -->|"read — grants row who = '*'"| OTHER
    COMMONS -->|"read — grants row who = '*'"| HERMES
    BEN -->|"write and promote — needs a grant"| COMMONS
    HERMES -.->|"write — needs a grant, always lands as draft"| COMMONS
    HERMES -.->|"read and write only with a grant on that space"| BEN
```

The functions that enforce it live in `002_rls.sql`:

| Function | Answers |
|---|---|
| `current_space()` | Who is calling — the `alex_space` claim in `request.jwt.claims`. PostgREST will set it from a JWT; today it is set by hand with `set local request.jwt.claims = '{"alex_space":"…"}'`. Shape-checked against `^(people\|agents)/…`; anything else counts as no identity |
| `alex_current_principal()` | The same caller as `grants.who` spells it — `people/ben` becomes `ben`, `agents/hermes` stays whole |
| `alex_has_verb(space, verb)` | Owns the space, or has a `grants` row carrying that verb |
| `alex_can_read(space)` | `commons`, or your own space, or a read grant |
| `alex_can_write(space)` | Your own space but never `commons`, or a write grant |
| `alex_page_readable(page_id)` | One definition, reused by `chunks`, `questions`, `sources` and `page_versions` so those four cannot drift apart |

`user_metadata` is never read — a caller must not be able to rename itself into
someone else's space.

## 3. The ask loop

This is the whole point of Alex. **A fresh hit costs zero model calls.** Not a cheap
model call — none: one index lookup on `questions.normalized` and the page comes back.

```mermaid
flowchart TD
    Q["ask q"] --> N["normalize_question q<br/>lowercase, non-alphanumeric runs become one space, trim"]
    N --> EMPTY{"anything left?"}
    EMPTY -->|no| MISS0["return freshness = miss"]

    EMPTY -->|yes| PH["exact phrasing: questions.normalized = the normal form,<br/>joined through pages so RLS decides"]
    PH --> PHIT{"found?"}
    PHIT -->|yes| HAVE["matched_by = phrasing, score 1.0"]

    PHIT -->|no| S1["search_pages q — fresh pages only"]
    S1 --> S1HIT{"found?"}
    S1HIT -->|yes| HAVE2["matched_by = search"]

    S1HIT -->|no| S2["search_pages q, include_stale = true"]
    S2 --> S2HIT{"found?"}
    S2HIT -->|yes| HAVE2
    S2HIT -->|no| MISS["internal_record_ask with page_id null<br/>— this row IS the miss list"]

    HAVE --> FRESH{"is_stale page?"}
    HAVE2 --> FRESH

    FRESH -->|no| SERVE["freshness = fresh<br/>body may go to a model as-is, cited<br/>ZERO model calls"]
    FRESH -->|yes| SERVESTALE["freshness = stale<br/>caller MUST re-verify before using it"]

    SERVE --> LOG["internal_record_ask:<br/>one asks row, usage_count + 1"]
    SERVESTALE --> LOG
    LOG --> PHRASE["service calls record_phrasing<br/>once it has actually served the page"]

    MISS --> RESEARCH["Research once — service, not SQL"]
    SERVESTALE --> RECHECK{"compare rows in sources<br/>— has anything moved?"}
    RECHECK -->|"no — nothing moved"| STAMP["re-stamp verified_at<br/>cheap, no research, no tokens"]
    RECHECK -->|"yes — a source changed"| RESEARCH
    STAMP --> SERVE

    RESEARCH --> WRITE["write or update the page<br/>agent writes land as draft"]
    WRITE --> SERVE
```

Four things in there carry the weight:

**A fresh hit is one SQL query.** `ask(q)` in `003_search.sql` does no research, fetches
no URL and calls no model. It returns exactly one row, always, with `freshness` set to
`fresh`, `stale` or `miss`, and `matched_by` set to `phrasing` or `search`. Deciding to
go and research is the service's job.

**A stale page checks its sources before re-researching.** The rows in `sources` carry
`last_modified`. If nothing moved, `verified_at` is re-stamped and the page is fresh
again with no research at all. That branch should be the common one.

**Stale is looked for on purpose.** Step three searches again with
`include_stale => true`. Without it, a page whose date has passed would be invisible and
every stale page would look like a miss — the cheap re-stamp path could never fire.

**Phrasings are recorded after serving, not on the guess.** `ask()` deliberately does not
append the wording to the page. A fuzzy search hit is a guess about which page answers
the question; binding that wording to that page permanently is a stronger claim than a
fuzzy match earns. The service calls `record_phrasing(page_id, phrasing)` once it has
actually served the page. That is how the library gets better at being asked, with no
model involved.

The normalisation rule is one line, and both sides must implement it identically:

```
btrim(regexp_replace(lower(q), '[^[:alnum:]]+', ' ', 'g'))
```

No stemming, no stopword removal, no accent folding. Anything cleverer has to be
reimplemented byte-for-byte in every client, and the moment the two drift the cache
silently stops hitting. Accepted wart: `jetpack-6.2` normalises to `jetpack 6 2`.

## 4. Hybrid search

Full-text and pgvector, in the same query, in the same database. `search_pages(q,
q_embedding, want_types, include_stale)`.

```mermaid
flowchart LR
    Q["query text"] --> TSQ["websearch_to_tsquery english<br/>— quoted phrases and negation work"]
    Q --> EMB["embed on the Jetson<br/>nomic-embed-text, 768 dims"]

    TSQ --> TH["text_hits<br/>ts_rank_cd over pages.search<br/>GIN index, top 200"]
    EMB --> VH["vec_hits<br/>best chunk per page, 1 minus cosine distance<br/>floor 0.50, top 200"]

    TH --> CAND["cand — union of page ids"]
    VH --> CAND
    CAND --> SC["scored — join back to pages<br/>RLS applies here"]
    SC --> DROP{"stale or deprecated?"}
    DROP -->|"yes, and include_stale is false"| GONE["dropped, not down-ranked"]
    DROP -->|no| FU["fused — divide each arm by its own best value"]
    FU --> RK["ranked<br/>0.40 x text + 0.60 x vector<br/>tie-break usage_count, then verified_at<br/>limit 20"]
    RK --> HL["ts_headline snippet over the final rows only"]
```

Vector search alone fails on exactly what gets searched for most — version numbers,
error codes, hostnames, file paths. Keyword alone fails on "same question, different
words". Both live in the same Postgres, so running both is one query and no extra
infrastructure. With `q_embedding` null the vector arm is empty and the result is
ordered by full-text alone, which is the entire behaviour until the Jetson is flashed.

Two numbers matter and both are in the `k` CTE at the top of the function: the weights
`0.40` text / `0.60` vector, and `min_vector_similarity = 0.50`. The floor is not
decoration — nomic-embed-text scores unrelated text around 0.4 to 0.5, so without it a
query with no real neighbours still produces a "best" chunk, which then normalises to
1.0 and looks excellent.

`score` is only meaningful against the other rows of the same call. Do not build a
quality threshold on it.

### RLS filters the search, so a similarity search cannot leak

`search_pages` is `security invoker`. Row level security runs as the caller, so a caller
can never learn that a page exists in a space they cannot read — an empty result is not
proof a topic is absent from the library, only that nothing came back for *you*.

```mermaid
flowchart LR
    V["vector scan over chunks"] --> CP["chunks_read policy<br/>alex_page_readable page_id"]
    CP --> J["join back to pages"]
    T["full-text scan over pages"] --> J
    J --> PP["pages_read_commons / pages_read_own / pages_read_granted"]
    PP --> OUT["rows the caller may see"]
    CP -.->|"chunk in a space with no grant"| NEVER["never enters the result set"]
```

There is nothing to filter out afterwards and therefore nothing to forget to filter.
The `chunks_read` policy is the single line that stops a similarity search returning
the text of a private page, and it uses the same `alex_page_readable()` as `questions`,
`sources` and `page_versions`.

`include_stale => true` is the librarian's escape hatch — it is how the re-verify job
finds pages that need rechecking. Nothing on the serving path passes it. Expired content
is **removed before the model sees it**, because a confidently wrong old answer in the
context window is worse than no answer.

## 5. Scan and pending

> **Not live.** These were designed as Supabase Storage buckets, and there is no Storage
> service on plain Postgres. `uploads` exists and is empty; the intake job does not exist.
> Two directories on the Pi plus the same table is the obvious replacement, and is not
> built. Section 6 is the part that *is* running, and it answers a different question.

The two holding areas are where files arrive to be read. `uploads` is the table that
tracks them; `upload_status` is `waiting`, `processing`, `done`, `failed` or `held`.

```mermaid
flowchart TD
    DROP["A file is dropped into the scan bucket"] --> ROW["uploads row: bucket scan, status waiting,<br/>hash of the content"]
    ROW --> DUP{"hash already in uploads?"}
    DUP -->|yes| SKIP["Nothing happens — the same document<br/>dropped twice does not make two pages"]
    DUP -->|no| PROC["status processing"]

    PROC --> KIND{"what is it?"}
    KIND -->|"PDF"| MK["Marker — Jetson or Zeus, batch, never the Pi"]
    KIND -->|"HTML or URL"| CR["Crawl4AI"]
    KIND -->|"already text or markdown"| ASIS["take as-is"]

    MK --> OK{"did extraction work?"}
    CR --> OK
    ASIS --> OK

    OK -->|yes| PAGE["Create a Reference page<br/>uploads.page_id set, status done<br/>file leaves scan"]
    OK -->|no| FAIL["Move the file to the pending bucket<br/>bucket pending, status failed, error recorded"]

    HOLD["A person parks something on purpose"] --> HELD["bucket pending, status held<br/>— don't delete yet, we might fix it"]

    PAGE --> CHUNK["Chonkie chunks the body,<br/>Ollama embeds on the Jetson"]
    FAIL --> HUMAN["A person fixes it and re-drops it into scan,<br/>or leaves it"]
    HELD --> HUMAN
```

**Nothing in `pending` is ever auto-deleted.** No sweeper, no TTL, no "cleaned up after
30 days". The bucket exists precisely so that a broken extraction survives long enough
for someone to look at it. The list only shrinks when a person deals with an item.

`uploads` has RLS enabled and **no policies at all**, and neither `anon` nor
`authenticated` is granted anything on it. A file sitting in a holding area has not been
read yet, so it has no space and no owner to check a policy against. The intake job on
the Pi runs with the service key; that is the only thing that touches these rows.

Two queues get confused constantly, so to be explicit:

| Queue | What is waiting | Where |
|---|---|---|
| `pending` bucket | **files** that could not be read, or were parked | `uploads` rows, `bucket = 'pending'` |
| draft review | **knowledge** waiting for a person to promote it | `pages` rows, `status = 'draft'` |

## 6. The write path

Both people and AI write. Three protections, all in the database, none of them
optional: an optimistic version check, a trigger that forces agent writes to draft, and
an append to `page_versions`.

```mermaid
sequenceDiagram
    autonumber
    participant C as Agent or person
    participant R as PostgREST
    participant P as RLS policies
    participant T as Triggers
    participant PG as pages
    participant V as page_versions
    participant S as sources

    C->>R: GET pages, space and slug — read the current version number
    R-->>C: row including version = n

    C->>R: PATCH pages where id = the page and version = n
    R->>P: pages_update_own or pages_update_granted

    alt no grant for that space
        P-->>C: 403 Forbidden — add a row to grants, do not retry
    else allowed
        P->>PG: apply the filter

        alt version has moved on — zero rows matched
            PG-->>C: 409 Conflict — re-read, merge into their version, write again
        else version = n still current
            PG->>T: pages_force_agent_drafts, runs first

            alt caller space begins with agents/ and the content changed
                T->>T: status = draft, whatever was submitted
            else agent bumped a counter only
                T->>T: status left exactly as it was
            end

            PG->>T: pages_stamp_version, runs second

            alt content unchanged — counters and stamps only
                T->>PG: version stays n, no history row
            else content changed
                T->>V: append old body and header snapshot, changed_by
                T->>PG: version = n + 1
            end

            PG->>T: pages_answer_needs_sources — deferred to commit

            alt type is Answer and no rows in sources
                T->>S: check
                S-->>C: 400 Invalid — an Answer with no sources is a guess wearing a date
            else fine
                PG-->>C: 200 with the stored row
            end
        end
    end
```

| Outcome | Cause | What to do |
|---|---|---|
| **403** | RLS refused. No row in `grants` for this caller and space | A person adds the grant. An agent writes into its own space instead and says in the page that a promotion is needed. Never retry |
| **409** | Someone edited the page first — the version filter matched zero rows, or a unique violation on `(space, slug)` | Re-read, merge your change into *their* version, write again with the version you just read. Never force |
| **400** | The header does not satisfy the contract. Almost always an `Answer` with no sources — SQLSTATE `23000`, which PostgREST reports as 400 | Add a source you actually read — a URL, or an internal `alex://space/slug` reference |

Notes on the three protections:

**The version check is optimistic locking.** `pages.version` starts at 1 and the trigger
owns it — a client that sends a version number on insert has it overwritten. The client
filters its PATCH on the version it read, so two writers cannot silently clobber each
other. PostgREST answers a filter that matched nothing with an empty body, and
`alex_client.py` turns that into `Conflict`.

**Trigger order matters.** Postgres fires BEFORE triggers alphabetically, so
`pages_force_agent_drafts` runs before `pages_stamp_version` — the forced status is what
gets compared and recorded. `f` sorts before `s`. Do not rename either one without
checking that. Both are `enable always`, so they fire even under
`session_replication_role = replica`.

**What counts as a change is one definition.** `alex_page_content_changed()` covers
space, slug, type, title, description, body, status, tags, extra and stale_after.
Bumping `usage_count` or re-stamping `verified_at` is not content: an ask must not create
a version row or demote a stable page.

**The sources rule is a deferred constraint trigger**, not a CHECK — the rule spans two
tables, and the page has to exist before its sources can reference it. Page and sources
go in together and the rule is tested once, at commit. The mirror-image trigger
`sources_answer_still_cited` catches removing the last source of an existing Answer, and
is deferred too, so swapping one source for another inside a transaction is fine.

**History cannot be forged or erased.** `page_versions` has a read policy and no insert,
update or delete policy for anybody. The only writer is
`alex_stamp_page_version()`, which is `security definer`. Where there is no JWT identity
the row is stamped `operator` rather than a database role name.

**Pages are never hard-deleted through the API.** There is no DELETE policy on `pages`
for anyone, and `anon` and `authenticated` hold no DELETE privilege on any table.
Removing a page for real is an operator job with the service key. Everything else is
`deprecated`.

## 8. Page lifecycle

`page_status` has exactly three values: `draft`, `stable`, `deprecated`. Stale is not one
of them.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> draft: created — by a person or an agent
    draft --> stable: a person promotes, stamping verified_by and verified_at
    stable --> draft: an agent changes the content — the trigger forces it back
    draft --> deprecated: abandoned
    stable --> deprecated: superseded or no longer true
    deprecated --> [*]: hard delete — operator only, service key
```

Freshness is a second, independent axis, computed on read and never stored:

```mermaid
stateDiagram-v2
    direction LR
    fresh --> stale: stale_after reached, or verified_at plus shelf_life for the type has passed
    stale --> fresh: sources rechecked and unchanged — re-stamp verified_at, no research
    stale --> fresh: a source moved — re-research, rewrite the page, stamp a new date
```

`is_stale(p)` decides it, in this order: an explicit `stale_after` always wins; then
`shelf_life(type)` null means never stale; otherwise
`coalesce(verified_at, generated_at, created_at) + shelf_life < now()`. That fallback
matters — an AI-written draft has no `verified_at`, and without it such a page would
never expire, which is precisely backwards.

`shelf_life()` maps the content kinds from DECISIONS.md onto the six page types:

| `type` | Shelf life | Why |
|---|---|---|
| `Answer` | 30 days | An Answer may be a version number or an install procedure and the type cannot tell you which. Serving an expired fact is worse than rechecking a how-to too often, so the default is the strict one. Override per page with `stale_after` |
| `Reference` | 6 months | Captured raw material. The volatile claim lives in the Answer that cites it, and that carries the 30 day clock |
| `Person`, `Decision`, `Project` | 1 year | State about people and work |
| `Note` | never | A person's own thinking, not a claim about the world |
| anything unknown | 30 days | Assume the worst |

`is_stale` is deliberately `language sql` with no `SET` clause so Postgres inlines it.
That is what keeps `where not is_stale(p)` from pulling every page's body and tsvector
off disk. Do not rewrite it in plpgsql.

## 9. The librarian

Every job below is a manual command first and a background loop once there is an AI
behind it. Same interface either way, so nothing gets rewritten.

| Job | What it does | Runs on | Query it is built from |
|---|---|---|---|
| `answer-or-research` | The loop in section 3 | every ask | `ask(q)`, then the research arm on a miss or a changed source |
| `re-verify` | Walk stale pages, highest `usage_count` first, recheck each page's `sources` before touching a model | nightly | `select … from pages p where is_stale(p) order by usage_count desc` |
| `index` | Chunk new and changed bodies with Chonkie, embed with Ollama on the Jetson | on write, then a catch-up pass | `chunks` rows with `embedding is null` are the backlog — `chunks_pending_idx` exists for exactly this |
| `intake` | Read what is in the `scan` bucket, make Reference pages, move failures to `pending` | on drop, then a catch-up pass | `uploads` where `status = 'waiting'` |
| `dedupe` | Two pages answering the same question — merge, deprecate the loser, set `extra.supersedes` | weekly | matching `questions.normalized` across pages |
| `backfill` | Answers missing sources, pages missing dates | weekly | left join `sources`; null `verified_at` |
| `review` | Show a person what is waiting for promotion | on demand | `pages` where `status = 'draft'` |
| `misses` | What keeps getting asked that Alex cannot answer | on demand | `asks` where `page_id is null`, newest first — `asks_missed_idx` is partial so it stays small |

`usage_count` is what makes re-verification affordable: the question asked twenty times
gets rechecked before the one asked once. It is incremented by
`internal_record_ask()`, which is `security definer` because reading a page does not
imply the right to write to it — under plain RLS the update would match zero rows and
every counter would stay at zero. That function and `internal_append_phrasing()` are the
only two places in Alex where RLS is bypassed, they return nothing readable, and they
touch three columns between them. Do not add a SELECT to either.

## 10. Build order

| Phase | What ships | Blocked on the Jetson? | Useful on its own? |
|---|---|---|---|
| **1** | Apply `001`–`004` to the Pi's Supabase. Spaces, grants, RLS, triggers, full-text search, `ask()` with no embeddings, `alex_client.py` | **no** | Yes — a shared, permissioned notes database with history and working keyword search |
| **2** | Web UI: folder tree, reader, editor, draft review queue | **no** | Yes — this is the largest single piece of work in the whole project, larger than the RAG |
| **3** | Intake: the `scan` bucket, Crawl4AI, Reference pages | **partly** — Crawl4AI wants the Jetson; small jobs can limp along elsewhere | Yes — drop a document in, get a page |
| **4** | Chunking and embeddings, so the vector arm of `search_pages` stops being empty | **yes** — Ollama and `nomic-embed-text` run on the Jetson | Search that finds "same question, different words" |
| **5** | The Alex service: the ask loop with research behind it, SearXNG plus Crawl4AI, Instructor over LiteLLM for structured writes | **yes** | The cache loop goes live |
| **6** | Librarian jobs on a schedule | **yes** | It maintains itself |
| **7** | Marker, PDF batches | **yes** — Jetson or Zeus, never the Pi | PDFs become References |

Honest about the blocker: **phases 4 onwards do not start until the Jetson is flashed.**
That is one machine, not flashed yet, and Zeus is in repair. Phases 1 to 3 are the whole
of what can be built today, and they are not a stub — a permissioned shared database
with real full-text search and a review queue is worth having with no AI attached to it
at all.

Nothing in phases 1 to 3 is thrown away later. Phase 5 is wiring, not a rewrite, which
is the main reason to pin the SQL contract now, before there is any model behind it.

The one performance decision deferred on purpose: there is **no vector index yet**.
At a few thousand chunks an exact scan over `vector(768)` is a few milliseconds and
returns exactly the right neighbours; building an HNSW index holds the whole graph in
memory, which is RAM the Pi is already spending on Supabase, Gitea, SearXNG and the
tunnel. Build it off-hours once `count(*) from chunks` passes roughly 5,000 and latency
is actually measurable. The definition is written out at the bottom of `001_schema.sql`.

## 11. What is deliberately not built

| Not building | Because |
|---|---|
| A files-in-git vault | Rejected. The database is the source of truth. Two copies means two truths |
| A second vector store — Chroma, Qdrant | pgvector is in the same database, so search and permissions are one query |
| A second database for anything, including site accounts | One store |
| A chat UI | Open WebUI exists |
| Our own document parser | Marker and Crawl4AI exist |
| Obsidian, or anything built on it | The UI shows a folder tree because that is a good way to look at rows, not because there are files |
| A fork of any AGPL app as a product base | The Pantheon is meant to ship to other people and AGPL would follow it |
| Langfuse tracing | Deferred until there is real model traffic to trace |
| Plugins, themes, canvas, mobile sync, WYSIWYG, graph view, live collaborative cursors | Each is weeks of work and none of them answer a question faster |
| Auto-deleting anything in `pending` | The bucket exists so that broken things survive until a person looks at them |
| Hard delete through the API | Pages are deprecated. A dead page is information |
