# Alex — data model and interface spec

> **Status: the schema is applied; the HTTP surface is not.** `001`–`004` have been
> applied to the `alex` database on the Pi and the 19-check self-test in
> `library/sql/tests/selftest.sql` passes, so "applies cleanly" is now a result. **This
> is plain Postgres 16 + pgvector in the `alex-db` container, not Supabase.** PostgREST
> is not installed, so §6 (the REST surface) and every `alex_client.py` call in this
> document describe the target interface, not a working one — today everything below is
> reached with `psql`. §9 (Storage buckets) needs a Storage service that plain Postgres
> does not have and is not live. [DECISIONS.md](DECISIONS.md#where-it-actually-runs) is
> the contract and has the full state; where this file and
> [ARCHITECTURE.md](ARCHITECTURE.md) disagree on a name or a number, this one is the
> closer reading of the SQL.

Alex is a Postgres database. Everything it knows lives in tables. There is no
files-in-git vault; markdown is only the body format of a page, and OKF is only the
field schema, expressed as columns plus a JSONB `extra`. Two holding areas, `scan` and
`pending`, were designed to take files coming in; they are not live. Separately, and
running, `holdings` and `fetches` record what we already have and everything we have
already pulled — §12.

Source of truth for everything below:

| File | Holds | State |
|---|---|---|
| `library/sql/001_schema.sql` | Types, tables, indexes | applied |
| `library/sql/002_rls.sql` | Identity, row level security, write triggers, table privileges | applied |
| `library/sql/003_search.sql` | Freshness, normalisation, hybrid search, the ask loop | applied |
| `library/sql/004_seed.sql` | Three spaces, four grants, one worked Answer page | applied |
| `library/sql/005_inventory.sql` | Holdings, fetches, URL normalisation, the never-twice guards — §12 | written; `\d holdings` says whether it is on this database |
| `library/sql/tests/selftest.sql` | 19 checks over `001`–`004` | passes |
| `library/sql/tests/selftest_inventory.sql` | 92 checks over `005` | — |
| `library/client/alex_client.py` | Thin stdlib Python client over PostgREST | needs PostgREST |
| `library/tools/scan_inventory.py` | Walks a disk and records what is on it | needs only `psql` or psycopg |

Apply in that order. All five are written to be safe to re-run.

---

## 1. Enumerated types

| Type | Values | From |
|---|---|---|
| `space_kind` | `commons`, `person`, `agent` | `001` |
| `page_type` | `Answer`, `Reference`, `Note`, `Decision`, `Project`, `Person` | `001` |
| `page_status` | `draft`, `stable`, `deprecated` | `001` |
| `upload_status` | `waiting`, `processing`, `done`, `failed`, `held` | `001` |
| `holding_kind` | `document`, `media`, `archive`, `dataset`, `other` | `005` — §12 |
| `fetch_status` | `fetched`, `failed`, `skipped`, `pending` | `005` — §12 |

Sending a value outside an enum gets SQLSTATE `22P02` and HTTP 400. There is no
"unknown type is tolerated" behaviour at the database level — that OKF liberality
applies to *keys*, not to the value of `type`.

---

## 2. Tables

### `spaces`

The places a page can live. A space id is also the first segment of a page's path in
the UI folder tree.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `text` PK | no | — | `commons`, `people/<user>`, `agents/<agent>`. Checked: `id = lower(id)` and matches `^[a-z0-9][a-z0-9._/-]*$`. |
| `kind` | `space_kind` | no | — | Which of the three shapes this is. |
| `owner` | `text` | no | — | Principal who always has every verb here, spelled as `grants.who` spells it: a bare username (`pirateben`), or an agent id (`agents/hermes`). An agent's space is normally owned by the person who created it — in `004_seed.sql`, `agents/hermes` is owned by `pirateben`, which is how a person keeps control of the agent spaces they made. |
| `title` | `text` | yes | — | Display name. |
| `created_at` | `timestamptz` | no | `now()` | |

Creating a space is an operator action. There is no insert policy — see §5.

### `pages`

The library. Source of truth. Nothing on disk is.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `uuid` PK | no | `gen_random_uuid()` | |
| `space` | `text` FK → `spaces.id` | no | — | `on update cascade`. |
| `slug` | `text` | no | — | Path within the space, e.g. `answers/jetpack-flash-orin-nano`. Checked: lowercase and `^[a-z0-9][a-z0-9._/-]*$`. Slashes are what the UI renders as folders; there are no real folders. |
| `type` | `page_type` | no | — | See §3. |
| `title` | `text` | no | — | Checked non-blank: `length(btrim(title)) > 0`. |
| `description` | `text` | yes | — | One sentence. Used as the search snippet when there is no full-text query. |
| `body` | `text` | no | `''` | Markdown. |
| `status` | `page_status` | no | `'draft'` | `draft` = not reviewed (every AI write lands here), `stable` = a person promoted it, `deprecated` = superseded or no longer true. Never hard-delete. |
| `tags` | `text[]` | no | `'{}'` | Cross-cutting labels. |
| `extra` | `jsonb` | no | `'{}'` | Every OKF header key with no column of its own — `resource`, `supersedes`, `author`, deprecation notes, anything a future tool adds. |
| `generated_by` | `text` | yes | — | Who or what produced this. |
| `generated_at` | `timestamptz` | yes | — | |
| `verified_by` | `text` | yes | — | Who last confirmed it is still true. |
| `verified_at` | `timestamptz` | yes | — | Freshness is measured from here, **not** from `updated_at`. |
| `stale_after` | `date` | yes | — | On and after this date the page is stale. Explicit override; beats the shelf life table. |
| `usage_count` | `integer` | no | `0` | Times served. Checked `>= 0`. Drives re-verification order. |
| `version` | `integer` | no | `1` | Current version number. Checked `>= 1`. Managed by a trigger — whatever a client sends is overwritten. |
| `created_at` | `timestamptz` | no | `now()` | |
| `updated_at` | `timestamptz` | no | `now()` | Set by the version trigger on every update, including counter bumps. |
| `search` | `tsvector` | no | generated | `to_tsvector('english', coalesce(title,'') || ' ' || coalesce(description,'') || ' ' || coalesce(body,''))`, stored. Read-only; do not send it. |

Unique: `(space, slug)`. A duplicate is SQLSTATE `23505` → HTTP 409.

Indexes: `(space, status)`, `(verified_at)`, `(stale_after)`, `(type)`, `(usage_count desc)`,
GIN on `search`, GIN on `tags`, GIN on `extra` with `jsonb_path_ops`.

### `page_versions`

Append-only history. Git is not the store, so the database owns "who changed this, when,
and what did it say before".

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `bigint` identity PK | no | — | |
| `page_id` | `uuid` FK → `pages.id` | no | — | `on delete cascade`. |
| `version` | `integer` | no | — | The version being archived — i.e. the number the page *had* before this change. Checked `>= 1`. |
| `body` | `text` | no | — | The body at that version. |
| `header` | `jsonb` | no | `'{}'` | Snapshot of the header fields at that version: `space`, `slug`, `type`, `title`, `description`, `status`, `tags`, `extra`, `generated_by`, `generated_at`, `verified_by`, `verified_at`, `stale_after`, `usage_count`. |
| `changed_by` | `text` | no | — | `current_space()`, or the literal `operator` when there is no JWT (service key, psql, cron). |
| `changed_at` | `timestamptz` | no | `now()` | |

Unique: `(page_id, version)`. Index: `(page_id, version desc)`.

Written only by the `pages_stamp_version` trigger, which is `security definer`. There is
no insert, update or delete policy — nobody can forge a version row and nobody can erase
one.

### `questions`

Every phrasing that has landed on a page. The cheap half of dedupe: a wording seen before
is matched by string equality, with no embedding and no model call.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `bigint` identity PK | no | — | |
| `page_id` | `uuid` FK → `pages.id` | no | — | `on delete cascade`. |
| `text` | `text` | no | — | The question exactly as asked. Checked non-blank. |
| `normalized` | `text` | no | — | The normal form (§7). Checked non-blank. Matching is always on this, never on `text`. |
| `created_at` | `timestamptz` | no | `now()` | |

Unique: `(page_id, normalized)` — which is also the `on_conflict` target for the upsert.
Indexes: `(normalized)`, `(page_id)`.

### `sources`

What a page was built from. When a page goes stale these are rechecked first; if nothing
here moved, `verified_at` is re-stamped and no research runs.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `bigint` identity PK | no | — | |
| `page_id` | `uuid` FK → `pages.id` | no | — | `on delete cascade`. |
| `resource` | `text` | no | — | An external URL, or an internal reference of the form `alex://<space>/<slug>`. Checked non-blank. |
| `title` | `text` | yes | — | |
| `last_modified` | `date` | yes | — | The date the source itself reported, when it reported one. This is what makes re-verification cheap. |
| `created_at` | `timestamptz` | no | `now()` | |

Unique: `(page_id, resource)`. Indexes: `(page_id)`, `(resource)`.

### `asks`

One row per question asked, hit or miss.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `bigint` identity PK | no | — | |
| `question` | `text` | no | — | As asked. |
| `normalized` | `text` | no | — | The normal form (§7). |
| `asked_by` | `text` | yes | — | Who asked. See the caveat in §5.6. |
| `page_id` | `uuid` FK → `pages.id` | yes | — | The page that answered. **Null means a miss.** `on delete set null`. |
| `asked_at` | `timestamptz` | no | `now()` | |

Indexes: `(normalized)`, `(asked_at desc)`, `(page_id) where page_id is not null`, and the
miss-list index `(normalized, asked_at desc) where page_id is null`.

**Rows with a null `page_id` are the miss list** — what the library still needs to learn.
There is no separate log file.

### `grants`

The permission table. Default deny: no row means no access.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `space` | `text` FK → `spaces.id` | no | — | PK part. `on update cascade on delete cascade`. |
| `who` | `text` | no | — | PK part. A username, an agent id such as `agents/hermes`, or `*` meaning everyone. |
| `verbs` | `text[]` | no | `'{}'` | Checked `verbs <@ array['read','write','promote']`. |
| `granted_by` | `text` | yes | — | |
| `granted_at` | `timestamptz` | no | `now()` | |

Primary key `(space, who)`. Index on `(who)`.

Read-only to clients. Handing out access is an operator action with the service key — if
a caller could write this table it could grant itself anything.

### `chunks`

Page bodies cut up by Chonkie and embedded with Ollama `nomic-embed-text` (768 dimensions)
on the Jetson. Derived data: delete it and it rebuilds from `pages`.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `bigint` identity PK | no | — | |
| `page_id` | `uuid` FK → `pages.id` | no | — | `on delete cascade`. |
| `idx` | `integer` | no | — | Position within the page, from 0. Checked `>= 0`. Lets neighbouring chunks be stitched back together. |
| `content` | `text` | no | — | The chunk text. |
| `embedding` | `vector(768)` | yes | — | **Null until the Jetson has embedded it.** Rows with a null embedding are the indexing backlog. |
| `created_at` | `timestamptz` | no | `now()` | |

Unique: `(page_id, idx)`. Indexes: `(page_id, idx)`, and `(page_id) where embedding is null`.

**There is no vector index yet, deliberately.** At a few thousand chunks an exact scan
over `vector(768)` is a few milliseconds and returns exactly the right neighbours; an
HNSW build holds the whole graph in RAM the Pi is already spending on Gitea, SearXNG, the
tunnel and the media stack. The commented-out `create index concurrently chunks_embedding_hnsw
… using hnsw (embedding vector_cosine_ops) with (m = 16, ef_construction = 64)` at the
bottom of `001_schema.sql` is what to run past roughly 5,000 chunks. Its cosine ops match
the `<=>` operator `search_pages()` uses.

### `uploads`

Tracks the two holding areas files come in through. See §9 — and note that the buckets
themselves are not live, so this table is empty on the Pi today. It is **not** the
register of what we have; that is `holdings` in §12.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `bigint` identity PK | no | — | |
| `hash` | `text` | no | — | Content hash. **Unique**, so dropping the same document in twice does not make two pages. |
| `filename` | `text` | no | — | |
| `bucket` | `text` | no | — | Checked `in ('scan', 'pending')`. Which bucket the object is in right now. |
| `status` | `upload_status` | no | `'waiting'` | See §9. |
| `page_id` | `uuid` FK → `pages.id` | yes | — | The page this file produced, once one exists. `on delete set null`. |
| `error` | `text` | yes | — | Why extraction broke. |
| `bytes` | `bigint` | yes | — | Checked `>= 0`. |
| `content_type` | `text` | yes | — | |
| `created_at` | `timestamptz` | no | `now()` | |
| `updated_at` | `timestamptz` | no | `now()` | Maintained by the `uploads_touch_updated_at` trigger. |

Unique: `hash`. Indexes: `(status, created_at)`, `(bucket)`, `(page_id) where page_id is not null`.

RLS is on and there are **no policies at all**, and `anon`/`authenticated` have no table
privileges. This table is operator-only.

---

## 3. Page types and what each needs

| `type` | What it is | `questions` | `sources` | Shelf life |
|---|---|---|---|---|
| `Answer` | Something looked up once and kept. The cache. | yes — client-enforced | **yes — database-enforced** | 30 days |
| `Reference` | Raw material: a crawled page, a converted PDF, a spec | no | yes — not enforced | 6 months |
| `Note` | A person's own thinking | no | no | never |
| `Decision` | A choice that was made, and why | no | optional | 1 year |
| `Person` | A member, agent, or contact | no | optional | 1 year |
| `Project` | An ongoing piece of work | no | optional | 1 year |

### The one rule the database enforces: an Answer must cite something

An `Answer` with no sources is a guess wearing a date. This cannot be a `CHECK` constraint
— the sources live in another table — and it cannot be a plain row trigger, because the
page must exist before a source can reference it. So it is a **deferrable constraint
trigger**, tested once at commit:

| Trigger | On | Fires |
|---|---|---|
| `pages_answer_needs_sources` | `pages`, after insert or update | `deferrable initially deferred` |
| `sources_answer_still_cited` | `sources`, after update or delete | `deferrable initially deferred` |

Both call `alex_assert_answer_has_sources(uuid)`, which re-reads the page by id rather
than trusting `NEW` (by commit time the row may have changed again, or been deleted). It
returns quietly when the page is gone or is not an `Answer`, and otherwise raises:

```
SQLSTATE 23000  integrity_constraint_violation
message: page <uuid> (commons/answers/foo) is an Answer with no sources
hint:    Insert at least one row in sources for this page in the same transaction.
         An Answer with no sources is a guess wearing a date.
```

PostgREST maps `23000` to **HTTP 400**.

The second trigger is the same rule from the other side: deleting the last source of an
existing Answer, or moving it to a different page, fails at commit. Because it is
deferred, a swap — delete the old source, insert the new one — is fine as long as the page
ends the transaction with at least one.

**This has a consequence for anything writing over PostgREST.** Each PostgREST request is
its own transaction, so `POST /pages` with `"type": "Answer"` and nothing else fails at
commit — you cannot insert the sources in a second request, because the first one already
rolled back. Two ways round it:

1. **A database function.** One RPC that inserts the page and its sources in one
   transaction. This is the right answer and it is not written yet.
2. **Create it as something else and re-type it.** `POST /pages` with
   `"type": "Reference"`, then `POST /sources`, then `PATCH /pages?id=eq.<id>` setting
   `"type": "Answer"`. The deferred check runs at the commit of the PATCH, by which point
   the sources exist.

`questions` is **not** enforced by the database — an Answer with no phrasings will save.
`alex_client.py` refuses one on creation, so the rule is client-side today.

---

## 4. Freshness

### Shelf life — `shelf_life(page_type text) returns interval`

Immutable, parallel safe. Takes `text`, not the enum, so callers pass `p.type::text`.

| Page type | Interval |
|---|---|
| `Answer` | `30 days` |
| `Reference` | `6 months` |
| `Person` | `1 year` |
| `Decision` | `1 year` |
| `Project` | `1 year` |
| `Note` | `null` — never expires |
| anything else | `30 days` — an unknown value gets the strictest clock, not permanence |

Two judgement calls, both deliberate. **Answer gets the strictest clock** because an
Answer might be a version number or might be an install procedure, and the type alone
cannot tell which; serving an expired fact is worse than rechecking a how-to too often.
A how-to Answer overrides it by setting `stale_after` explicitly — the seeded JetPack page
does exactly that with a six-month date. **Reference gets 6 months** because the volatile
claim lives in the Answer that cites it; expiring the raw material monthly would empty the
library of its source material with nothing to refill it.

To change any of this, edit the `case` in `003_search.sql`. Nothing else hardcodes a
duration.

### Staleness — `is_stale(p pages) returns boolean`

Stable, parallel safe, `language sql` with no `SET` clause so Postgres inlines it into the
calling query. **Do not rewrite it in plpgsql and do not add `set search_path` to it** —
inlining is what keeps `where not is_stale(p)` from dragging every page's body and
tsvector off disk.

```
if stale_after is not null        -> current_date >= stale_after
elsif shelf_life(type) is null    -> false          (Note: never stale)
else                              -> coalesce(verified_at, generated_at, created_at)
                                       + shelf_life(type) < now()
```

The `coalesce` fallback matters: an AI-written draft has no `verified_at`, and without the
fallback such a page would never expire, which is precisely backwards.

Because it takes the whole row it can be written `is_stale(p)` or `p.is_stale` in any query
over `pages`, and PostgREST exposes it as a computed column (§6.3).

### Expired content is removed, not down-ranked

`search_pages()` filters with:

```sql
where include_stale
   or (not is_stale(p) and p.status <> 'deprecated')
```

A down-ranked wrong answer is still a wrong answer once it is in the context window.
Deprecated pages ride the same switch for the same reason: "no longer true" is the same
hazard as "expired".

`include_stale => true` is the librarian's escape hatch — it is how the re-verify job
finds pages that need rechecking and how a person looks at what expired. **Nothing on the
serving path should pass it.** `ask()` passes it only on its third and last attempt, and
marks the result `freshness = 'stale'` when it does.

---

## 5. Spaces, grants and row level security

Permissions are enforced in Postgres, not in a service, so a bug in the API, the Discord
bot or an agent's tool call cannot leak a private space.

### 5.1 Where identity comes from

**The JWT claim is `alex_space`.** Its value is the caller's own space id, exactly as it
appears in `spaces.id` — for example `people/pirateben` or `agents/hermes`.

`current_space()` reads it from two places, in order:

1. a top-level claim — `{"alex_space": "agents/hermes"}`
2. inside `app_metadata` — `{"app_metadata": {"alex_space": "agents/hermes"}}`

The second form is there because `app_metadata` is where Supabase would have carried it —
server-controlled, reaching the token through a custom access token hook. That is not what
runs; with no PostgREST in front, the claim is set by hand for a transaction:

```sql
set local request.jwt.claims = '{"alex_space":"people/pirateben"}';
```

**`user_metadata` is never read**, because a user can edit it and must not be able to
rename themselves into someone else's space.

The value is shape-checked against `^(people|agents)/[a-z0-9][a-z0-9._-]*$` — one slash,
no path tricks. Anything that fails is treated as *no identity at all*. Without that
check a token claiming `people/agents/hermes` would strip to the principal
`agents/hermes` and collect Hermes' grants.

No claim means no identity, which means the commons and nothing else.

`alex_current_principal()` is the same caller spelled the way `grants.who` and
`spaces.owner` spell it: `people/ben` → `ben`, `agents/hermes` → `agents/hermes`. One
grant row therefore works whichever form was written.

### 5.2 The verbs

| Verb | Allows |
|---|---|
| `read` | The page may appear in search results and be fetched |
| `write` | Create and update pages in this space |
| `promote` | Publish a page into the commons as `stable` |

`who = '*'` means everyone, including callers with no token. The seed grants
`('commons', '*', {read})`.

**Accuracy note:** `promote` is accepted by the `verbs` check constraint and is in the
seed data, but **no RLS policy in `002_rls.sql` consults it**. Today the enforcement that
matters is the force-draft trigger (§5.5): an agent cannot set `stable` at all, and anyone
with `write` on a space can. A policy that reads `promote` is still to be written.

### 5.3 The permission functions

All `security definer` except `current_space()` and `alex_current_principal()` (which are
plain `stable` SQL) — they read `grants` and `spaces`, both of which have RLS of their
own, and a policy querying an RLS-protected table through the caller's own permissions
would recurse. All are granted `execute` to `public`.

| Function | Returns true when |
|---|---|
| `current_space()` | — returns the caller's space id, or null |
| `alex_current_principal()` | — returns the caller as `grants.who` spells it |
| `alex_has_verb(space, verb)` | the caller owns the space, **or** a `grants` row for that space names them (`who` = `*`, their space id, or their principal) and carries the verb |
| `alex_can_read(space)` | space is `commons`, **or** it is the caller's own space, **or** `alex_has_verb(space,'read')` |
| `alex_can_write(space)` | it is the caller's own space **and not** `commons`, **or** `alex_has_verb(space,'write')` |
| `alex_page_readable(page_id)` | the page exists and `alex_can_read(page.space)` |
| `alex_page_writable(page_id)` | the page exists and `alex_can_write(page.space)` |

Owning a space carries every verb, always. That is how a person keeps control of the agent
spaces they created.

Writing to the commons is never implied by identity — it always needs a grant. A token
claiming `alex_space: commons` gets nothing extra, which is the point.

### 5.4 The policies

RLS is enabled on all nine tables. `FORCE ROW LEVEL SECURITY` is deliberately **not**
used: the table owner must stay exempt or the `security definer` helpers and the history
trigger stop working. `service_role` bypasses everything by role attribute — treat it as
the operator and never hand it to an agent.

| Table | Operation | Policy | Condition |
|---|---|---|---|
| `pages` | select | `pages_read_commons` | `space = 'commons'` |
| | select | `pages_read_own` | `space = current_space()` |
| | select | `pages_read_granted` | `alex_has_verb(space,'read')` |
| | insert | `pages_insert_own` | `space = current_space() and space <> 'commons'` |
| | insert | `pages_insert_granted` | `alex_has_verb(space,'write')` |
| | update | `pages_update_own` | using **and** with check: `space = current_space() and space <> 'commons'` |
| | update | `pages_update_granted` | using **and** with check: `alex_has_verb(space,'write')` |
| | delete | *none* | pages are deprecated, never hard-deleted |
| `chunks` | select | `chunks_read` | `alex_page_readable(page_id)` |
| | write | *none* | derived data; the indexer uses the service key |
| `questions` | select | `questions_read` | `alex_page_readable(page_id)` |
| | insert / update | `questions_insert` / `questions_update` | `alex_page_writable(page_id)` |
| `sources` | select | `sources_read` | `alex_page_readable(page_id)` |
| | insert / update | `sources_insert` / `sources_update` | `alex_page_writable(page_id)` |
| `page_versions` | select | `page_versions_read` | `alex_page_readable(page_id)` |
| | write | *none* | written only by the trigger |
| `asks` | select | `asks_read` | `asked_by = current_space()` |
| | insert | `asks_insert` | `asked_by = current_space() and (page_id is null or alex_page_readable(page_id))` |
| `spaces` | select | `spaces_read` | `alex_can_read(id)` |
| | write | *none* | operator only |
| `grants` | select | `grants_read` | `alex_can_read(space) or who = current_space() or who = alex_current_principal()` |
| | write | *none* | operator only — this is the important one |
| `uploads` | — | *none at all* | operator only |

Multiple `select` policies on `pages` are permissive and OR together.

The update policies check the row **before and after**, so a page cannot be dragged out of
your space into one you may not write, or the other way round.

The single `chunks_read` line is what stops a similarity search returning text from a
space the caller cannot see: the vector scan never gets the row, so there is nothing to
filter out later and nothing to forget to filter.

### 5.5 Write triggers

Two `before` triggers on `pages`, both `enable always` so they fire even under
`session_replication_role = 'replica'`. **Postgres fires `before` triggers in alphabetical
order and that ordering is load-bearing** — `pages_force_agent_drafts` must run before
`pages_stamp_version` so the forced status is what gets compared and recorded. `f` sorts
before `s`. Do not rename either without checking.

`alex_page_content_changed(old, new)` is the shared definition of "this is a real change":
true when any of `space`, `slug`, `type`, `title`, `description`, `body`, `status`, `tags`,
`extra`, `stale_after` differ. Counters, verification stamps and `updated_at` are not
content — an ask that increments `usage_count` must not create a version row or demote a
stable page.

| Trigger | Function | Does |
|---|---|---|
| `pages_force_agent_drafts` | `alex_force_agent_drafts()` | No-op unless `current_space()` starts with `agents/`. On insert, forces `status = 'draft'`. On update, forces `draft` if the content changed, otherwise restores `old.status` — an agent can neither raise nor lower it by bumping a counter. |
| `pages_stamp_version` | `alex_stamp_page_version()` | `security definer`. Insert: `version := 1` whatever was sent, `updated_at := now()`. Update: `updated_at := now()`; if content did not change, `version := old.version` and stop; otherwise `version := old.version + 1` and insert the previous row into `page_versions`. |
| `uploads_touch_updated_at` | `alex_touch_updated_at()` | Stamps `uploads.updated_at`. |

The history row records `changed_by = coalesce(current_space(), 'operator')` — inside a
`security definer` function the database role is always the table owner, so recording that
would be useless.

An agent can never produce a stable page. Not "should not" — cannot. It does not matter
whether the agent lied, guessed, or found a bug in the API.

### 5.6 Table privileges

RLS narrows what a role can reach; it does not grant anything. These are the outer bound
for `anon` and `authenticated` (applied only if those roles exist, so the file also works
on plain Postgres):

| Table | `anon` and `authenticated` get |
|---|---|
| `pages` | select, insert, update |
| `questions` | select, insert, update |
| `sources` | select, insert, update |
| `asks` | select, insert |
| `page_versions` | select |
| `chunks` | select |
| `spaces` | select |
| `grants` | select |
| `uploads` | nothing |

No `delete` anywhere.

**Known inconsistency in the ask log.** `002_rls.sql` writes the `asks` policies against
`current_space()` (`people/ben`, `agents/hermes`). `003_search.sql` defines a separate
`current_principal()` — only if `002` has not already defined one, and it has not — which
reads the `principal`, `email` then `sub` claims and falls back to `current_user`. `ask()`
stamps `asked_by` with *that*. Because the write goes through the `security definer`
helper `internal_record_ask()`, RLS does not block it, but the row will usually not
satisfy `asks_read` and the caller will not see their own ask back. Rows written directly
by `alex_client.py` use `ALEX_SPACE`, which does match. Pick one namespace before this
goes live.

---

## 6. The REST surface

> **Not live.** PostgREST is not installed on the Pi. Everything in this section is the
> target interface; today the same calls are made as SQL at a `psql` prompt. Nothing in
> the schema changes when PostgREST arrives — it sets the same `alex_space` claim that
> §5.1 describes, and RLS does the rest.

Agents talk to PostgREST directly. The Alex service — the ask loop with research behind it
— is a later layer in front of the same database.

Base URL is the PostgREST root plus `/rest/v1`. Every request carries:

```
apikey: <ALEX_KEY>
Authorization: Bearer <ALEX_KEY>
Accept: application/json
```

`POST` and `PATCH` need `Prefer: return=representation` to get rows back; without it
PostgREST returns `201`/`204` and an empty body.

### 6.1 Ask — `POST /rpc/ask`

```http
POST /rest/v1/rpc/ask
Content-Type: application/json

{ "q": "How do I flash JetPack on the Jetson?" }
```

`200 OK` — always exactly one row, so a caller can always read `freshness`:

```json
[
  {
    "page_id": "4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94",
    "space": "commons",
    "slug": "answers/jetpack-flash-orin-nano",
    "type": "Answer",
    "title": "How to flash JetPack 6.2 to the Orin Nano",
    "description": "The SD card image path, not the SDK Manager bridge route.",
    "body": "The Orin Nano dev kit already ships with JetPack 6 firmware, so write…",
    "status": "stable",
    "verified_at": "2026-07-27T00:00:00+00:00",
    "stale_after": "2027-01-27",
    "freshness": "fresh",
    "matched_by": "phrasing",
    "score": 1
  }
]
```

A miss returns one row with every page column null:

```json
[
  {
    "page_id": null, "space": null, "slug": null, "type": null, "title": null,
    "description": null, "body": null, "status": null, "verified_at": null,
    "stale_after": null, "freshness": "miss", "matched_by": null, "score": null
  }
]
```

`freshness` is `fresh` | `stale` | `miss`; `matched_by` is `phrasing` | `search` | null.

- **fresh** — the body may go to a model as-is, cited.
- **stale** — the page is returned, but the caller **must** re-verify before using it.
  Compare its `sources` rows first; if nothing moved, re-stamp `verified_at` and it becomes
  fresh with no research.
- **miss** — research it, write a page, and the null-`page_id` row this call just logged
  drops off the miss list.

`ask()` does no research and calls no model. It also does **not** append the phrasing to
the page: a search hit is a guess about which page answers the question, and binding that
wording to that page permanently is a stronger claim than a fuzzy match earns. Call
`record_phrasing()` once you have actually served the page.

### 6.2 Search — `POST /rpc/search_pages`

```http
POST /rest/v1/rpc/search_pages
Content-Type: application/json

{ "q": "flash jetpack orin nano", "want_types": ["Answer"], "include_stale": false }
```

`200 OK`:

```json
[
  {
    "id": "4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94",
    "space": "commons",
    "slug": "answers/jetpack-flash-orin-nano",
    "type": "Answer",
    "title": "How to flash JetPack 6.2 to the Orin Nano",
    "description": "The SD card image path, not the SDK Manager bridge route.",
    "status": "stable",
    "snippet": "…write the **JetPack** 6.2 SD card image straight to the card…",
    "verified_at": "2026-07-27T00:00:00+00:00",
    "stale_after": "2027-01-27",
    "stale": false,
    "usage_count": 3,
    "text_score": 1,
    "vector_score": 0,
    "score": 0.4
  }
]
```

`text_score` and `vector_score` are the per-arm normalised values; `score` is the fused
one. **`score` is only meaningful against the other rows of the same call.** With no
embedding the vector arm is empty, so the best possible score is `w_text` = 0.40. Do not
build a quality threshold on it.

### 6.3 Plain table reads

Everything else is ordinary PostgREST against the tables, filtered by RLS.

One page with its sources and phrasings:

```
GET /rest/v1/pages
    ?select=id,space,slug,type,title,description,body,status,tags,extra,
            generated_by,generated_at,verified_by,verified_at,stale_after,
            usage_count,version,created_at,updated_at,
            sources(resource,title,last_modified),questions(text)
    &space=eq.commons
    &slug=eq.answers/jetpack-flash-orin-nano
    &limit=1
```

Never select `search` — it is a large generated tsvector and no use to a caller.

Full-text without the RPC (what the client falls back to):

```
GET /rest/v1/pages?select=…&search=wfts(english).flash%20jetpack&order=usage_count.desc
```

`is_stale` is exposed as a **computed column**, because it takes the `pages` row type:

```
GET /rest/v1/pages?select=slug,title,is_stale&is_stale=is.false
```

The review queue — everything an AI wrote, waiting for a person:

```
GET /rest/v1/pages?select=space,slug,title,updated_at&status=eq.draft&order=updated_at.desc
```

The miss list — what keeps getting asked that Alex cannot answer:

```
GET /rest/v1/asks?select=question,normalized,asked_by,asked_at&page_id=is.null&order=asked_at.desc
```

The librarian's queue — expired, most-asked first (needs `include_stale`, or the computed
column):

```
GET /rest/v1/pages?select=space,slug,verified_at,usage_count&is_stale=is.true&order=usage_count.desc
```

### 6.4 Writing

Create a non-Answer page:

```http
POST /rest/v1/pages
Prefer: return=representation
Content-Type: application/json

{
  "space": "agents/hermes",
  "slug": "references/jetson-linux-release-notes",
  "type": "Reference",
  "title": "Jetson Linux 36.4 release notes",
  "description": "Captured 2026-07-27.",
  "body": "…markdown…",
  "tags": ["jetson"],
  "extra": {"resource": "https://developer.nvidia.com/embedded/jetson-linux"},
  "generated_by": "agents/hermes",
  "generated_at": "2026-07-27T09:31:00Z"
}
```

Do not send `status` (the trigger overwrites it for agents anyway), `version` (forced to 1)
or `search`. For an `Answer`, see the transaction problem in §3.

Attach sources, idempotently:

```http
POST /rest/v1/sources?on_conflict=page_id,resource
Prefer: resolution=merge-duplicates,return=minimal

[{"page_id": "…", "resource": "https://developer.nvidia.com/embedded/jetpack",
  "title": "JetPack SDK — SD Card Image downloads", "last_modified": "2026-06-02"}]
```

Update with optimistic locking — filter on the version you read:

```http
PATCH /rest/v1/pages?id=eq.<uuid>&version=eq.4
Prefer: return=representation

{"body": "…", "title": "…", "updated_at": "2026-07-27T10:00:00Z"}
```

An empty array back means either someone else got there first **or** RLS refused the
update. Re-read and compare `version` to tell them apart.

Teach a page a wording:

```http
POST /rest/v1/rpc/record_phrasing
{ "page_id": "4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94", "phrasing": "how to flash the orin nano" }
```

`200` with body `true` the first time, `false` on a duplicate, a blank phrasing, or a page
the caller cannot read. The last of those is silent on purpose — a distinguishable error
would confirm that a page exists in a space the caller has no grant on.

Deprecate — never delete:

```http
PATCH /rest/v1/pages?id=eq.<uuid>
{"status": "deprecated",
 "extra": {"deprecated_reason": "NVIDIA withdrew the 6.2 image", "deprecated_by": "pirateben"}}
```

`extra` is replaced wholesale by PATCH, so read it first and merge.

### 6.5 Error cases

| Situation | HTTP | SQLSTATE / code | Body |
|---|---|---|---|
| Missing or wrong API key | 401 | — | `{"message":"No API key found in request"}` |
| RLS refuses an **insert** | 403 | `42501` | `new row violates row-level security policy for table "pages"` |
| No table privilege (e.g. `uploads`) | 403 | `42501` | `permission denied for table uploads` |
| RLS refuses a **select** | 200 | — | `[]` — silence, not an error. An empty result is never proof a topic is absent from the library. |
| RLS refuses an **update** | 200 / 204 | — | `[]` — indistinguishable from a lost version race. |
| Duplicate `(space, slug)` | 409 | `23505` | `duplicate key value violates unique constraint "pages_space_slug_key"` |
| Answer with no sources | 400 | `23000` | `page <uuid> (commons/answers/foo) is an Answer with no sources` + the hint |
| Blank title, negative `usage_count`, bad slug | 400 | `23514` | `new row for relation "pages" violates check constraint …` |
| Value outside an enum | 400 | `22P02` | `invalid input value for enum page_type: "answer"` |
| RPC not found — `003_search.sql` not applied, or wrong argument names | 404 | `PGRST202` | `Could not find the function public.search_pages(…)` |
| Deleting a page | 403 | `42501` | no delete privilege and no delete policy — deprecate instead |

Two of these deserve repeating, because they are how a caller gets quietly wrong answers:
**a refused select looks like an empty library**, and **a refused update looks like a lost
race**.

---

## 7. Question normalisation — the one rule

Stated once, here, authoritatively. The SQL and every client must agree byte for byte; the
moment they drift, phrasings recorded by one side stop being found by the other and the
library quietly re-researches things it already knows.

1. Lowercase.
2. Every run of characters that is not a letter or a digit becomes **one space**
   (`[^[:alnum:]]+` → `' '`).
3. Trim leading and trailing space.

That is all. No stemming, no stopword removal, no accent folding, no reordering. Anything
cleverer has to be reimplemented identically in every client. Fuzzy matching is
`search_pages()`'s job.

```sql
create function normalize_question(q text) returns text
language sql immutable parallel safe as $$
  select btrim(regexp_replace(lower(coalesce(q, '')), '[^[:alnum:]]+', ' ', 'g'))
$$;
```

```python
import re
def normalize_question(q: str) -> str:
    return re.sub(r"[\W_]+", " ", q.lower(), flags=re.UNICODE).strip()
```

**Underscore is punctuation here.** `[:alnum:]` excludes it and Python's `\w` includes it,
which is why the Python pattern spells it out. `alex_client.py` implements the same rule
with a character loop over `str.isalnum()`, and uses `str.lower()` rather than
`str.casefold()` because Postgres `lower()` is not a case fold either.

Worked examples — these are the values in `004_seed.sql`:

| Asked | Normalised |
|---|---|
| `how do I flash JetPack on the Jetson?` | `how do i flash jetpack on the jetson` |
| `Jetson Orin Nano SD image` | `jetson orin nano sd image` |
| `  What JetPack version, for the Orin Nano?? ` | `what jetpack version for the orin nano` |
| `JetPack 6.2 on the orin-nano` | `jetpack 6 2 on the orin nano` |

Known wart, accepted: version numbers get split. Both sides of every comparison apply the
same rule, so exact matching still works; it only makes the normal form uglier to read.

There is a second normalisation rule, for URLs rather than questions, with exactly the
same discipline and the same failure mode. It is stated once in §12.3 and nowhere else.

---

## 8. The functions in `003_search.sql`

All are `security invoker` — row level security from `002_rls.sql` runs as the caller, and
nothing here re-implements a permission check. **Nothing in this file may be made
`security definer`** without turning RLS off for every caller. The two `internal_*`
helpers are the sole exception and are documented as such.

The calling role's `search_path` must include the `extensions` schema, because pgvector's
`<=>` lives there. Supabase's default roles have it already; on the `alex-db` container
the extension is installed into `public`, so the default `search_path` covers it. Do not
rely on either — say `set search_path = public, extensions` in any role you create.

| Function | Volatility | Returns |
|---|---|---|
| `normalize_question(q text)` | immutable | `text` |
| `shelf_life(page_type text)` | immutable | `interval` (null = never) |
| `is_stale(p pages)` | stable | `boolean` |
| `current_principal()` | stable | `text` — created only if `002` did not already define it |
| `search_pages(q text, q_embedding vector(768) = null, want_types text[] = null, include_stale boolean = false)` | stable | `setof` 15 columns |
| `ask(q text)` | volatile | `setof` 13 columns, always exactly one row |
| `record_phrasing(page_id uuid, phrasing text)` | volatile | `boolean` |
| `internal_record_ask(p_page_id uuid, p_question text, p_normalized text, p_asked_by text)` | volatile, **definer** | `void` |
| `internal_append_phrasing(p_page_id uuid, p_text text, p_normalized text)` | volatile, **definer** | `boolean` |

Argument names are part of the interface — PostgREST passes arguments by name.

### `search_pages` — arguments

| Argument | Meaning |
|---|---|
| `q` | The question or keywords. Parsed with `websearch_to_tsquery`, so quoted phrases and `-negation` from a user work. Empty or stopword-only input yields a null tsquery rather than one that matches nothing, so the vector arm can still run alone. |
| `q_embedding` | 768-dim `nomic-embed-text` vector of `q`, or null. **Null means full-text only**, which is the entire behaviour until the Jetson is flashed and chunks have embeddings. |
| `want_types` | Restrict to these page types, or null for all. |
| `include_stale` | Keep stale and deprecated pages. Default false. Librarian only. |

### `search_pages` — returned columns

`id`, `space`, `slug`, `type`, `title`, `description`, `status`, `snippet`, `verified_at`,
`stale_after`, `stale`, `usage_count`, `text_score`, `vector_score`, `score`.

`snippet` is `ts_headline` over the first 4 KB of the body with `StartSel="**"`,
`StopSel="**"`, at most 2 fragments of 8–24 words; when there is no tsquery it falls back
to the first 240 characters of `description` or `body`.

### How the two arms are fused

The arms produce numbers that are not comparable. `ts_rank_cd` is unbounded and its scale
depends on the query. Cosine similarity is bounded but compressed — `nomic-embed-text`
gives unrelated text roughly 0.4 to 0.5, so the interesting range is narrow and its bottom
is not zero.

Each arm is therefore divided by the best value it produced *for this query* — "how good
is this compared to the best thing this arm found" — and the two are combined with fixed
weights. A page found by only one arm scores zero on the other and is penalised
accordingly, which is intended: agreement between keyword and meaning is the strongest
signal either gives.

| Knob | Value | Why |
|---|---|---|
| `w_text` | 0.40 | Full-text weight |
| `w_vector` | 0.60 | Slightly ahead, because the common failure is "same question, different words" — the half full-text cannot do |
| `min_vector_similarity` | 0.50 | Floor on the vector arm. Without it a query with no real neighbours still produces a "best" chunk, which normalises to 1.0 and looks excellent. A first guess; raise it once there are real numbers. |

Each arm caps at 200 candidates (a literal, a plan shape, not a knob); the final result is
capped at 20 rows. Only small columns are carried through scoring — body and tsvector stay
on disk until the final twenty rows are known, which on a Pi is the difference between
detoasting twenty pages and detoasting two hundred.

Tune the three numbers in the `k` CTE. Nothing else depends on them.

### `ask` — the loop as far as SQL takes it

1. Normalise. Empty normal form → return a `miss` row immediately, without logging.
2. Exact phrasing: `questions.normalized = <normal form>`, joined through `pages` so RLS
   still decides, ordered by `usage_count desc, updated_at desc`. Sets
   `matched_by = 'phrasing'`, `score = 1.0`. **This is the path most asks should take** —
   one index scan, no ranking, no embedding, no tokens.
3. Otherwise `search_pages(q => q)`, fresh only. No embedding is passed: generating one
   needs a round trip to Ollama on the Jetson, which is the service's call to make, not
   something a SQL function should block on. **A service that already has an embedding
   should call `search_pages()` directly.**
4. Otherwise `search_pages(q => q, include_stale => true)`. Without this step a page whose
   date has passed is invisible, every stale page looks like a miss, and the cheap
   "recheck its sources, nothing moved, re-stamp" path could never fire.
5. Log the ask via `internal_record_ask()`; on a hit, `usage_count += 1`.

Returned columns: `page_id`, `space`, `slug`, `type`, `title`, `description`, `body`,
`status`, `verified_at`, `stale_after`, `freshness`, `matched_by`, `score`.

A hit that vanishes between the search and the re-read is logged and returned as a miss,
rather than returning half a row.

### The two internal helpers

Both are `security definer`, both deliberately tiny, and they are **the only place in Alex
where RLS is bypassed**. The reason: a caller with read access to a space has no write
access to it, and logging an ask and bumping `usage_count` are bookkeeping the library does
to itself, not something the reader asked to write. Under plain RLS the `UPDATE` would
match zero rows and every counter would stay at zero.

They return nothing readable and touch three columns between them. **Do not add a `SELECT`
to either.**

Accepted with eyes open: an authenticated caller who calls them directly instead of through
`ask()` can put a false name in `asks.asked_by`, inflate `usage_count` on a page id they
guessed, or attach a phrasing to a page they cannot read. The worst of that is a wrong
re-verification order and a noisy log. Nothing leaks, because nothing is returned.

They also depend on `002_rls.sql` **not** using `force row level security` on `pages`,
`asks` or `questions`. It does not.

### Execute grants

| Role | Gets |
|---|---|
| `anon` | `normalize_question`, `shelf_life`, `is_stale`, `search_pages` |
| `authenticated`, `service_role` | those, plus `ask`, `record_phrasing`, and the two `internal_*` helpers (which `ask()` needs, being invoker) |

`PUBLIC` is revoked from both `internal_*` functions everywhere, Supabase or not. `anon`
gets the read-only functions only — an unauthenticated caller should not be able to grow
the `asks` table.

---

## 9. Storage buckets

> **Not live.** These were designed as Supabase Storage buckets, and plain Postgres has
> no Storage service. Nothing has replaced them yet, so `uploads` is empty and the intake
> job does not exist. Two directories on the Pi plus the same table is the obvious
> replacement. Do not confuse this with §12, which is running and answers a different
> question — this is *files arriving to be read*, §12 is *files we already have*.

Exactly two, and they are the only files intake owns. Neither is a source of truth.

| Bucket | Holds |
|---|---|
| `scan` | Dropped in, waiting to be read |
| `pending` | Failed extractions, and anything held back on purpose — "don't delete yet, we might need to fix it" |

**Nothing in `pending` is ever auto-deleted.** The list only shrinks when a person deals
with an item.

`pending` is not the same queue as `status = 'draft'` pages, and the two get confused
constantly: `pending` is *files*, drafts are *knowledge*.

### Lifecycle of an upload

| Step | `bucket` | `status` | Other columns |
|---|---|---|---|
| Object lands in `scan`; intake job inserts a row | `scan` | `waiting` | `hash`, `filename`, `bytes`, `content_type` |
| Intake picks it up | `scan` | `processing` | |
| Extraction succeeds, a page is written | `scan` | `done` | `page_id` set |
| Extraction fails; object moved to `pending` | `pending` | `failed` | `error` set |
| A person parks it | `pending` | `held` | |

`hash` is unique, so dropping the same document in twice does not produce two pages.

`uploads` has RLS on with no policies and no table privileges for `anon` or
`authenticated`: a file sitting in a bucket has not been read yet, so it has no space and
no owner to check against. The intake job on the Pi runs with the service key.

The buckets themselves are a separate access-control surface — policies on
`storage.objects` — and are **not** configured by any file in `library/sql/`.

---

## 10. OKF compatibility

Alex stays [Open Knowledge Format](https://github.com/GoogleCloudPlatform/knowledge-catalog/blob/main/okf/SPEC.md)
v0.2 conformant. OKF requires exactly one header field, `type`, and forbids a consumer from
rejecting a bundle over unknown extra keys. Alex keeps the standard fields as columns and
puts everything else in `extra`, so nothing is dropped and a conformant bundle can be
exported at any time.

| OKF header field | Where it lives |
|---|---|
| `type` | `pages.type` (enum) |
| `title` | `pages.title` |
| `description` | `pages.description` |
| `tags` | `pages.tags` (`text[]`) |
| `status` | `pages.status` (enum) |
| `sources[]` | `sources` table — one row per entry, `resource` / `title` / `last_modified` |
| `generated.by` / `generated.at` | `pages.generated_by` / `pages.generated_at` |
| `verified.by` / `verified.at` | `pages.verified_by` / `pages.verified_at` |
| `stale_after` | `pages.stale_after` (`date`) |
| `resource` | `extra.resource` |
| `supersedes` | `extra.supersedes` |
| `author`, any other key | `extra.<key>` |
| *(Alex addition)* `questions[]` | `questions` table — `text` is the phrasing, `normalized` is the match key |
| *(Alex addition)* `usage_count` | `pages.usage_count` |
| body | `pages.body`, markdown |
| file path | `pages.space` + `/` + `pages.slug` |

### Exporting a conformant bundle

One file per page at `<space>/<slug>.md`: YAML front matter built from the columns above,
then `body`. `page_versions.header` already stores exactly that shape, and `004_seed.sql`
shows the nested form (`'generated', jsonb_build_object('by', …, 'at', …)`), so the export
is a projection, not a translation.

Rules for the export:

- Only `type` is required in the front matter; omit columns that are null rather than
  emitting `null`.
- `extra` keys are spliced in at the top level, not nested under `extra`.
- Links in the body are standard markdown and absolute from the top of the library —
  `/commons/answers/foo`, or `/commons/answers/foo.md` inside an exported bundle.
  Relative links are legal but discouraged — they break when a page moves.
- **Wikilinks (`[[name]]`) are not OKF and are never written.** The editor may offer `[[`
  autocomplete for typing speed and writes out a real markdown link; that is the only place
  the two-bracket syntax exists.
- Internal `sources.resource` values use the `alex://<space>/<slug>` form; rewrite them to
  the exported path if the bundle needs to stand alone.

An export is a copy, not a checkpoint. The database is the store.

---

## 11. Conformance

Split into what the database already refuses and what a validator must check on top. A
validator that duplicates the first list is harmless; one that skips the second is not
doing anything.

### Enforced by the schema — you cannot get this wrong

| Rule | How |
|---|---|
| `type` is one of the six | `page_type` enum |
| `title` is non-blank | check constraint |
| `status` is one of the three | `page_status` enum |
| One page per `(space, slug)` | unique constraint |
| `slug` and `spaces.id` are lowercase and path-safe | check constraints |
| `usage_count >= 0`, `version >= 1` | check constraints |
| `grants.verbs` ⊆ {read, write, promote} | check constraint |
| `uploads.bucket` ∈ {scan, pending} | check constraint |
| One `uploads` row per content hash | unique constraint |
| No duplicate phrasing per page | unique `(page_id, normalized)` |
| No duplicate source per page | unique `(page_id, resource)` |
| An `Answer` has at least one source | deferrable constraint trigger |
| An agent write is a draft | `pages_force_agent_drafts` |
| Every content change writes history | `pages_stamp_version` |
| A page in a space you cannot read is invisible | row level security |

### A validator must check

1. **Every `Answer` has at least one row in `questions`.** The database does not enforce
   this; only the Python client does, and only on creation.
2. **`questions.normalized` equals `normalize_question(questions.text)`** for every row.
   A drifted client is invisible until the cache stops hitting.
   ```sql
   select id, text, normalized from questions
   where normalized <> normalize_question(text);
   ```
3. **Same for `asks.normalized`.**
4. **Every `sources.resource` is a parseable URI** — an absolute URL, or
   `alex://<space>/<slug>` naming a space that exists.
5. **`generated_at` and `verified_at` are set together with their `_by` column.** A date
   with no name, or a name with no date, is half a stamp.
6. **`verified_at` is not in the future** and not before `created_at`.
7. **Every space referenced by a page exists** and has a non-empty `owner`. (The FK covers
   existence; the owner is the part a validator adds.)
8. **No page has a `stale_after` earlier than its `verified_at`** — that is a page born
   expired, almost always a bad shelf-life key.
9. **Body links resolve.** Report broken cross-links; do **not** fail the page for them.
10. **No wikilinks in any body.**
11. **`extra` has no key that shadows a column** (`title`, `status`, `body`, …). A shadowed
    key is silently ignored on export and is a sign of a confused writer.
12. **Every `Answer` in `commons` with `status = 'stable'` has a `verified_by` that is a
    person**, not an `agents/…` id. The trigger stops an agent setting `stable`; this
    catches a stamp that got copied.

### Must never fail a page

Unknown keys in `extra`, a missing `description`, missing `tags`, a broken cross-link, a
`draft` with no `verified_at`, a `Note` with no sources, an empty `body`.

Only two of the rules above come from OKF: a page must have a `type`, and a reader must
not reject a page over unknown extra keys. Everything else on this list is ours.

---

## 12. What we already have — `005_inventory.sql`

Sections 1 to 11 describe the library of pages. This one describes the layer underneath
it: a record of the actual **things** on the machines, and of every URL anything has ever
fetched.

It exists because the Pi runs Sonarr, Radarr, qBittorrent, jdownloader, Immich and
Jellyfin, and none of them knows what the others already pulled. It answers three
questions, each with one index lookup, and each is meant to be as usable by a person at a
`psql` prompt as by an agent over an API:

| Question | Call |
|---|---|
| Do we already have this exact file? | `have_we_got('<sha256>')` |
| Have we already pulled this URL? | `have_we_fetched('<url>')`, and `should_fetch()` to decide |
| What have we got, and where is it? | `select * from inventory` |

Two unique constraints are the whole mechanism — `holdings.sha256` and
`fetches.url_normalized`. Everything else in this section is convenience around them.

`005` is separate from §9 and the two are constantly confused. §9 is **files arriving to
be read**, and is not live. §12 is **files we already hold anywhere in the fleet**, and is
running.

### 12.1 Tables

#### `holdings`

One row per distinct thing we have. Content addressed: the identity of a holding is its
bytes and nothing else — not its filename, not its path, not which app pulled it. The
same film ripped twice under two names is one row.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `uuid` PK | no | `gen_random_uuid()` | |
| `sha256` | `text` | no | — | Lowercase hex, checked `~ '^[0-9a-f]{64}$'`. **Unique.** The dedupe key and the only identity a holding has. Without the case check the same file recorded as `ABC…` and `abc…` would be two rows. |
| `size_bytes` | `bigint` | yes | — | Checked `>= 0`. |
| `media_type` | `text` | yes | — | Mime type, when something knows it. |
| `kind` | `holding_kind` | no | `'other'` | Rough class for browsing. `'other'` means nobody said, which is why a later caller is allowed to fill it in. |
| `title` | `text` | yes | — | What a person would call it — usually the filename it arrived under. |
| `first_seen_at` | `timestamptz` | no | `now()` | Never moves. |
| `last_seen_at` | `timestamptz` | no | `now()` | Last time anything confirmed this exists. |
| `page_id` | `uuid` FK → `pages.id` | yes | — | The Reference page made from this, once one exists. `on delete set null`. Null means we hold the bytes and nothing has read them. |
| `extra` | `jsonb` | no | `'{}'` | Anything a scanner knows that has no column: duration, page count, resolution, which app pulled it, a torrent infohash. Kept, never rejected. Merged, not replaced, on re-record. |

Unique: `sha256`. Indexes: `(kind)`, `(last_seen_at desc)`, `(size_bytes desc nulls last)`
— "what is eating the disk" — `(page_id) where page_id is not null`, and
`(lower(title) text_pattern_ops) where title is not null`. That last one is prefix
matching only: `where lower(title) like 'ubuntu%'` is an index scan whatever the database
collation is, which is the trade for not installing `pg_trgm` on the Pi.

**Relationship to `uploads` (§2, §9).** `uploads` is a queue, one machine wide, tracking
the two intake areas. `holdings` is the register of everything we hold anywhere. A file
arriving through `scan` should get a row in both — the intake job calls `record_holding()`
with the same digest. They are deliberately **not** joined by a foreign key, because
`uploads.hash` has no format check and predates `005`, so it is not guaranteed to be a
sha256 at all. Check before backfilling:

```sql
select count(*) from uploads where hash !~ '^[0-9a-f]{64}$';   -- want 0
```

#### `holding_locations`

Where each holding actually is. The same file on two disks is **one** holding with **two**
locations. This is the half of the design that lets the library see what we have: the
holding says what it is, the location says where to go and get it.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `bigint` identity PK | no | — | |
| `holding_id` | `uuid` FK → `holdings.id` | no | — | `on delete cascade`. |
| `host` | `text` | no | — | The machine as a person names it: `plabs-pi`, `zeus`, `jetson`. **Not an IP** — addresses move and this has to still read correctly in a year. Checked non-blank. |
| `path` | `text` | no | — | Absolute path on that host. Stored as given, case preserved. Checked non-blank. |
| `discovered_at` | `timestamptz` | no | `now()` | |
| `last_checked_at` | `timestamptz` | no | `now()` | |
| `present` | `boolean` | no | `true` | False means we looked and it was gone. |

Unique: `(host, path)` — **not** `(holding_id, host, path)`. A path holds exactly one thing
at a time, so when the file at a path is replaced the row *moves* to the new holding rather
than a second row appearing. That is the correct reading of "the file at `/data/x.iso`
changed", and `record_holding()` does it on conflict.

A location that has gone keeps its row on purpose. "We used to have this and it went" is
worth more than a clean table, and deleting the row invites a sweeper re-discovering the
gap and downloading it again.

Indexes: `(holding_id)`, and `(host, last_checked_at desc) where not present` — the gone
list, partial so it stays the size of the problem rather than the size of the fleet.

#### `fetches`

Every URL anything has ever pulled, successfully or not. This is the table a downloader or
a crawler must consult **before** it pulls anything.

| Column | Type | Null | Default | Meaning |
|---|---|---|---|---|
| `id` | `uuid` PK | no | `gen_random_uuid()` | |
| `url` | `text` | no | — | The URL as it was written, trimmed. Kept for a person to read. **Nothing is ever matched on this column**, and `record_fetch()` never updates it — the first spelling seen is the one kept. |
| `url_normalized` | `text` | no | — | **Unique.** The key. Recomputed from `url` by a trigger on every insert and update, so a client can never store a normal form no other client will produce. §12.3. |
| `holding_id` | `uuid` FK → `holdings.id` | yes | — | What the fetch produced, once hashed. `on delete set null`. Null for a failure, a skip, or a crawl whose output went straight to a page. |
| `page_id` | `uuid` FK → `pages.id` | yes | — | `on delete set null`. |
| `status` | `fetch_status` | no | `'pending'` | `fetched` we have it · `failed` it broke and may be worth retrying · `skipped` deliberately not fetching this · `pending` somebody has claimed it and is working on it now. |
| `http_etag` | `text` | yes | — | As the server sent it. |
| `http_last_modified` | `text` | yes | — | The `Last-Modified` header verbatim, **as text, not a timestamptz**. It goes straight back out as `If-Modified-Since`, and round-tripping it through a timestamp risks re-formatting it into something the origin will not accept. |
| `fetched_at` | `timestamptz` | yes | — | Set to `now()` whenever the status becomes `fetched`. |
| `attempts` | `integer` | no | `0` | Checked `>= 0`. **Real tries only** — only `fetched` and `failed` increment it. Claiming a URL is not an attempt and counting it would burn the retry budget without anything having been tried. |
| `error` | `text` | yes | — | Cleared on a successful fetch. On a `skipped` row it is the reason. |
| `first_seen_at` | `timestamptz` | no | `now()` | |
| `updated_at` | `timestamptz` | no | `now()` | Stamped on every update by `fetches_touch_updated_at`, which reuses `002`'s `alex_touch_updated_at()`. The retry backoff and the stale-claim timeout both read this. |

Unique: `url_normalized`. Indexes: `(holding_id)` and `(page_id)` where not null,
`(fetched_at desc nulls last)`, `(updated_at) where status = 'failed'` — the retry queue —
and `(updated_at) where status = 'pending'` — claims in flight, and the stale ones a
crashed downloader left behind. Both partial, for the same reason `001` makes the draft
queue and the miss list partial.

A row exists for failures and refusals, not just successes. A URL that 500'd four times is
exactly as important to remember as one that worked; otherwise every crawl re-walks the
same dead links.

**Triggers.**

| Trigger | When | Does |
|---|---|---|
| `fetches_normalize` | `before insert or update`, `enable always` | Trims `url`, recomputes `url_normalized` with `normalize_url()`, raises `22023` (`invalid_parameter_value`) if the result is null. `BEFORE` triggers run before conflict detection, so the `on conflict (url_normalized)` upserts match the recomputed value — that ordering is what makes the whole thing safe. |
| `fetches_touch_updated_at` | `before update` | Sets `updated_at = now()`. |

### 12.2 The `inventory` view

`select * from inventory` is meant to be the answer to "what have we got", typed by
somebody who does not want to write a join. One row per place a thing lives; a holding
with no known location still appears, with nulls for where.

| Column | Type | From |
|---|---|---|
| `what` | `text` | `holdings.title`, falling back to the last segment of the path |
| `kind` | `text` | `holdings.kind` |
| `size` | `text` | `pg_size_pretty(holdings.size_bytes)` |
| `host` | `text` | `holding_locations.host` |
| `path` | `text` | `holding_locations.path` |
| `present` | `boolean` | `holding_locations.present` |
| `read_into_a_page` | `boolean` | `holdings.page_id is not null` |
| `page` | `text` | `pages.space \|\| '/' \|\| pages.slug`, or null |
| `media_type` | `text` | `holdings.media_type` |
| `short_hash` | `text` | first 12 characters of the digest |
| `sha256` | `text` | `holdings.sha256` |
| `size_bytes` | `bigint` | `holdings.size_bytes` — sort on this, not on `size` |
| `last_checked_at` | `timestamptz` | `holding_locations.last_checked_at` |
| `first_seen_at`, `last_seen_at` | `timestamptz` | `holdings` |
| `holding_id` | `uuid` | `holdings.id` |

Declared `with (security_invoker = true)`, so the join to `pages` is filtered by the
caller's own row level security and a page in a space you cannot read comes back as `null`
rather than by name. Without that the view would run as its owner and quietly hand out
the space and slug of pages the caller may not read — a view is a very easy place to lose
the protection `002` spent a whole file building.

It is a three-way join with no filter, so `select * from inventory` with no `WHERE` reads
everything. Fine at thousands of rows, not at millions; filter by `host`, `kind` or
`present` once it grows.

### 12.3 URL normalisation — the one rule

Stated once, here, authoritatively — the same discipline as question normalisation in §7.
`normalize_url()` in `005_inventory.sql` and `normalize_url()` in `alex_client.py` must
agree byte for byte. **The failure mode when they drift is silent and expensive:** the
client asks "have we got this" about a URL nobody else will ever spell that way, is told
no, and downloads it again.

The rule, in order:

1. Trim whitespace. Empty input is not a URL — return null.
2. **No scheme at all → assume `https`.** `plabs.cloud/x` and `https://plabs.cloud/x` are
   the same thing and must not be two rows. `host:port/path` counts as having no scheme,
   even though `localhost:` is a legal scheme spelling: read strictly, RFC 3986 says the
   scheme of `localhost:8080/x` is `localhost` and the path is `8080/x`, and RFC 3986 is
   wrong about what a person means. A colon followed by digits and then `/`, `?`, `#` or
   end-of-string is a port. No real scheme looks like that — `mailto:`, `magnet:`,
   `file:`, `urn:` and `data:` are all followed by something that is not a bare number.
   `tel:1234` is the one casualty, and a phone number has no business in a fetch queue.
3. Lowercase the scheme.
4. Drop any `user:password@` from the authority. Credentials are not part of what a URL
   identifies and have no business sitting in an index.
5. Lowercase the host. Strip **one** trailing dot (`example.com.` → `example.com`). Strip
   a leading `www.`, but only when what is left still contains a dot, so `www.com` does
   not become `com`.
6. **Refuse anything that cannot be a host.** Two checks, and they are the price of
   guessing a scheme in step 2 — without them `should_fetch('some notes')` answers "yes,
   go and download `https://some notes/`", which is a downloader being told to pull a
   shopping list.
   - A host containing whitespace is never a host. Null.
   - If the scheme was **guessed**, the host must look deliberate: contain a dot, or carry
     an explicit port, or be `localhost`. An explicit scheme is the caller saying "this is
     a URL" and is taken at its word, so `http://plabs-pi/x` is fine while a bare
     `plabs-pi/x` is not — that one is indistinguishable from a relative path. The port
     clause is what keeps the fleet's own short names working.
7. Strip the port when it is the default for the scheme: 80 `http`, 443 `https`, 21 `ftp`,
   80 `ws`, 443 `wss`. An empty port (`https://x:/y`) is dropped too.
8. An empty path becomes `/` — but only when there was an authority, so `magnet:?xt=…`
   does not grow a slash it never had.
9. Strip **one** trailing slash from a path longer than one character. `/docs/` → `/docs`;
   `/` stays `/`.
10. Query: split on `&`, drop empty parts, drop tracking parameters, sort what is left as
    whole `k=v` strings in C (byte) order, rejoin with `&`. Nothing left means no query at
    all.
11. Fragment: kept only when it is a route. See below.

**Tracking parameters dropped, and this list is the contract** — add to it in the SQL and
in the client together, or the two silently stop agreeing:

```
anything starting utm_    (utm_source, utm_medium, utm_campaign, …)
fbclid    gclid    ref    si
```

The key is lowercased for that test only; a kept parameter's value keeps its original
case. `ref` is genuinely load-bearing on a few sites — a Gitea or GitHub tree URL uses it
— so dropping it is a deliberate trade: collapsing the share-link noise is worth more than
keeping those apart. If it ever bites, remove `ref` from both sides.

**Fragments are not stripped blindly.** On most pages `#section-2` is a scroll position and
two URLs differing only in it are the same document; dropping it stops a crawler pulling
one page thirty times. But plenty of single-page apps use the fragment as the real path,
and stripping it there collapses an entire site to its front page.

| Fragment | Treatment |
|---|---|
| starts with `/` or `!` — `#/library/holdings`, `#!/thread/12` | **kept** — it is a route |
| anything else, or empty — `#section-2`, `#top`, `#` | **dropped** — it is an anchor |

**What is deliberately not done:**

| Not done | Why |
|---|---|
| `http` is **not** folded into `https` | A real hole in "never twice", and left open with eyes open. Folding them would key an http-only internal service (Gitea on `:3002`, a NAS) under a scheme it does not answer on, and would silently merge two genuinely different resources with no way to tell afterwards. The gap is made visible instead — see the scheme-collision query in §12.7. |
| Percent-escapes are left exactly as written | Normalising `%2f` to `%2F`, or decoding safe escapes, is another rule to keep in sync in two languages for very little. |
| Duplicate slashes in a path are left alone | Some servers do treat `//` as a different path. |
| Path case is preserved | Paths are case sensitive nearly everywhere. Only the host is not. |

**Known gap:** a magnet link normalises like any other URI, so the same torrent advertised
with a different display name (`&dn=`) is two rows. Its real identity is the
`xt=urn:btih:` value and this function does not know that. Worth fixing the day
qBittorrent is actually wired in; harmless until then.

Worked examples — every one of these must return the same string from the SQL function and
from the Python client:

| Input | Normal form |
|---|---|
| `HTTPS://WWW.Example.COM:443/Docs/` | `https://example.com/Docs` |
| `http://example.com` | `http://example.com/` |
| `example.com/a/` | `https://example.com/a` |
| `https://example.com/a?b=2&a=1&utm_source=x` | `https://example.com/a?a=1&b=2` |
| `https://example.com/?fbclid=abc` | `https://example.com/` |
| `https://user:pw@example.com/x` | `https://example.com/x` |
| `https://Example.com./x` | `https://example.com/x` |
| `https://example.com:8443/x` | `https://example.com:8443/x` |
| `https://[2001:db8::1]:8080/x/` | `https://[2001:db8::1]:8080/x` |
| `https://news.site/story#section-2` | `https://news.site/story` |
| `https://app.site/#/library/holdings` | `https://app.site/#/library/holdings` |
| `https://old.site/page#!/thread/12` | `https://old.site/page#!/thread/12` |
| `file:///srv/media/film.mkv` | `file:///srv/media/film.mkv` |
| `http://plabs-pi:3002/pantheon/library` | `http://plabs-pi:3002/pantheon/library` |
| `localhost:8080/x` | `https://localhost:8080/x` |
| `plabs-pi:3002/x` | `https://plabs-pi:3002/x` |
| `192.168.88.9:3002/x` | `https://192.168.88.9:3002/x` |
| `   ` | `null` |
| `not a url at all !!` | `null` — whitespace in the host |
| `some notes` | `null` — whitespace in the host |
| `somenotes` | `null` — scheme guessed, no dot, no port |
| `plabs-pi/thing.iso` | `null` — say `http://` if you mean it |

The SQL sorts query parameters with `collate pg_catalog."C"`, which on UTF-8 text is byte
order and therefore the same order Python's `sorted()` produces on codepoints. Leaving the
collation off would make the sort depend on the database's locale, and the two
implementations would drift the moment anyone put a non-ASCII query parameter in a URL.

Check drift without a database at all:

```bash
python library/client/alex_client.py --norm 'HTTPS://WWW.Example.COM:443/Docs/'
psql -h 127.0.0.1 -p 5433 -U postgres -d alex -c "select normalize_url('HTTPS://WWW.Example.COM:443/Docs/')"
```

### 12.4 The guard functions

All are re-runnable: `005` drops each by exact signature before creating it, because
`create or replace` cannot change a function's return columns and these will be tuned. The
drops are deliberately **without** `CASCADE`, so if anything ever comes to depend on one
of them, re-applying the file fails loudly instead of quietly removing it.

| Function | Volatility | Security | Returns |
|---|---|---|---|
| `normalize_url(p_url text)` | immutable, parallel safe | invoker | `text`, null when the input is not a URL |
| `have_we_got(p_sha256 text)` | stable | invoker | `setof` 12 columns, **zero rows means no** |
| `have_we_fetched(p_url text)` | stable | invoker | `setof` 9 columns, **always exactly one row** |
| `alex_fetch_decision(f fetches, p_max_age interval default null)` | stable | invoker | `setof (fetch_it boolean, reason text)`, one row |
| `should_fetch(p_url text, p_max_age interval default null)` | stable | invoker | `setof (fetch_it boolean, reason text, url_normalized text)`, one row |
| `claim_fetch(p_url text, p_max_age interval default null)` | volatile | **definer** | `boolean` |
| `record_holding(p_sha256 text, p_host text, p_path text, p_size_bytes bigint, p_media_type text, p_kind text, p_title text, p_page_id uuid, p_extra jsonb)` | volatile | **definer** | `uuid` — the holding id |
| `record_missing(p_host text, p_path text)` | volatile | **definer** | `boolean` |
| `record_fetch(p_url text, p_status text, p_sha256 text, p_host text, p_path text, p_size_bytes bigint, p_media_type text, p_kind text, p_title text, p_page_id uuid, p_etag text, p_last_modified text, p_error text)` | volatile | **definer** | `uuid` — the `fetches` id |
| `alex_normalize_fetches_row()` | volatile | invoker | `trigger`. Not an interface; `PUBLIC` is revoked. |

Every argument except `p_sha256` on `record_holding`, `p_url` on `record_fetch` and both
arguments of `record_missing` defaults to null. Argument names are part of the interface —
PostgREST passes RPC arguments by name, and the SQL examples use `=>` throughout.

The four `SECURITY DEFINER` functions are the write path. `holdings`, `holding_locations`
and `fetches` have RLS on and **no write policy at all**, so these functions are the only
door. That keeps the invariants in one place: the digest is validated, the URL is
normalised, attempts are counted honestly, and nothing can plant a holding with a made-up
hash. Both `record_holding()` and `record_fetch()` re-check the caller's right to any
`page_id` they are handed with `alex_is_operator() or alex_page_readable()`, and quietly
null it rather than raising — otherwise passing page ids in would be a way to find out
which ones exist.

> **Operator note.** The definer functions must be owned by the role that owns the tables,
> the same as `002`. Owned by anything else, every `record_*` call silently writes nothing.
> This also depends on `002_rls.sql` **not** using `force row level security`, which is
> what leaves the owner exempt.

#### `have_we_got` — do we already have this exact file?

```sql
select * from have_we_got('sha256sum output goes here');
```

The digest is pulled out of whatever is pasted in, anchored on word boundaries, rather than
demanded clean. That is not sloppiness: it means a person can pipe `sha256sum` output
straight in, filename and all, and it means `sha256:abc…` from a manifest works. The word
boundaries stop a sha512 being silently truncated to its first 64 characters and answered
about.

| Column | Type | Meaning |
|---|---|---|
| `sha256` | `text` | The digest, as stored |
| `title` | `text` | What a person would call it |
| `kind` | `text` | `holding_kind` as text |
| `size_bytes` | `bigint` | |
| `media_type` | `text` | |
| `host` | `text` | Null when we know the bytes but not where they are |
| `path` | `text` | |
| `present` | `boolean` | False means we looked there and it was gone |
| `last_checked_at` | `timestamptz` | |
| `page` | `text` | `space/slug` of the Reference page, or null — including null for a page you may not read |
| `first_seen_at`, `last_seen_at` | `timestamptz` | |

**Zero rows means no.** One row per place we hold it, present ones first. `SECURITY
INVOKER`, so the join to `pages` runs under the caller's own policies.

#### `have_we_fetched` — have we already pulled this URL?

Read-only, and **always returns exactly one row** — the same discipline `ask()` follows in
§8, so a caller never has to check whether it got anything back.

| Column | Type | Meaning |
|---|---|---|
| `fetched` | `boolean` | `status = 'fetched'` |
| `known` | `boolean` | **False means the URL has never been seen at all** |
| `status` | `text` | `fetch_status` as text, null when unknown |
| `fetched_at` | `timestamptz` | |
| `attempts` | `integer` | |
| `error` | `text` | For an input that is not a URL, this is the literal `not a URL` |
| `sha256` | `text` | Of what the fetch produced, if anything |
| `page` | `text` | `space/slug`, or null |
| `url_normalized` | `text` | The key it looked under. Null only when the input is not a URL |

#### `alex_fetch_decision` — the retry policy, in one place

`should_fetch()` and `claim_fetch()` both need the same answer, and two copies of a retry
policy is two policies. Takes a `fetches` row — or a null one, meaning never seen — and
returns the verdict with a reason a person can read.

Three constants, and nothing else in `005` hardcodes a duration:

| Constant | Value | Why |
|---|---|---|
| `k_max_attempts` | 5 | After that, stop |
| `k_retry_base` | 1 hour | Backoff is `updated_at + 1 hour × attempts` — deliberately arithmetic and not exponential, so a person can work out the next try by reading the row, and five attempts never spans more than fifteen hours |
| `k_stale_claim` | 6 hours | A downloader that crashes mid-fetch leaves its row on `pending` forever. Without a timeout that URL is blocked for good — the failure mode of a lock nobody can release |

| Row state | `fetch_it` | `reason` |
|---|---|---|
| never seen | **true** | `never fetched` |
| `fetched`, no `p_max_age` | false | `already fetched on 2026-07-28` |
| `fetched`, older than `p_max_age` | **true** | `fetched on 2026-06-01, older than the 30 days you asked for` |
| `skipped` | false | `skipped on purpose: <error>` |
| `pending`, claimed within 6 hours | false | `another worker claimed it at 2026-07-28 04:10` |
| `pending`, claim older than 6 hours | **true** | `a claim from 2026-07-27 19:02 went stale` |
| `failed`, `attempts >= 5` | false | `failed 5 times, giving up` |
| `failed`, backoff not elapsed | false | `failed 2 times, next try after 2026-07-28 06:30` |
| `failed`, backoff elapsed | **true** | `failed 2 times, worth another try` |

`p_max_age` is the freshness escape hatch and defaults to null, which means **never
re-fetch something we already have**. Pass an interval when a re-pull is actually wanted —
re-verifying the sources of a stale page, for instance.

#### `should_fetch` — the call every downloader makes first

```sql
select * from should_fetch('https://example.com/thing.iso');
--  fetch_it | reason        | url_normalized
--  t        | never fetched | https://example.com/thing.iso
```

| Column | Type | Meaning |
|---|---|---|
| `fetch_it` | `boolean` | True only when we have never successfully fetched it, the fetch failed and is worth another try, or a claim went stale |
| `reason` | `text` | Why, in plain words. `not a URL` when normalisation returned null |
| `url_normalized` | `text` | The key it looked under, or null |

Read-only, and safe to run at a prompt as often as you like. **It tells you; it does not
book it.** Two downloaders asking in the same moment both get true and both pull.

#### `claim_fetch` — should_fetch, and take it

"Nothing gets downloaded twice, ever" does not survive check-then-act, and the Pi runs
Sonarr, Radarr and jdownloader at the same time. This does both halves under one row lock:

- **true** — the URL is now yours and marked `pending`.
- **false** — somebody else has it, it is already done, or the input was not a URL.

The common case is the cheap one: an `insert … on conflict (url_normalized) do nothing`,
where the unique index does the arbitration and exactly one concurrent inserter wins. Only
when that loses does it `select … for update` and consult `alex_fetch_decision()`.

**Keep the calling transaction short.** It holds a lock on one row of `fetches` until
commit, and any other worker asking about that URL waits. Claim, commit, download, then
call `record_fetch()` separately — a downloader that claims, downloads for an hour and
then commits blocks everyone else for an hour.

#### `record_holding` — we have this, and it is here

Idempotent by construction, which is what makes it safe to call from a scanner that walks
the same disk every night: calling it twice with the same digest updates `last_seen_at`
and nothing else of consequence. **Nothing already known is ever overwritten with a null**
— the same bytes have the same size, so a caller reporting a different one has hashed the
wrong file and the first value stands.

| On conflict with an existing digest | Behaviour |
|---|---|
| `last_seen_at` | `now()` |
| `size_bytes`, `media_type`, `title`, `page_id` | `coalesce(existing, new)` — filled in only if not already known |
| `kind` | Replaced only when the stored value is `'other'`, the "nobody said" value. A kind somebody set on purpose is not second-guessed |
| `extra` | `existing || new` — merged, so a second scanner's keys are added rather than replacing the first's |

Given a `p_host` and `p_path` it also upserts the location, conflicting on `(host, path)`
and **moving** the row to this holding — that is how "the file at that path was replaced"
is recorded. Raises `22023` when `p_sha256` contains no 64-character hex digest, and when
`p_kind` is not one of the five.

#### `record_missing` — we looked, it is gone

```sql
select record_missing('plabs-pi', '/DATA/Media/film.mkv');
```

The only way `present` ever becomes false, and therefore the only thing that makes the
gone list worth having. Returns **false** when no such location was recorded. The row is
kept, never deleted.

#### `record_fetch` — write the result back

The other half of `should_fetch`/`claim_fetch`. One call closes the loop: here is the URL
I pulled, here is the digest of what came down, here is where I put it. When a digest is
supplied it goes through `record_holding()`, so the fetch and the holding land together
and the next caller asking **either** question gets the right answer.

```sql
select record_fetch(
  p_url        => 'https://example.com/thing.iso',
  p_status     => 'fetched',
  p_sha256     => 'e3b0…',
  p_host       => 'plabs-pi',
  p_path       => '/srv/downloads/thing.iso',
  p_size_bytes => 4294967296,
  p_kind       => 'archive');
```

| Behaviour | Detail |
|---|---|
| `attempts` | `+1` for `fetched` and `failed` only. A `pending` claim is not an attempt |
| `fetched_at` | Set to `now()` when the status is `fetched`, otherwise left alone |
| `error` | Cleared on `fetched`, stored otherwise |
| `url` | **Never updated.** The first spelling seen is kept, so a person reading the row sees what was originally asked for. The key is `url_normalized` and it has not changed |
| `holding_id`, `page_id`, `http_etag`, `http_last_modified` | `coalesce(new, existing)` — never nulled out by a later call that did not know |

Raises `22023` when the URL will not normalise, or when `p_status` is not one of the four.

**Record failures.** A row on `failed` with an error in it is what stops the next crawl
re-walking a dead link, and it is what the retry backoff is built on.

### 12.5 Row level security and privileges

All three tables have RLS enabled — the self-test treats a table without it as a defect.

| Table | Read | Write |
|---|---|---|
| `holdings` | `holdings_read`, `for select to public using (true)` | no policy |
| `holding_locations` | `holding_locations_read`, same | no policy |
| `fetches` | `fetches_read`, same | no policy |

**Reads are open to everyone, deliberately.** `holdings` and `fetches` are *operational*
knowledge, not content. Their whole value is that any process and any person can ask "do
we have this" and get a straight answer without a token. Making the register private would
mean the download clients could not consult it, which is the one thing it exists for.

What that costs, eyes open: a filename, a path, a size and a URL are visible to anyone who
can reach the database, including an unauthenticated caller, even when the thing itself is
private. The bytes are not exposed and the page made from it is still behind `002`'s
policies — but the fact that `/srv/private/tax-2026.pdf` exists on `zeus` is not a secret
under these rules. If that ever needs to change, the shape is: add a `space` column to
`holdings`, default `'commons'`, and make the read policy
`space = 'commons' or alex_can_read(space)`, mirroring `pages`. **Do not solve it by
turning the reads off** — that breaks the deduplication and quietly brings the double
downloads back.

Table privileges are the outer bound, and they are `SELECT` and nothing else:

| Role | Tables | Functions |
|---|---|---|
| `anon` | `select` on `holdings`, `holding_locations`, `fetches`, `inventory` | `normalize_url`, `have_we_got`, `have_we_fetched`, `should_fetch`, `alex_fetch_decision` |
| `authenticated` | the same `select` | those, plus `record_holding`, `record_fetch`, `record_missing`, `claim_fetch` |
| `service_role` | (bypasses RLS) | the same as `authenticated` |
| `PUBLIC` | — | revoked from the four write functions and from `alex_normalize_fetches_row` |

`anon` never gets the write path: an unauthenticated caller must not be able to grow these
tables or reserve URLs nobody will ever release.

Every one of those grants is wrapped in a `do` block that checks `pg_roles` first, because
on the Pi none of PostgREST's roles exist yet and the file has to apply cleanly anyway.
The self-tests create the three roles and re-apply exactly what `005` would have done.

### 12.6 Releasing a stuck claim, and re-pulling on purpose

Stale claims release themselves after six hours. To release one now, change the
**status** — do not try to backdate `updated_at`, because `fetches_touch_updated_at`
stamps it to `now()` on every update and will quietly undo you:

```sql
update fetches set status = 'failed', attempts = 0, error = 'claim released by hand'
 where url_normalized = normalize_url('https://example.com/thing.iso');
```

There is **no force flag**, on purpose. The honest way to re-pull something is to say so
in the row, or to ask for freshness instead:

```sql
update fetches set status = 'pending', attempts = 0
 where url_normalized = normalize_url('https://example.com/thing.iso');

select * from should_fetch('https://example.com/thing.iso', interval '30 days');
```

### 12.7 Checks that must stay empty

These are the promise of the design, written as queries. A validator should run all four;
so should a person, occasionally.

```sql
-- The same bytes stored twice. The unique constraint makes this impossible;
-- if it ever returns a row, the constraint is gone.
select sha256, count(*) from holdings group by sha256 having count(*) > 1;

-- The same URL recorded twice. Same reasoning.
select url_normalized, count(*) from fetches group by url_normalized having count(*) > 1;

-- Two URLs that differ only by scheme. This is the http/https hole in §12.3, made
-- visible on purpose. If it stops being empty, fold the two schemes in normalize_url()
-- and in alex_client.py together.
select regexp_replace(url_normalized, '^https?:', '') as same_but_for_scheme,
       array_agg(url_normalized order by url_normalized)
  from fetches
 where url_normalized ~ '^https?:'
 group by 1 having count(*) > 1;

-- Two URLs that produced the identical bytes. This is a download paid for twice, and it
-- is the more useful of the two.
select h.sha256, count(*) as pulled_from, array_agg(f.url order by f.url)
  from fetches f join holdings h on h.id = f.holding_id
 group by h.sha256 having count(*) > 1;
```

And the one a validator cannot express as a single query: **`normalize_url()` in the SQL
and in `alex_client.py` must return the same string for every input in the table in
§12.3.** That is the thing that rots silently.

Coverage: `library/sql/tests/selftest_inventory.sql`, 92 checks. It tries to break the
promise rather than confirm it — the same file under two names, the same URL under eleven
spellings, two callers racing for the same download, an agent writing straight to the
tables instead of through the door.
