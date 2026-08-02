# Alex — operator manual

> **Status: design, not built.** The SQL files exist and are meant to be applied as
> written; nothing has been run against the Pi yet, and there is no Alex service. Every
> command below is the target procedure, not one that has been executed.

For whoever runs the thing. Alex is a Postgres database inside the Supabase already
running on the Pi (`plabs-pi`, 192.168.88.9), plus two Supabase Storage buckets. There
is no vault, no git clone, and no index file. That changes what operating it means:
**the database is the only copy of everything the Pantheon knows, so backup is the
single most important thing in this document.**

## What runs where

| Machine | Runs | Why |
|---|---|---|
| **Pi** | Supabase (Postgres + PostgREST + Storage), the `scan` and `pending` buckets, the file intake job | Already there, always on. Text and rows are cheap. |
| **Jetson** | Ollama embeddings, the chunk-and-embed indexer, Crawl4AI, Marker | GPU work and multi-GB dependencies. Not flashed yet. |
| **Zeus** | Marker batch jobs when the Jetson is busy | Spare capacity. In repair. |
| **Off the Pi** | The `pg_dump` schedule | A backup on the same SD card is not a backup |

**Never install Ollama, Marker, Crawl4AI or Langfuse on the Pi.** Marker pulls in torch;
Crawl4AI pulls in Playwright and browser binaries. Either one will fill the card and
starve Gitea.

## The Pi RAM caution — read before applying anything

The Pi is already carrying Supabase, Gitea, SearXNG and the Cloudflare tunnel. A default
self-hosted Supabase stack is around ten containers, and the largest single consumer is
the **analytics container (Logflare)**, which exists to render the log viewer in Studio
and does nothing Alex needs.

Before adding load:

1. **Disable the analytics container.** In newer Supabase compose files `kong`, `rest`
   and others declare `depends_on: analytics`, so removing the service alone will stop
   the stack from coming up — remove those `depends_on` entries too. Bring the stack up
   and confirm the REST endpoint answers before assuming it worked.
2. **Disable the `vector` log shipper** as well. With analytics gone it has nowhere to
   ship to.
3. **Run embeddings on the Jetson, never on the Pi.** `chunks.embedding` is
   `vector(768)` from Ollama `nomic-embed-text`. The Pi generating those is what will
   make everything else on the box unresponsive.
4. **Do not build the HNSW vector index yet.** `001_schema.sql` deliberately leaves it
   out and explains why: at a few thousand chunks an exact scan is a few milliseconds,
   and building the index holds the whole graph in RAM. Revisit past roughly 5,000
   chunks, off-hours.
5. Keep `shared_buffers` modest. Postgres is not the thing under pressure here; total
   container memory is.

If the Pi starts swapping, the symptom shows up as the tunnel dropping or Gitea timing
out, not as Postgres complaining.

## Backup — do this before anything else is interesting

There is no git clone to fall back on. If the Pi's card dies and there is no dump, every
answer, every note, every grant and every version is gone. Set this up the same day the
schema is applied, not later.

### The dump

Pull it *from a machine that is not the Pi*, so the backup cannot share a failure with
the thing it is backing up:

```bash
# run from Zeus, a laptop, anything that is not the Pi
ssh pi 'docker compose -f ~/supabase/docker/docker-compose.yml exec -T db \
        pg_dump -U postgres -Fc -d postgres' \
  > ~/backups/alex-$(date +%F).dump
```

Notes on the flags, all deliberate:

| Choice | Why |
|---|---|
| `-Fc` (custom format) | Compressed, and `pg_restore` can be selective with it |
| Whole database, not `--schema=public` | The `auth` and `storage` schemas hold logins and the bucket metadata. A public-only dump restores a library nobody can log into. |
| `exec -T` | No TTY, so the stream stays binary-clean. Forgetting `-T` produces a corrupt dump that only fails at restore time. |

If the dump ever gets uncomfortably large, `--exclude-table-data=public.chunks` is the
one safe omission — chunks and embeddings are derived from `pages.body` and can be
rebuilt on the Jetson. Everything else in the database is irreplaceable.

### The buckets

The dump does not contain the files themselves, only the `storage` schema's bookkeeping.
`pending` in particular is by definition the stuff that could not be turned into a page,
so it exists nowhere else:

```bash
rsync -a --delete pi:~/supabase/docker/volumes/storage/ ~/backups/alex-storage/
```

### The schedule

| What | How often | Keep |
|---|---|---|
| `pg_dump` | Nightly | 7 daily, 4 weekly, 6 monthly |
| Bucket rsync | Nightly, after the dump | Mirror plus one weekly snapshot |
| **Test restore** | Monthly | Restore last night's dump into a scratch database and run the checks below |

A backup nobody has restored is a hypothesis. The monthly test restore is not optional
paperwork — the restore procedure below has a trap in it, and the test is where you find
out whether you handled it.

## Applying the schema

Copy the SQL to the Pi and apply the four files **in order**, stopping on the first
error:

```bash
scp library/sql/*.sql pi:~/alex-sql/
ssh pi
cd ~/supabase/docker

for f in 001_schema.sql 002_rls.sql 003_search.sql 004_seed.sql; do
  echo "== $f"
  docker compose exec -T db psql -v ON_ERROR_STOP=1 -U postgres -d postgres \
    < ~/alex-sql/"$f" || break
done
```

| File | What it lays down |
|---|---|
| `001_schema.sql` | `pgvector`, `pgcrypto`, the four enums, and the tables: `spaces`, `pages`, `page_versions`, `questions`, `sources`, `asks`, `grants`, `chunks`, `uploads` |
| `002_rls.sql` | RLS on every table, the grants policies, and the triggers: force-agent-drafts, version-and-history, answer-needs-sources |
| `003_search.sql` | `normalize_question`, `shelf_life`, `is_stale`, `search_pages`, `ask`, `record_phrasing` |
| `004_seed.sql` | Three spaces, four grants, one worked Answer page with its questions and sources |

**Apply as `postgres`, the role that owns the tables.** This is the one way to get it
badly wrong. The helper functions in `002_rls.sql` are `SECURITY DEFINER` so they can
read `grants` and `spaces` past those tables' own RLS. If they end up owned by some other
role, every policy silently evaluates to false and the entire library goes dark — no
error, just nothing anywhere.

All four files are safe to re-run.

### Check it landed

```sql
-- tables
select table_name from information_schema.tables
where table_schema = 'public' order by 1;

-- policies: every table should have some, except `uploads` which is operator-only
select tablename, count(*) from pg_policies
where schemaname = 'public' group by 1 order by 1;

-- the three triggers on pages, and their enabled state.
-- tgenabled 'A' = always (the two write-path triggers), 'O' = origin
select tgname, tgenabled from pg_trigger
where tgrelid = 'public.pages'::regclass and not tgisinternal;

-- the functions
select proname from pg_proc
where proname in ('ask','search_pages','is_stale','shelf_life',
                  'normalize_question','record_phrasing','current_space')
order by 1;

-- and the worked example, end to end
select freshness, matched_by, slug from ask('How do I flash JetPack on the Jetson?');
-- expect: fresh | phrasing | answers/jetpack-flash-orin-nano
```

Then check the deny side actually denies. Query `/rest/v1/pages` with the `anon` key and
no token: you should see the one commons page and nothing else, ever.

## Creating the buckets

Two, both private:

```sql
insert into storage.buckets (id, name, public) values
  ('scan',    'scan',    false),
  ('pending', 'pending', false)
on conflict (id) do nothing;
```

| Bucket | Holds |
|---|---|
| `scan` | Dropped in, waiting to be read. A file leaves by becoming a page. |
| `pending` | Failed extraction, or held on purpose. **Nothing here is ever auto-deleted.** Clearing it is always a person's decision. |

Deliberately **no policies on `storage.objects`** for these two, which means no client
role can reach them at all. The intake job on the Pi runs with the service key. That
matches `002_rls.sql`, which also gives `uploads` no policies: a file sitting in a bucket
has not been read yet, so it has no space and no owner to check a grant against.

The `uploads` table is the index of what is in them. `uploads.hash` is unique, so
dropping the same document in twice does not produce two pages.

## Adding a person

Two rows and a token claim. No folder, no file, no commit.

```sql
insert into spaces (id, kind, owner, title) values
  ('people/alice', 'person', 'alice', 'Alice')
on conflict (id) do nothing;

insert into grants (space, who, verbs, granted_by) values
  ('commons', 'alice', array['read','write','promote'], 'pirateben')
on conflict (space, who) do nothing;
```

They own `people/alice`, so they always have every verb there — no grant row is needed
for their own space. The commons grant is what lets them publish.

Then the part that is easy to forget: **their JWT must carry `alex_space`**. Every policy
in `002_rls.sql` is built on `current_space()`, which reads that claim from
`request.jwt.claims`, first at the top level and then inside `app_metadata`. On Supabase,
put it in `app_metadata` via a custom access token hook. Never `user_metadata` — the user
can edit that themselves, and a caller must not be able to rename itself into someone
else's space.

The claim is also shape-checked against `^(people|agents)/[a-z0-9][a-z0-9._-]*$`.
Anything else is treated as no identity at all, which means commons and nothing else.

Note the naming quirk, because it will bite once: `grants.who` and `spaces.owner` hold a
bare username for a person (`alice`) but the full id for an agent (`agents/hermes`).
`alex_current_principal()` strips the `people/` prefix and leaves everything else alone,
so a grant written either way matches.

## Adding an agent

Same shape. An agent is a row, not an install.

```sql
insert into spaces (id, kind, owner, title) values
  ('agents/archon', 'agent', 'pirateben', 'Archon')
on conflict (id) do nothing;

-- you can read what it keeps in its own space
insert into grants (space, who, verbs, granted_by) values
  ('agents/archon', 'pirateben', array['read'], 'pirateben')
on conflict (space, who) do nothing;

-- and it may read and write inside Ben's space
insert into grants (space, who, verbs, granted_by) values
  ('people/ben', 'agents/archon', array['read','write'], 'pirateben')
on conflict (space, who) do nothing;
```

**Grants live on the space being accessed, not on the caller.** This is the mistake that
produces a mystifying 403: a grant added to `agents/archon` does not let Archon into
Ben's space, it lets someone into Archon's.

| Verb | Allows |
|---|---|
| `read` | The page may appear in search results and be fetched |
| `write` | Create and update pages in that space |
| `promote` | Publish into commons as `stable` |

**`promote` is not enforced yet.** The `verbs` check constraint accepts it and
`004_seed.sql` hands it to `pirateben`, but no policy in `002_rls.sql` reads it. Today
anyone with `write` on a space can set `stable` there, and no agent can, because of the
force-draft trigger. Grant it for intent, but do not treat it as a control until a
policy consults it.

Three things to hold onto:

- **`grants` has no write policy for anybody.** Handing out access is an operator action
  with the service key. If a caller could write that table it could grant itself
  anything, and the rest of `002_rls.sql` would be decoration.
- **Never give an agent the `service_role` key.** That key carries `BYPASSRLS` — it is
  the operator, and it walks straight past every rule in this document, including the
  draft trigger.
- **`promote` on an agent is pointless, not dangerous.** The force-draft trigger
  overwrites `status` for any caller whose space starts with `agents/`, whatever grants
  it holds.

## Restoring

Restore into a **scratch database first**, always. Look at it, then swap.

```bash
ssh pi 'docker compose -f ~/supabase/docker/docker-compose.yml exec -T db \
        psql -U postgres -d postgres -c "create database alex_restore;"'

docker compose exec -T db pg_restore -U postgres -d alex_restore \
  --single-transaction --no-owner < ~/backups/alex-2026-07-27.dump
```

### The trap

Two triggers on `pages` are declared `enable always`, on purpose, so they cannot be
switched off by an agent or by `session_replication_role = replica`. That also means
they fire during a restore, and one of them rewrites your data:

- `pages_stamp_version` sets `version := 1` and `updated_at := now()` on every INSERT.
  Restore straight into a live schema and every page comes back claiming to be version 1,
  modified today, no matter what `page_versions` says.
- `pages_force_agent_drafts` is harmless here — there is no JWT during a restore, so
  `current_space()` is null and it returns the row untouched.

So disable both around the data load, and re-enable them **with `always`**, which is
their original state:

```sql
alter table public.pages disable trigger pages_stamp_version;
alter table public.pages disable trigger pages_force_agent_drafts;

-- ... run the restore ...

alter table public.pages enable always trigger pages_stamp_version;
alter table public.pages enable always trigger pages_force_agent_drafts;
```

`--single-transaction` matters for a second reason: `pages_answer_needs_sources` is a
deferrable constraint trigger checked at commit. In one transaction, pages and their
sources land together and the check passes. Across separate commits, every restored
Answer fails the moment its page row commits ahead of its sources.

### After a restore

```sql
-- versions survived
select max(version) from pages;
select count(*) from page_versions;

-- the deny side still denies
select count(*) from pg_policies where schemaname = 'public';

-- chunks may be empty; that is fine, they are derived
select count(*) as chunks, count(embedding) as embedded from chunks;
```

Then re-run the embedding job on the Jetson if chunks were excluded from the dump.

## Reindexing embeddings

`chunks` is the only derived table in the database. Delete it and it rebuilds from
`pages.body`; nothing unique is lost. Everything else is irreplaceable.

| Situation | What to do |
|---|---|
| One page's chunks look wrong | `delete from chunks where page_id = '<uuid>';` and let the indexer pick it up |
| Backlog after a bulk import | Nothing — rows with a null embedding *are* the queue, and `chunks_pending_idx` exists for exactly that |
| Changed the embedding model | `truncate chunks;` and re-embed everything. Vectors from two different models cannot be compared, and mixed ones produce results that look plausible and are not. |
| Changed the dimension count | Edit `vector(768)` in `001_schema.sql` first. The column type is not negotiable at runtime. |

Watch the backlog:

```sql
select count(*) filter (where embedding is null) as waiting,
       count(*)                                  as total
from chunks;
```

The indexer runs on the Jetson with the service key — `chunks` has a read policy and no
write policy, so nothing else can put rows there.

## Watching it

Everything worth watching comes out of `asks`, `pages` and `uploads`. There is no
separate log file by design.

### Miss rate

```sql
select count(*)                                    as asks,
       count(*) filter (where page_id is null)     as misses,
       round(100.0 * count(*) filter (where page_id is null)
             / nullif(count(*), 0), 1)             as miss_pct
from asks
where asked_at > now() - interval '7 days';
```

Climbing means the library is behind what people ask. That is not a fault, it is a
reading list.

### Top repeated misses — the highest-value work available

```sql
select normalized, count(*) as times, max(asked_at) as last_asked
from asks
where page_id is null
  and asked_at > now() - interval '30 days'
group by normalized
order by times desc, last_asked desc
limit 20;
```

The same question missing five times is five research runs you have already paid for and
not kept. Write those pages first.

### Stale count

```sql
select count(*) filter (where is_stale(p)) as stale,
       count(*)                            as live
from pages p
where p.status <> 'deprecated';
```

And what to re-check first — most-asked, because `usage_count` is what makes
re-verification affordable:

```sql
select space, slug, type, verified_at, stale_after, usage_count
from pages p
where is_stale(p) and status <> 'deprecated'
order by usage_count desc
limit 20;
```

### Draft backlog

```sql
select space, count(*) as drafts, max(updated_at) as newest
from pages
where status = 'draft'
group by space
order by drafts desc;
```

Every AI write lands here. Climbing means agents are writing faster than people are
reviewing, and the fix is one of two things: review more, or narrow their grants. A draft
nobody reads is a page nobody can rely on.

### The holding areas

```sql
select bucket, status, count(*) from uploads group by 1, 2 order by 1, 2;

select filename, status, error, created_at
from uploads where bucket = 'pending'
order by created_at desc;
```

`pending` only ever shrinks when a person deals with something. If it grows steadily, the
extraction path is broken for some class of file — look at the `error` column before
reaching for the files.

### Signals table

| Signal | Means | Do |
|---|---|---|
| Miss rate climbing | The library is behind what people ask | Work the top-misses list |
| Same question missing repeatedly | Research already paid for and thrown away | Write that page next |
| Stale count climbing | Re-verification is not keeping up | Run it more often, or accept the drift knowingly |
| Draft backlog climbing | Agents outrunning reviewers | Review, or reduce grants |
| Conflicts climbing | Two writers on the same pages | Usually an agent looping — check it re-reads before retrying |
| Null-embedding chunks climbing | The Jetson indexer is not running | Search silently degrades to full-text only |
| `pending` growing | Extraction is failing for some file type | Read `uploads.error` first |

Langfuse goes in front of this only once there is real model traffic, and it runs on the
Jetson when it does.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Every query returns nothing, for everyone, including the owner | `002_rls.sql` was applied as a role that does not own the tables, so the `SECURITY DEFINER` helpers cannot read `grants` — every policy evaluates to false | Re-apply `002_rls.sql` as `postgres`. Check with `select proowner::regrole from pg_proc where proname = 'alex_has_verb'`. |
| A caller sees the commons and nothing else | No `alex_space` claim in the token, or one that fails the shape check | Add it to `app_metadata` via the access token hook. Verify with `select current_space();` as that caller. |
| Agent gets 403 it should not | The grant is on the agent's own space instead of the one it is trying to reach | Grants live on the space being *accessed* |
| An agent's page keeps coming back as `draft` | Working as designed — `pages_force_agent_drafts` | Only a person promotes. Nothing to fix. |
| Write refused with "Answer with no sources" | `pages_answer_needs_sources`, checked at commit | Insert the page and at least one `sources` row in the same transaction |
| Search misses obvious exact terms | Full-text is doing its job; the phrasing is not recorded | `record_phrasing()` on the page that should have answered |
| Vector results are nonsense | Two embedding models mixed in `chunks` | `truncate chunks;` and re-embed from one model |
| Vector search returns nothing at all | `chunks.embedding` is null — the Jetson indexer has never run | Expected before the Jetson is flashed. Full-text still works. |
| Search slow, and getting slower | The vector arm has no index and scans every embedded chunk | Past ~5,000 chunks, build the HNSW index described at the bottom of `001_schema.sql`, off-hours |
| `usage_count` never moves | `force row level security` was turned on for `pages`, `asks` or `questions` | The internal helpers run as the table owner. Drop the force, or give that role `BYPASSRLS`. |
| Every write returns a conflict | Something is writing in a loop without re-reading | Find it in `page_versions.changed_by` and fix its retry |
| Restored pages all say version 1 | The `enable always` version trigger fired during the restore | Disable both `pages` triggers around the data load, re-enable with `always` |
| Restore fails on Answer pages | Not run with `--single-transaction`, so the deferred sources check fired early | Re-run with `--single-transaction` |
| Pi unresponsive, tunnel dropping, Gitea timing out | Memory, not Postgres | Disable the analytics and `vector` containers; move embeddings to the Jetson |
| `rpc/...` returns 404 with code `PGRST202` | That function does not exist on this database | `003_search.sql` was not applied, or the argument names do not match — PostgREST matches RPC arguments by name |

## Security notes

- **`service_role` is the operator.** It carries `BYPASSRLS` and ignores every policy and
  the draft trigger's intent. It belongs to the intake job on the Pi and the indexer on
  the Jetson, and to nothing else. Never in an agent's environment, never in a browser.
- **`chunks` holds text from every page, including private spaces.** It is protected by
  RLS rather than by a service filter, which is the right way round — but a raw copy of
  the table is a raw copy of the library. Treat a dump the same way you treat the
  database.
- **Grants are the whole permission model.** One wrong row is a real disclosure. Review
  them like code, and keep the SQL that adds them somewhere you can read back.
- **`page_versions` is append-only for a reason.** No caller has an insert, update or
  delete policy on it; only a `SECURITY DEFINER` trigger writes. That is what makes
  "who changed this and what did it say before" answerable. Do not add a policy to it.
- **Never expose PostgREST anonymously.** Keep it behind the existing Cloudflare tunnel
  with the same access model as Gitea: home-only, Access-gated. The `anon` key sees the
  commons, and the commons is not meant to be the internet's.
