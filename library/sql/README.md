# Alex — applying the schema

Four files, in order, against the Supabase already running on the Pi. Everything
Alex knows lives in this database. The only things on disk are two Supabase
Storage buckets, `scan` and `pending`, and they hold files that have not been
read yet — not knowledge.

| File | What it creates | Re-runnable |
|---|---|---|
| `001_schema.sql` | Extensions, enums, nine tables, indexes | Yes |
| `002_rls.sql` | Identity functions, RLS policies, write-path triggers | Yes |
| `003_search.sql` | Freshness, hybrid search, the ask loop, the write RPC | Yes |
| `004_seed.sql` | Three spaces, four grants, one worked Answer page | Yes |

Order matters and is not negotiable. 002 needs the tables. 003 needs 002's
identity functions (`current_space`, `alex_page_readable`, `alex_is_operator`)
and drops and recreates its own functions by exact signature. 004 needs all
three, because the seeded page is an `Answer` and the rule that an Answer must
cite a source is checked at commit.

---

## Before you start

Apply as the role that **owns the tables** — on Supabase that is `postgres`.

The helper functions in 002 are `SECURITY DEFINER` so they can read `grants`
and `spaces` past those tables' own row level security. If they end up owned by
some other role, every policy evaluates to false and the whole library goes
dark with no error anywhere. This is the single most likely way to get a
confusing result, so check it afterwards:

```sql
select p.proname, r.rolname as owner
from pg_proc p
join pg_roles r on r.oid = p.proowner
where p.proname in ('alex_spaces_with_verb','alex_can_read','alex_page_readable')
  and p.pronamespace = 'public'::regnamespace;
```

All three should be owned by the same role that owns `pages`.

Check the extensions exist and where they live. `001` creates them if it can,
but on a locked-down Supabase you may need to enable `vector` from the
dashboard first:

```sql
select extname, extnamespace::regnamespace as schema
from pg_extension where extname in ('vector','pgcrypto');
```

`003` writes pgvector's distance operator as `OPERATOR(extensions.<=>)`, so if
`vector` is installed somewhere other than `extensions`, edit that one
reference before applying.

---

## Applying them

Over SSH to the Pi, against the Supabase Postgres container:

```bash
ssh pi
cd /path/to/supabase          # wherever docker-compose.yml lives
for f in 001_schema 002_rls 003_search 004_seed; do
  docker compose exec -T db \
    psql -v ON_ERROR_STOP=1 -U postgres -d postgres < "$f.sql" || break
done
```

`ON_ERROR_STOP=1` is the important flag. Without it psql keeps going after a
failed statement and you end up with half a schema and a clean-looking log.

Each file is one transaction, so a failure rolls that file back completely.
Files already applied stay applied — the loop stops at the first failure rather
than carrying on.

Directly with `psql`, if the port is exposed:

```bash
psql "postgresql://postgres:PASSWORD@192.168.88.9:5432/postgres" \
  -v ON_ERROR_STOP=1 -f 001_schema.sql
```

Through the Supabase Studio SQL editor: paste one file at a time, in order, and
wait for each to finish. The editor wraps statements itself, so drop the
`begin;` / `commit;` lines if it complains about nested transactions.

After 003, reload PostgREST's schema cache or the new functions will 404:

```sql
notify pgrst, 'reload schema';
```

---

## The two Storage buckets

`scan` and `pending` are the only files on disk. `scan` holds things dropped in
waiting to be read; `pending` holds failed extractions and anything parked on
purpose — "don't delete yet, we might need to fix it". **Nothing in `pending`
is ever auto-deleted.**

Neither bucket is created by these files, because they are Storage objects, not
tables. Create them once, private, from the Studio: **Storage → New bucket**,
name `scan`, public **off**; then the same for `pending`.

Or in SQL:

```sql
insert into storage.buckets (id, name, public)
values ('scan', 'scan', false), ('pending', 'pending', false)
on conflict (id) do nothing;
```

Leave them with no Storage policies. The intake job on the Pi uses the service
key, and a file sitting in a bucket has not been read yet, so it has no space
and no owner to check a policy against. The `uploads` table that tracks them is
operator-only for the same reason: row level security on, no policies, no
privileges for `anon` or `authenticated`.

Do not set up a lifecycle rule on `pending`. The whole point of the bucket is
that things stay there until a person deals with them.

---

## Checking it worked

### Everything is protected

```sql
select relname, relrowsecurity as rls,
       (select count(*) from pg_policies p
         where p.tablename = c.relname) as policies
from pg_class c
where relnamespace = 'public'::regnamespace and relkind = 'r'
order by relname;
```

Expect nine tables, `rls` true on every one. `uploads` having zero policies is
correct — RLS on with no policy means nobody but the operator gets through.

### The seeded page is there and searchable

```sql
select space, slug, type, status, verified_at, stale_after, usage_count
from pages;

-- full-text only; there are no embeddings until the Jetson is flashed
select slug, round(score::numeric, 3) as score, stale, left(snippet, 60)
from search_pages('flash jetpack orin nano');
```

One row, `commons/answers/jetpack-flash-orin-nano`, `stable`, not stale.

### The cache actually hits

```sql
select freshness, matched_by, slug
from ask('How do I flash JetPack on the Jetson?');
```

`fresh | phrasing | answers/jetpack-flash-orin-nano` — an exact phrasing hit,
one index lookup, no model. Then a question nothing answers:

```sql
select freshness from ask('what does an Orin Nano cost');
select question, asked_by from asks where page_id is null order by asked_at desc limit 3;
```

`miss`, and a new row on the miss list. That list is what the library still
needs to learn.

### An Answer cannot be committed without a source

```sql
begin;
  insert into pages (space, slug, type, title, body)
  values ('commons', 'answers/probe', 'Answer', 'Probe', 'x');
commit;
-- ERROR: page ... is an Answer with no sources
```

It has to fail at `commit`, not at `insert` — the rule is a deferred constraint
trigger, so the page and its citations can arrive together. That is also why
clients write through `alex_write_page()` rather than two REST calls: PostgREST
gives every HTTP request its own transaction.

```sql
select alex_write_page(
  p_space  => 'commons', p_slug => 'answers/probe',
  p_type   => 'Answer',  p_title => 'Probe',
  p_body   => 'x',
  p_sources   => '[{"resource":"https://example.invalid/"}]'::jsonb,
  p_questions => array['probe question']);
```

That one succeeds, and lands as a **draft** — every write does.

Clean up when you are done:

```sql
delete from pages where slug = 'answers/probe';
```

### Nothing leaks out of a private space

Impersonate a caller by setting the claim psql-side:

```sql
-- Hermes: may read and write people/pirateben, and read commons
set local role authenticated;
set local request.jwt.claims = '{"role":"authenticated","alex_space":"agents/hermes"}';

select space, slug from pages;                    -- commons + its own space
select count(*) from chunks;                      -- only chunks of those pages
select count(*) from questions;                   -- only phrasings of those pages
select count(*) from sources;                     -- only citations of those pages
select id from spaces;                            -- cannot even see other space names

reset role;
```

Then a caller with no identity at all:

```sql
set local role anon;
set local request.jwt.claims = '{"role":"anon"}';
select space, count(*) from pages group by space;   -- commons, and nothing else
reset role;
```

The point of the chunks, questions and sources checks is that a similarity
search cannot surface text out of a space the caller has no grant for. If any
of those counts includes rows from a space that did not appear in the first
query, stop and fix it before putting anything private in the library.

### An agent cannot publish

```sql
set local role authenticated;
set local request.jwt.claims = '{"role":"authenticated","alex_space":"agents/hermes"}';

insert into pages (space, slug, type, title, body, status)
values ('agents/hermes', 'notes/test', 'Note', 'Test', 'x', 'stable')
returning status;      -- 'draft'. Not an error — overwritten.

reset role;
delete from pages where slug = 'notes/test';
```

And a person without the `promote` verb gets an error rather than a silent
downgrade. Ben has `promote` on `commons` from the seed; try it as someone who
does not.

### The client and the database normalise identically

This is the one that silently rots. `questions.normalized` is what a cached
answer is found by, and the client computes it locally to save a round trip. If
the two rules ever disagree, answers stay in the library and stop being found.

First, what your database thinks alphanumeric means:

```sql
show lc_ctype;
select normalize_question('Café  JetPack-6.2 _test_ ??');
```

On a UTF-8 locale that returns `café jetpack 6 2 test`. If it returns
`caf jetpack 6 2 test` your database was created with `LC_CTYPE=C`, POSIX
`[:alnum:]` is ASCII only, and every accented letter becomes a space. Alex will
still work — both sides of a comparison see the same stored value, because a
trigger recomputes it — but the client's local lookups will miss on any
non-English wording. Recreating the database with a UTF-8 locale is the only
real fix.

Then compare the two implementations directly:

```bash
python3 - <<'PY'
import sys; sys.path.insert(0, "../client")
from alex_client import normalize_question
for q in ["Café  JetPack-6.2 _test_ ??",
          "how do I flash JetPack on the Jetson?",
          "nv_tegra_release"]:
    print(repr(q), "->", repr(normalize_question(q)))
PY
```

Every line must match what `select normalize_question(...)` returns for the
same input. They do today; check again after touching either side.

---

## Rolling back

### One file at a time

Each file runs in a single transaction, so a failure leaves nothing behind.
There is nothing to undo after a failed apply.

### Undoing 004 (the seed)

```sql
begin;
  delete from pages  where space = 'commons'
                       and slug  = 'answers/jetpack-flash-orin-nano';
  delete from asks   where asked_at in ('2026-07-27T09:14:00Z','2026-07-27T09:31:00Z');
  delete from grants where space in ('commons','people/pirateben','agents/hermes');
  delete from spaces where id    in ('commons','people/pirateben','agents/hermes');
commit;
```

Deleting the page cascades to its questions, sources, chunks and history.
Deleting a space cascades to its grants; it will refuse if any page still lives
there, which is the safety you want.

### Undoing 003 (search)

```sql
begin;
  drop trigger  if exists questions_normalize on questions;
  drop trigger  if exists asks_normalize      on asks;
  drop function if exists alex_normalize_questions_row();
  drop function if exists alex_normalize_asks_row();
  drop function if exists alex_write_page(text, text, text, text, text, text,
                                          text[], jsonb, jsonb, text[], date,
                                          integer, text);
  drop function if exists ask(text);
  drop function if exists record_phrasing(uuid, text);
  drop function if exists search_pages(text, vector, text[], boolean,
                                       text[], text[], integer);
  drop function if exists internal_record_ask(uuid, text, text);
  drop function if exists internal_append_phrasing(uuid, text, text);
  drop function if exists is_stale(pages);
  drop function if exists shelf_life(text);
  drop function if exists normalize_question(text);
  drop function if exists current_principal();
commit;
notify pgrst, 'reload schema';
```

No data is lost. Search stops working; reads and writes through PostgREST do
not, except that an `Answer` can no longer be written, because there is nothing
left that can commit a page and its sources together.

### Undoing 002 (permissions)

Do this only when you know what you are doing, and never on anything with real
private content in it. Turning RLS off makes every space readable by anyone
with an API key.

```sql
begin;
  alter table pages         disable row level security;
  alter table page_versions disable row level security;
  alter table questions     disable row level security;
  alter table sources       disable row level security;
  alter table asks          disable row level security;
  alter table grants        disable row level security;
  alter table chunks        disable row level security;
  alter table spaces        disable row level security;
  alter table uploads       disable row level security;

  drop trigger  if exists pages_force_agent_drafts   on pages;
  drop trigger  if exists pages_stamp_version        on pages;
  drop trigger  if exists pages_answer_needs_sources on pages;
  drop trigger  if exists sources_answer_still_cited on sources;
  drop trigger  if exists uploads_touch_updated_at   on uploads;
commit;
```

The policies themselves can stay; with RLS disabled they do nothing, and
re-running `002_rls.sql` turns everything back on.

### Starting over completely

```sql
begin;
  drop table if exists chunks, page_versions, questions, sources, asks,
                       uploads, grants, pages, spaces cascade;
  drop type  if exists page_type, page_status, space_kind, upload_status;
commit;
```

That is every page, every citation, every recorded phrasing and the whole ask
log. There is no undo, and the two Storage buckets are untouched — the files in
them survive, and their rows in `uploads` do not.

---

## Notes for later

- **The vector index does not exist yet, on purpose.** At a few thousand chunks
  an exact scan is a few milliseconds and returns exactly the right neighbours;
  an HNSW build holds the whole graph in memory, which the Pi is already
  spending on Supabase, Gitea, SearXNG and the tunnel. The build command is at
  the bottom of `001_schema.sql`. Add it when `select count(*) from chunks`
  passes roughly 5,000, off-hours.
- **Policies are written to run once per query, not once per row.** Every
  identity call is wrapped in `(select ...)` and grant lookups go through
  `space in (select alex_spaces_with_verb('read'))`. Editing one back to a bare
  function call stays correct and gets slower in proportion to the table.
- **The `chunks` read policy is the one that runs in bulk**, so it is a
  subquery over `pages` rather than a per-row function call. `pages` row level
  security applies inside it, which is what makes that safe.
- **PDFs never touch the Pi.** Marker runs on the Jetson or on Zeus, as a batch
  job, and only the extracted text comes back.
