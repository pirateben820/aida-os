-- Alex — 001_schema.sql
-- Tables, types and indexes for the Pantheon's shared knowledge database.
--
-- Everything Alex knows lives in this database. There is no files-in-git vault.
-- Markdown is the body format of a page; OKF is the field schema, expressed as
-- columns plus a JSONB `extra`. The only things on disk are two Supabase Storage
-- buckets: `scan` (dropped in, waiting to be read) and `pending` (failed
-- extraction, or held back on purpose — nothing there is auto-deleted).
--
-- Apply order: 001_schema.sql, 002_rls.sql, 003_search.sql, 004_seed.sql.
-- Safe to run against a fresh Supabase, and safe to re-run.
--
-- Not in this file, on purpose:
--   * row level security, the grants policies, and the "AI writes are drafts"
--     trigger  -> 002_rls.sql
--   * the "an Answer must have at least one source" trigger -> 002_rls.sql
--     (it is a cross-table rule, so a CHECK constraint cannot express it)
--   * hybrid search and freshness functions -> 003_search.sql

begin;

-- ---------------------------------------------------------------------------
-- Extensions
-- ---------------------------------------------------------------------------
-- Supabase keeps extensions in the `extensions` schema. Creating the schema
-- first makes this file work on a plain Postgres too.

create schema if not exists extensions;

create extension if not exists vector    with schema extensions;  -- pgvector, embeddings
create extension if not exists pgcrypto  with schema extensions;  -- gen_random_uuid()

-- Every caller needs USAGE here, and it is easy to miss because the owner has
-- it implicitly. `search_pages` writes the pgvector operator as
-- OPERATOR(extensions.<=>) so it does not depend on the caller's search_path —
-- but that form still requires USAGE on the schema. Without this grant a
-- normal role gets "permission denied for schema extensions" the moment it
-- runs a similarity search, while the same query works fine as postgres.
-- Verified: this is exactly what happened on the first real run.
--
-- USAGE on a schema only permits *looking things up* in it. It grants nothing
-- over any table, so `to public` is the right scope and it also covers roles
-- that do not exist yet (PostgREST's anon/authenticated, a future librarian).
grant usage on schema extensions to public;

set search_path = public, extensions;

-- ---------------------------------------------------------------------------
-- Types
-- ---------------------------------------------------------------------------

do $$ begin
  create type space_kind as enum ('commons', 'person', 'agent');
exception when duplicate_object then null;
end $$;

do $$ begin
  create type page_type as enum ('Answer', 'Reference', 'Note', 'Decision', 'Project', 'Person');
exception when duplicate_object then null;
end $$;

do $$ begin
  create type page_status as enum ('draft', 'stable', 'deprecated');
exception when duplicate_object then null;
end $$;

do $$ begin
  create type upload_status as enum ('waiting', 'processing', 'done', 'failed', 'held');
exception when duplicate_object then null;
end $$;

-- ---------------------------------------------------------------------------
-- spaces
-- ---------------------------------------------------------------------------

create table if not exists spaces (
  id          text primary key
              check (id = lower(id) and id ~ '^[a-z0-9][a-z0-9._/-]*$'),
  kind        space_kind not null,
  owner       text not null,
  title       text,
  created_at  timestamptz not null default now()
);

comment on table spaces is
  'The places a page can live. One row per space: "commons" (shared and checked), '
  '"people/<user>" (a person''s own space), "agents/<agent>" (an agent''s own space). '
  'A space id is also the first part of a page''s path in the UI folder tree.';
comment on column spaces.owner is
  'The principal who owns this space and can always read and write it. Usually a '
  'username such as "pirateben", or an agent id such as "agents/hermes".';

-- ---------------------------------------------------------------------------
-- pages
-- ---------------------------------------------------------------------------

create table if not exists pages (
  id            uuid primary key default gen_random_uuid(),
  space         text not null references spaces(id) on update cascade,
  slug          text not null
                check (slug = lower(slug) and slug ~ '^[a-z0-9][a-z0-9._/-]*$'),

  type          page_type   not null,
  title         text        not null check (length(btrim(title)) > 0),
  description   text,
  body          text        not null default '',
  status        page_status not null default 'draft',
  tags          text[]      not null default '{}',

  -- Any OKF header key that does not have a column of its own: `resource`,
  -- `supersedes`, `author`, and anything a future tool adds. OKF forbids
  -- rejecting a page over unknown keys, so they are kept, not dropped.
  extra         jsonb       not null default '{}'::jsonb,

  generated_by  text,
  generated_at  timestamptz,
  verified_by   text,
  verified_at   timestamptz,
  stale_after   date,

  usage_count   integer not null default 0 check (usage_count >= 0),
  version       integer not null default 1 check (version >= 1),

  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),

  search        tsvector generated always as (
                  to_tsvector(
                    'english',
                    coalesce(title, '') || ' ' ||
                    coalesce(description, '') || ' ' ||
                    coalesce(body, '')
                  )
                ) stored,

  constraint pages_space_slug_key unique (space, slug)
);

comment on table pages is
  'Every page in the library — the answers, references, notes, decisions, projects '
  'and people. The body is markdown text; the header fields are the columns around '
  'it. This table is the source of truth. Nothing on disk is.';
comment on column pages.slug is
  'Path within the space, e.g. "answers/jetpack-flash". Slashes are what the UI '
  'renders as a folder tree — there are no real folders.';
comment on column pages.status is
  'draft = not reviewed (all AI writes land here), stable = a person promoted it, '
  'deprecated = superseded or no longer true. Never hard-delete; deprecate.';
comment on column pages.verified_at is
  'When a person or job last confirmed this is still true. Freshness is measured '
  'from here, not from updated_at.';
comment on column pages.stale_after is
  'On and after this date the page counts as stale and is dropped from results '
  'before a model sees it. Set explicitly, or computed from verified_at plus the '
  'shelf life for the page type.';
comment on column pages.usage_count is
  'How many times this page has been served. Drives re-verification order — the '
  'question asked twenty times gets rechecked before the one asked once.';
comment on column pages.search is
  'Full-text index of title, description and body. Half of hybrid search; the '
  'chunks table holds the other half.';

create index if not exists pages_space_status_idx  on pages (space, status);
create index if not exists pages_verified_at_idx   on pages (verified_at);
create index if not exists pages_stale_after_idx   on pages (stale_after);
create index if not exists pages_type_idx          on pages (type);
create index if not exists pages_usage_count_idx   on pages (usage_count desc);
create index if not exists pages_search_gin        on pages using gin (search);
create index if not exists pages_tags_gin          on pages using gin (tags);
create index if not exists pages_extra_gin         on pages using gin (extra jsonb_path_ops);

-- The review queue: every AI write lands as a draft and a person works
-- through them. Partial, so it stays the size of the backlog rather than the
-- size of the library.
create index if not exists pages_drafts_idx
  on pages (updated_at desc)
  where status = 'draft';

-- ---------------------------------------------------------------------------
-- page_versions
-- ---------------------------------------------------------------------------

create table if not exists page_versions (
  id          bigint generated always as identity primary key,
  page_id     uuid    not null references pages(id) on delete cascade,
  version     integer not null check (version >= 1),
  body        text    not null,
  header      jsonb   not null default '{}'::jsonb,
  changed_by  text    not null,
  changed_at  timestamptz not null default now(),

  constraint page_versions_page_version_key unique (page_id, version)
);

comment on table page_versions is
  'Append-only history of every page. Git is not the store any more, so the '
  'database owns "who changed this, when, and what did it say before". One row '
  'per saved version; rows are never updated or deleted.';
comment on column page_versions.header is
  'Snapshot of the page''s header fields at that version — type, title, tags, '
  'status, dates and extra — so an old version can be restored whole.';

create index if not exists page_versions_page_idx on page_versions (page_id, version desc);

-- ---------------------------------------------------------------------------
-- questions
-- ---------------------------------------------------------------------------

create table if not exists questions (
  id          bigint generated always as identity primary key,
  page_id     uuid not null references pages(id) on delete cascade,
  text        text not null check (length(btrim(text)) > 0),
  normalized  text not null check (length(btrim(normalized)) > 0),
  created_at  timestamptz not null default now(),

  constraint questions_page_normalized_key unique (page_id, normalized)
);

comment on table questions is
  'Every phrasing that has ever landed on a page. Grows on each ask. This is the '
  'cheap half of dedupe: a phrasing seen before is matched by string, with no '
  'embedding and no model call.';
comment on column questions.normalized is
  'The question lowercased, punctuation stripped, whitespace collapsed. Matching '
  'is done on this, never on the raw text.';

create index if not exists questions_normalized_idx on questions (normalized);
create index if not exists questions_page_idx       on questions (page_id);

-- ---------------------------------------------------------------------------
-- sources
-- ---------------------------------------------------------------------------

create table if not exists sources (
  id             bigint generated always as identity primary key,
  page_id        uuid not null references pages(id) on delete cascade,
  resource       text not null check (length(btrim(resource)) > 0),
  title          text,
  last_modified  date,
  created_at     timestamptz not null default now(),

  constraint sources_page_resource_key unique (page_id, resource)
);

comment on table sources is
  'What a page was built from — a URL, or another page. When a page goes stale '
  'these are rechecked first; if nothing here moved, verified_at is re-stamped '
  'and no research runs. An Answer with no rows here is invalid (enforced by a '
  'trigger in 002_rls.sql) — it is a guess wearing a date.';
comment on column sources.resource is
  'URI of the source. Either an external URL, or an internal reference of the '
  'form "alex://<space>/<slug>".';
comment on column sources.last_modified is
  'Last-modified date the source itself reported, when it reported one. Used to '
  'decide cheaply whether anything actually changed.';

create index if not exists sources_page_idx     on sources (page_id);
create index if not exists sources_resource_idx on sources (resource);

-- ---------------------------------------------------------------------------
-- asks
-- ---------------------------------------------------------------------------

create table if not exists asks (
  id          bigint generated always as identity primary key,
  question    text not null,
  normalized  text not null,
  asked_by    text,
  page_id     uuid references pages(id) on delete set null,
  asked_at    timestamptz not null default now()
);

comment on table asks is
  'One row per question asked, hit or miss. Rows with a null page_id are the miss '
  'list: what the library still needs to learn. There is no separate log file.';
comment on column asks.page_id is
  'The page that answered. Null means nothing was found — a miss. Set to null '
  'again if the page it pointed at is later deleted.';

create index if not exists asks_normalized_idx on asks (normalized);
create index if not exists asks_asked_at_idx   on asks (asked_at desc);
create index if not exists asks_page_idx       on asks (page_id) where page_id is not null;

-- The asks RLS policy is `asked_by = <the caller>`, so every read of this
-- table filters on asked_by first. Without this index that is a sequential
-- scan of the whole log on a Pi.
create index if not exists asks_asked_by_idx on asks (asked_by, asked_at desc);

-- The miss list. Partial, so it stays small no matter how many hits pile up:
-- "what keeps getting asked that we cannot answer", grouped by wording.
create index if not exists asks_missed_idx
  on asks (normalized, asked_at desc)
  where page_id is null;

-- Same list, ordered the way the librarian actually reads it: most recent
-- first, no grouping. asks_missed_idx above cannot serve this because its
-- leading column is `normalized`.
create index if not exists asks_missed_recent_idx
  on asks (asked_at desc)
  where page_id is null;

-- ---------------------------------------------------------------------------
-- grants
-- ---------------------------------------------------------------------------

create table if not exists grants (
  space       text not null references spaces(id) on update cascade on delete cascade,
  who         text not null,
  verbs       text[] not null default '{}'
              check (verbs <@ array['read','write','promote']::text[]),
  granted_by  text,
  granted_at  timestamptz not null default now(),

  primary key (space, who)
);

comment on table grants is
  'The permission table. Default deny: no row means no access. Enforced by row '
  'level security in 002_rls.sql, so a bug in any service cannot leak a private '
  'space. Grants are data, not code — adding an agent is one row.';
comment on column grants.who is
  'The principal being granted access: a username, an agent id such as '
  '"agents/hermes", or "*" meaning everyone. commons is granted read by "*".';
comment on column grants.verbs is
  'Subset of: read (may appear in search results and be fetched), write (may '
  'create and update pages here), promote (may publish a page into commons as '
  'stable). An agent write always lands as draft regardless of verbs.';

create index if not exists grants_who_idx on grants (who);

-- ---------------------------------------------------------------------------
-- chunks
-- ---------------------------------------------------------------------------

create table if not exists chunks (
  id          bigint generated always as identity primary key,
  page_id     uuid    not null references pages(id) on delete cascade,
  idx         integer not null check (idx >= 0),
  content     text    not null,
  embedding   vector(768),
  created_at  timestamptz not null default now(),

  constraint chunks_page_idx_key unique (page_id, idx)
);

comment on table chunks is
  'Page bodies cut into pieces by Chonkie and embedded with Ollama '
  'nomic-embed-text (768 dimensions) on the Jetson. The vector half of hybrid '
  'search. Derived data: delete it and it can be rebuilt from pages.';
comment on column chunks.idx is
  'Position of this chunk within its page, from 0. Lets neighbouring chunks be '
  'stitched back together for context.';
comment on column chunks.embedding is
  'Null until the Jetson has embedded it. Rows with a null embedding are the '
  'indexing backlog.';

create index if not exists chunks_page_idx on chunks (page_id, idx);
create index if not exists chunks_pending_idx on chunks (page_id) where embedding is null;

-- --- Vector index: deliberately NOT created yet ---------------------------
--
-- At a few thousand chunks an exact scan over vector(768) is a few
-- milliseconds, and exact search returns exactly the right neighbours. An HNSW
-- index adds nothing at that size, and building one holds the whole graph in
-- memory — RAM the Pi is already spending on Supabase, Gitea, SearXNG and the
-- tunnel.
--
-- Add it when `select count(*) from chunks` passes roughly 5,000 and search
-- latency is actually measurable. Build it off-hours; expect the build to be
-- the expensive part, not the queries afterwards.
--
--   set maintenance_work_mem = '256MB';   -- raise only for the build, then reset
--   create index concurrently chunks_embedding_hnsw
--     on chunks using hnsw (embedding vector_cosine_ops)
--     with (m = 16, ef_construction = 64);
--   reset maintenance_work_mem;
--
-- Notes for when that day comes:
--   * cosine ops must match the distance operator the search function uses (<=>).
--   * `concurrently` keeps the table readable during the build.
--   * ivfflat is the cheaper-to-build alternative if HNSW turns out too heavy
--     for the Pi, but it needs the table populated first and a lists parameter
--     tuned to row count.
-- ---------------------------------------------------------------------------

-- ---------------------------------------------------------------------------
-- uploads
-- ---------------------------------------------------------------------------

create table if not exists uploads (
  id            bigint generated always as identity primary key,
  hash          text not null,
  filename      text not null,
  bucket        text not null check (bucket in ('scan', 'pending')),
  status        upload_status not null default 'waiting',
  page_id       uuid references pages(id) on delete set null,
  error         text,
  bytes         bigint check (bytes >= 0),
  content_type  text,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),

  constraint uploads_hash_key unique (hash)
);

comment on table uploads is
  'Tracks the two Supabase Storage buckets, the only files on disk. "scan" holds '
  'things dropped in waiting to be read; "pending" holds failed extractions and '
  'anything held back on purpose — don''t delete yet, we might fix it. Nothing in '
  'pending is auto-deleted.';
comment on column uploads.hash is
  'Content hash of the file. Unique, so dropping the same document in twice does '
  'not produce two pages.';
comment on column uploads.status is
  'waiting = sitting in scan, processing = being read, done = a page was made, '
  'failed = extraction broke (moved to pending, see error), held = parked in '
  'pending on purpose.';
comment on column uploads.page_id is
  'The page this file produced, once one exists.';

create index if not exists uploads_status_idx on uploads (status, created_at);
create index if not exists uploads_bucket_idx on uploads (bucket);
create index if not exists uploads_page_idx   on uploads (page_id) where page_id is not null;

commit;
