-- Alex — 002_rls.sql
-- Row level security, the grants policies, and the write-path triggers.
--
-- 001 built the tables. This file decides who may see and change what, and it
-- does it in the database rather than in a service, so a bug in the API, the
-- Discord bot or an agent's tool call cannot leak a private space.
--
-- Default deny. Every table gets RLS turned on, and nothing is readable or
-- writable except through a policy written below. A table with RLS on and no
-- policy is reachable only by `service_role` (which carries BYPASSRLS) and by
-- the database owner — that is deliberate for the operator-only tables.
--
-- The rules, in one paragraph: the commons is readable by everyone; your own
-- space is yours; anything else takes a row in `grants`. Chunks, questions,
-- sources and history inherit their page's visibility, so a similarity search
-- can never surface text out of a space the caller may not read. Anything
-- written by a caller whose space starts with `agents/` lands as a draft, no
-- matter what it submitted. Publishing anything as `stable` takes the
-- `promote` verb. An Answer with no sources is rejected at commit.
--
-- Apply order: 001_schema.sql, 002_rls.sql, 003_search.sql, 004_seed.sql.
-- Safe to re-run.
--
-- OPERATOR NOTE — apply this as the same role that owns the tables (on
-- Supabase: `postgres`). The helper functions are SECURITY DEFINER so they can
-- read `grants` and `spaces` without tripping over those tables' own RLS. If
-- they end up owned by a role that does not own the tables, every policy
-- silently evaluates to false and the whole library goes dark.

begin;

set search_path = public, extensions;

-- ---------------------------------------------------------------------------
-- Who is calling
-- ---------------------------------------------------------------------------
--
-- Identity comes from the Supabase JWT. PostgREST puts the verified claims of
-- the bearer token into the `request.jwt.claims` setting for the duration of
-- the request; these functions only read it, they never trust anything a
-- client can set directly.
--
-- THE CLAIM: `alex_space` — the caller's own space id, exactly as it appears
-- in `spaces.id`. For example `people/pirateben` or `agents/hermes`.
--
-- It is read from two places, in order:
--   1. a top level claim   {"alex_space": "agents/hermes"}
--   2. inside app_metadata {"app_metadata": {"alex_space": "agents/hermes"}}
--
-- `app_metadata` is the right home for it on Supabase: it is server-controlled
-- and goes into the token via a custom access token hook. `user_metadata` is
-- writable by the user themselves and is NEVER read here — a caller must not
-- be able to rename itself into someone else's space.
--
-- No claim means no identity, which means commons and nothing else.
--
-- The value is also shape-checked: it has to look like `people/<name>` or
-- `agents/<name>`, one slash, no path tricks. Anything else is treated as no
-- identity at all. Without that check a token claiming
-- `people/agents/hermes` would strip to the principal `agents/hermes` and
-- collect Hermes' grants.

create or replace function public.current_space()
returns text
language sql
stable
set search_path = ''
as $$
  select case
           when claimed ~ '^(people|agents)/[a-z0-9][a-z0-9._-]*$' then claimed
           else null
         end
  from (
    select nullif(
             coalesce(
               claims ->> 'alex_space',
               claims -> 'app_metadata' ->> 'alex_space'
             ),
             ''
           ) as claimed
    from (
      select nullif(current_setting('request.jwt.claims', true), '')::jsonb as claims
    ) jwt
  ) c;
$$;

comment on function public.current_space() is
  'The caller''s own space id, read from the `alex_space` claim of the Supabase '
  'JWT (top level, or inside app_metadata — never user_metadata, which the user '
  'can edit). Null when there is no token: that caller sees the commons only. '
  'Every policy in this file is built on this one function.';

-- The bare principal name behind that space. `grants.who` and `spaces.owner`
-- hold a username for a person ("pirateben") but the full id for an agent
-- ("agents/hermes"), so this strips the `people/` prefix and leaves everything
-- else alone. It means one grant row works whichever form was written.

create or replace function public.alex_current_principal()
returns text
language sql
stable
set search_path = ''
as $$
  select case
           when public.current_space() like 'people/%'
             then substring(public.current_space() from 8)
           else public.current_space()
         end;
$$;

comment on function public.alex_current_principal() is
  'The caller as `grants.who` and `spaces.owner` spell it: "people/pirateben" '
  'becomes "pirateben", "agents/hermes" stays "agents/hermes".';

-- Is this the operator rather than a client?
--
-- Two cases, and only two: a psql session or a cron job (no PostgREST request,
-- so no `request.jwt.claims` at all), or a request carrying the service key
-- (claims present, role `service_role`). Both already bypass RLS by role
-- attribute; this function is how the *triggers* recognise them, because a
-- trigger runs regardless of who bypassed what.
--
-- An anon or authenticated request always has claims with some other role, so
-- it is never the operator. Note the deliberate ordering of the two arms: the
-- `->> 'role'` cast is only reached when the setting is non-empty.

create or replace function public.alex_is_operator()
returns boolean
language sql
stable
set search_path = ''
as $$
  select nullif(current_setting('request.jwt.claims', true), '') is null
      or coalesce(
           nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role',
           ''
         ) = 'service_role';
$$;

comment on function public.alex_is_operator() is
  'True for a psql session, a cron job, or a request made with the service key. '
  'Used by the write-path triggers, which fire for everyone including the roles '
  'that bypass row level security.';

-- ---------------------------------------------------------------------------
-- What they may do with a space
-- ---------------------------------------------------------------------------
--
-- SECURITY DEFINER on purpose: these read `grants` and `spaces`, both of which
-- have RLS of their own, and a policy that queried an RLS-protected table
-- through the caller's own permissions would recurse.
--
-- The set-returning form is the one the policies use, and that is a
-- performance decision, not a style one. A policy written as
-- `alex_has_verb(space, 'read')` takes the row's space as an argument, so
-- Postgres must call it once per candidate row — two index lookups per row,
-- on a Pi, for every scan of `pages`. Written as
-- `space in (select alex_spaces_with_verb('read'))` the argument is constant,
-- so the planner runs it once and hashes the result. Same answer, one call.

create or replace function public.alex_spaces_with_verb(verb text)
returns setof text
language sql
stable
security definer
set search_path = ''
as $$
  -- Owning a space carries every verb, always. That is how a person keeps
  -- control of the agent spaces they created.
  select s.id
    from public.spaces s
   where public.alex_current_principal() is not null
     and s.owner = public.alex_current_principal()
  union
  select g.space
    from public.grants g
   where verb = any (g.verbs)
     and (g.who = '*'
          or (public.current_space() is not null
              and g.who = public.current_space())
          or (public.alex_current_principal() is not null
              and g.who = public.alex_current_principal()));
$$;

comment on function public.alex_spaces_with_verb(text) is
  'Every space this caller holds the given verb on, by grant or by ownership. '
  'The policies use this rather than alex_has_verb() so the lookup happens once '
  'per query instead of once per row.';

create or replace function public.alex_has_verb(target_space text, verb text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.alex_spaces_with_verb(verb) as g(space)
    where g.space = target_space
  );
$$;

comment on function public.alex_has_verb(text, text) is
  'True when a row in `grants` hands this caller the verb on this space, or the '
  'caller owns the space. `who = ''*''` means everyone, including callers with no '
  'token at all. Convenience wrapper over alex_spaces_with_verb() for the '
  'triggers, which check one space at a time; the policies use the set form.';

create or replace function public.alex_can_read(target_space text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select target_space = 'commons'
      or target_space = public.current_space()
      or public.alex_has_verb(target_space, 'read');
$$;

create or replace function public.alex_can_write(target_space text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (target_space = public.current_space() and target_space <> 'commons')
      or public.alex_has_verb(target_space, 'write');
$$;

comment on function public.alex_can_write(text) is
  'Writing to the commons is never implied by identity — it always needs a '
  'grant. A token claiming `alex_space: commons` therefore gets nothing extra, '
  'which is the point: the commons is the shared, checked library.';

-- Visibility of everything hanging off a page. One definition, used by chunks,
-- questions, sources and history, so those four cannot drift apart.

create or replace function public.alex_page_readable(target_page uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.pages p
    where p.id = target_page and public.alex_can_read(p.space)
  );
$$;

create or replace function public.alex_page_writable(target_page uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.pages p
    where p.id = target_page and public.alex_can_write(p.space)
  );
$$;

grant execute on function public.current_space()                 to public;
grant execute on function public.alex_is_operator()              to public;
grant execute on function public.alex_current_principal()        to public;
grant execute on function public.alex_spaces_with_verb(text)     to public;
grant execute on function public.alex_has_verb(text, text)       to public;
grant execute on function public.alex_can_read(text)             to public;
grant execute on function public.alex_can_write(text)            to public;
grant execute on function public.alex_page_readable(uuid)        to public;
grant execute on function public.alex_page_writable(uuid)        to public;

-- ---------------------------------------------------------------------------
-- RLS on, everywhere
-- ---------------------------------------------------------------------------
--
-- FORCE ROW LEVEL SECURITY is deliberately not used. The table owner must stay
-- exempt or the SECURITY DEFINER helpers above, and the history trigger, stop
-- working. `service_role` bypasses all of this by role attribute — treat that
-- key as the operator, and never hand it to an agent (see the note by the
-- force-draft trigger).

alter table public.pages         enable row level security;
alter table public.page_versions enable row level security;
alter table public.questions     enable row level security;
alter table public.sources       enable row level security;
alter table public.asks          enable row level security;
alter table public.grants        enable row level security;
alter table public.chunks        enable row level security;
alter table public.spaces        enable row level security;
alter table public.uploads       enable row level security;

-- ---------------------------------------------------------------------------
-- pages
-- ---------------------------------------------------------------------------
--
-- Every call below is wrapped in `(select ...)`. That is not decoration: a
-- bare `public.current_space()` in a policy is re-evaluated for every row
-- scanned, while `(select public.current_space())` becomes an InitPlan the
-- planner runs once. On a table the size of `pages` that is the difference
-- between one function call and one per row. Same for
-- `space in (select public.alex_spaces_with_verb('read'))`, which Postgres
-- executes once and hashes. Do not "simplify" these back.

-- Everyone. No token needed: the commons is the shared library.
drop policy if exists pages_read_commons on public.pages;
create policy pages_read_commons on public.pages
  for select to public
  using (space = 'commons');

-- You, in your own space — whatever `alex_space` says you are.
drop policy if exists pages_read_own on public.pages;
create policy pages_read_own on public.pages
  for select to public
  using (space = (select public.current_space()));

-- Somebody else, only where a grants row hands this caller 'read'.
drop policy if exists pages_read_granted on public.pages;
create policy pages_read_granted on public.pages
  for select to public
  using (space in (select public.alex_spaces_with_verb('read')));

-- You, creating a page in your own space. Not the commons: that needs a grant.
drop policy if exists pages_insert_own on public.pages;
create policy pages_insert_own on public.pages
  for insert to public
  with check (space = (select public.current_space()) and space <> 'commons');

-- Somebody else, only where a grants row hands this caller 'write'.
drop policy if exists pages_insert_granted on public.pages;
create policy pages_insert_granted on public.pages
  for insert to public
  with check (space in (select public.alex_spaces_with_verb('write')));

-- You, editing a page in your own space. The check runs on the row before and
-- after, so a page cannot be dragged out of your space into one you may not
-- write, or the other way round.
drop policy if exists pages_update_own on public.pages;
create policy pages_update_own on public.pages
  for update to public
  using      (space = (select public.current_space()) and space <> 'commons')
  with check (space = (select public.current_space()) and space <> 'commons');

-- Somebody else's space, only with a 'write' grant, same before-and-after rule.
drop policy if exists pages_update_granted on public.pages;
create policy pages_update_granted on public.pages
  for update to public
  using      (space in (select public.alex_spaces_with_verb('write')))
  with check (space in (select public.alex_spaces_with_verb('write')));

-- No DELETE policy, for anyone. Pages are deprecated, never hard-deleted —
-- see the note on pages.status in 001. Removing one for real is an operator
-- job with the service key.

-- ---------------------------------------------------------------------------
-- chunks
-- ---------------------------------------------------------------------------

-- Anyone who can read the page. This single line is what stops a similarity
-- search returning the text of a chunk out of a space the caller cannot see:
-- the vector scan never gets the row in the first place, so there is nothing
-- to filter out later and nothing to forget to filter.
--
-- Written as a subquery over `pages` rather than as alex_page_readable(page_id)
-- for one reason: this is the only policy evaluated in bulk. A vector search
-- touches every embedded chunk, and a per-row SECURITY DEFINER call there
-- would be thousands of function invocations per query on a Pi. The subquery
-- is uncorrelated, so it runs once and is hashed. `pages` has its own row
-- level security and it applies inside this expression, which is exactly what
-- makes the shortcut safe: the set of ids is the set of pages the caller can
-- read, computed by the same policies as a direct read of `pages`.
drop policy if exists chunks_read on public.chunks;
create policy chunks_read on public.chunks
  for select to public
  using (page_id in (select p.id from public.pages p));

-- No write policies. Chunks are derived data produced by the indexer on the
-- Jetson, which runs with the service key. Nothing a client writes belongs here.

-- ---------------------------------------------------------------------------
-- questions
-- ---------------------------------------------------------------------------

-- Anyone who can read the page. A phrasing that landed on a private page is
-- itself private — it says what somebody wanted to know.
drop policy if exists questions_read on public.questions;
create policy questions_read on public.questions
  for select to public
  using (public.alex_page_readable(page_id));

-- Anyone who may write the page: the ask loop appends the exact wording that
-- hit it. Insert and update are both here because that append is an upsert on
-- (page_id, normalized).
drop policy if exists questions_insert on public.questions;
create policy questions_insert on public.questions
  for insert to public
  with check (public.alex_page_writable(page_id));

drop policy if exists questions_update on public.questions;
create policy questions_update on public.questions
  for update to public
  using      (public.alex_page_writable(page_id))
  with check (public.alex_page_writable(page_id));

-- ---------------------------------------------------------------------------
-- sources
-- ---------------------------------------------------------------------------

-- Anyone who can read the page. Citations travel with the thing they cite.
drop policy if exists sources_read on public.sources;
create policy sources_read on public.sources
  for select to public
  using (public.alex_page_readable(page_id));

-- Anyone who may write the page. This has to exist or an Answer could never be
-- created: the constraint trigger below demands at least one source by the end
-- of the transaction that inserts the page.
drop policy if exists sources_insert on public.sources;
create policy sources_insert on public.sources
  for insert to public
  with check (public.alex_page_writable(page_id));

drop policy if exists sources_update on public.sources;
create policy sources_update on public.sources
  for update to public
  using      (public.alex_page_writable(page_id))
  with check (public.alex_page_writable(page_id));

-- ---------------------------------------------------------------------------
-- page_versions
-- ---------------------------------------------------------------------------

-- Anyone who can read the page can read its history. Old versions of a private
-- page are as private as the page.
drop policy if exists page_versions_read on public.page_versions;
create policy page_versions_read on public.page_versions
  for select to public
  using (public.alex_page_readable(page_id));

-- No insert, update or delete policy, on purpose. History is written only by
-- the trigger below, which is SECURITY DEFINER. Nobody can forge a version row
-- and nobody can erase one.

-- ---------------------------------------------------------------------------
-- asks
-- ---------------------------------------------------------------------------

-- Only the questions you asked. The full ask log, and the miss list built from
-- it, are operator territory — that is a picture of what everyone wanted to
-- know and it does not belong to any one caller.
-- `asked_by` holds a space id — the same string `current_space()` returns and
-- the same string the policies below compare against. 003_search.sql's
-- internal_record_ask() fills it in from current_space() rather than trusting
-- a caller-supplied name, so these two can never disagree about who asked.
drop policy if exists asks_read on public.asks;
create policy asks_read on public.asks
  for select to public
  using (asked_by = (select public.current_space()));

-- Any identified caller may log its own question, hit or miss, and may only
-- log it under its own name. If it names a page, it has to be a page it can
-- actually read — otherwise the ask log becomes a way to probe for page ids.
drop policy if exists asks_insert on public.asks;
create policy asks_insert on public.asks
  for insert to public
  with check (
    asked_by = (select public.current_space())
    and (page_id is null or public.alex_page_readable(page_id))
  );

-- ---------------------------------------------------------------------------
-- spaces
-- ---------------------------------------------------------------------------

-- The folder tree the UI draws: the commons, your own space, and any space you
-- were granted. A space you cannot read does not exist as far as you are
-- concerned — you cannot even learn its name.
drop policy if exists spaces_read on public.spaces;
create policy spaces_read on public.spaces
  for select to public
  using (
    id = 'commons'
    or id = (select public.current_space())
    or id in (select public.alex_spaces_with_verb('read'))
  );

-- No write policies. Creating a space is an operator job (004_seed.sql, or the
-- service key), not something a caller does mid-request.

-- ---------------------------------------------------------------------------
-- grants
-- ---------------------------------------------------------------------------

-- Two things you may see: who else has access to a space you can already read,
-- and every grant that was made to you. Nothing else — the grants table would
-- otherwise list every space that exists.
drop policy if exists grants_read on public.grants;
create policy grants_read on public.grants
  for select to public
  using (
    space = 'commons'
    or space = (select public.current_space())
    or space in (select public.alex_spaces_with_verb('read'))
    or who = (select public.current_space())
    or who = (select public.alex_current_principal())
  );

-- No write policies, and this is the important one. Handing out access is an
-- operator action with the service key. If a caller could write this table it
-- could grant itself anything, and the whole file above would be decoration.

-- ---------------------------------------------------------------------------
-- uploads
-- ---------------------------------------------------------------------------

-- No policies at all. RLS is on and nothing gets through. `scan` and `pending`
-- are the two holding areas on disk; a file sitting in them has not been read
-- yet and so has no space and no owner to check against. The intake job on the
-- Pi runs with the service key.
--
-- The Storage buckets themselves are a separate access-control surface —
-- policies on `storage.objects` — and are not configured by this file.

-- ---------------------------------------------------------------------------
-- Triggers: what counts as a change
-- ---------------------------------------------------------------------------
--
-- Serving a page bumps `usage_count`, and re-checking an unchanged source
-- re-stamps `verified_at`. Neither of those is a new version of the page and
-- neither means an agent touched the content. Both triggers below share this
-- one definition so they can never disagree about it.
--
-- `stale_after` is on the not-content side, and that is a deliberate change
-- from an earlier draft that counted it. Counting it broke the cheap half of
-- the freshness loop: freshness is measured from `stale_after` when a page has
-- one, so "recheck the sources, nothing moved, re-stamp the date" has to move
-- `stale_after` too — and if that demoted the page, no agent could ever
-- re-verify anything that carried an explicit expiry. It also bought nothing.
-- An agent that can write a page can already re-stamp `verified_at` forever,
-- which keeps a page with no explicit date alive indefinitely; treating the
-- two stamps differently only made explicit dates worse to use.
--
-- What still protects a stable page: an agent that changes the body, title,
-- tags, type or extra knocks it straight back to draft, and only a caller with
-- the `promote` verb can raise it again.

create or replace function public.alex_page_content_changed(
  old_row public.pages,
  new_row public.pages
)
returns boolean
language sql
immutable
set search_path = ''
as $$
  select old_row.space       is distinct from new_row.space
      or old_row.slug        is distinct from new_row.slug
      or old_row.type        is distinct from new_row.type
      or old_row.title       is distinct from new_row.title
      or old_row.description is distinct from new_row.description
      or old_row.body        is distinct from new_row.body
      or old_row.status      is distinct from new_row.status
      or old_row.tags        is distinct from new_row.tags
      or old_row.extra       is distinct from new_row.extra;
$$;

comment on function public.alex_page_content_changed(public.pages, public.pages) is
  'True when an update changes what the page says. Counters, verification '
  'stamps, stale_after and updated_at are not content: an ask that increments '
  'usage_count must not create a version row or demote a stable page, and '
  're-stamping a freshness date is verification, not editing.';

-- ---------------------------------------------------------------------------
-- Trigger: AI writes are drafts, and promoting takes the promote verb
-- ---------------------------------------------------------------------------
--
-- The rule from the decisions file: an agent can never produce a stable page.
-- Not "should not" — cannot. Status is overwritten here regardless of what was
-- submitted, so it does not matter whether the agent lied, guessed, or found a
-- bug in the API. Only a person promotes to stable.
--
-- An agent that only bumps a counter leaves status alone; an agent that
-- changes the content of a stable page knocks it back to draft, because it now
-- needs a person to look at it again.
--
-- The second half is the `promote` verb. `grants.verbs` has always listed it,
-- but until this trigger nothing checked it: anyone with `write` could set
-- status to stable, which made write and promote the same permission and the
-- third verb decoration. Promotion is now its own act, and it fails loudly
-- rather than silently, because "I marked it stable and it stayed a draft" is
-- a worse outcome than an error.
--
-- Three kinds of caller, in order:
--
--   operator (psql, cron, service key)   trusted, nothing enforced
--   agents/<name>                        always draft, never stable
--   anyone else                          needs `promote` on the target space,
--                                        which space ownership also grants
--
-- A request whose token carries no usable `alex_space` claim lands in the
-- third branch and is refused, which is right: an unidentified caller cannot
-- stand behind anything being true.

create or replace function public.alex_force_agent_drafts()
returns trigger
language plpgsql
set search_path = ''
as $$
declare
  caller text := public.current_space();
begin
  if public.alex_is_operator() then
    return new;
  end if;

  if caller like 'agents/%' then
    if tg_op = 'INSERT' then
      new.status := 'draft';
    elsif public.alex_page_content_changed(old, new) then
      new.status := 'draft';
    else
      -- Counter bumps and re-stamps: leave the status exactly as it was. An
      -- agent cannot raise it and cannot lower it either.
      new.status := old.status;
    end if;

    return new;
  end if;

  -- A person, or a caller with no usable identity.
  if new.status = 'stable'
     and (tg_op = 'INSERT' or old.status is distinct from 'stable')
     and not public.alex_has_verb(new.space, 'promote')
  then
    raise exception
      using errcode = 'insufficient_privilege',
            message = format(
              'no promote grant on space %L, so %L cannot be published as stable',
              new.space, new.slug),
            hint    = 'Leave it as a draft. Promoting is a person saying they '
                      'stand behind this being true, and it needs a row in '
                      'grants with the promote verb, or ownership of the space.';
  end if;

  return new;
end;
$$;

drop trigger if exists pages_force_agent_drafts on public.pages;
create trigger pages_force_agent_drafts
  before insert or update on public.pages
  for each row execute function public.alex_force_agent_drafts();

-- Fire even when session_replication_role is set to 'replica' — that setting
-- is how a superuser normally switches triggers off during a restore, and this
-- one should not be switchable off.
alter table public.pages enable always trigger pages_force_agent_drafts;

-- ---------------------------------------------------------------------------
-- Trigger: version bump and history
-- ---------------------------------------------------------------------------
--
-- Git is not the store any more, so the database owns history. Every content
-- change pushes the previous row into page_versions and increments the
-- version. `pages` always holds the current text; `page_versions` holds every
-- text it had before that.
--
-- SECURITY DEFINER so the history row gets written even though page_versions
-- has no insert policy. That is the point: the trigger is the only writer.
--
-- Trigger names matter here. Postgres fires BEFORE triggers in alphabetical
-- order, and `pages_force_agent_drafts` has to run before
-- `pages_stamp_version` so the forced status is what gets compared and
-- recorded. f sorts before s. Do not rename either one without checking that.

create or replace function public.alex_stamp_page_version()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    new.version    := 1;          -- a page always starts at 1, whatever was sent
    new.updated_at := now();
    return new;
  end if;

  if not public.alex_page_content_changed(old, new) then
    -- Not a new version of anything, and not an update either. Serving a page
    -- bumps usage_count on every single ask; if that moved updated_at, the
    -- draft review queue and the "most recently edited" ordering would be
    -- reshuffled by reads. Freeze both, and ignore whatever the caller sent —
    -- updated_at is the database's to set, not the client's.
    new.version    := old.version;
    new.updated_at := old.updated_at;
    return new;
  end if;

  new.updated_at := now();
  new.version    := old.version + 1;

  insert into public.page_versions (page_id, version, body, header, changed_by)
  values (
    old.id,
    old.version,
    old.body,
    jsonb_build_object(
      'space',        old.space,
      'slug',         old.slug,
      'type',         old.type::text,
      'title',        old.title,
      'description',  old.description,
      'status',       old.status::text,
      'tags',         to_jsonb(old.tags),
      'extra',        old.extra,
      'generated_by', old.generated_by,
      'generated_at', old.generated_at,
      'verified_by',  old.verified_by,
      'verified_at',  old.verified_at,
      'stale_after',  old.stale_after,
      'usage_count',  old.usage_count
    ),
    -- No JWT identity means it was done with the service key, i.e. by hand or
    -- by a job on the Pi. Record that rather than the database role name,
    -- which inside a SECURITY DEFINER function is always the table owner.
    coalesce(public.current_space(), 'operator')
  )
  on conflict (page_id, version) do nothing;

  return new;
end;
$$;

drop trigger if exists pages_stamp_version on public.pages;
create trigger pages_stamp_version
  before insert or update on public.pages
  for each row execute function public.alex_stamp_page_version();

alter table public.pages enable always trigger pages_stamp_version;

-- ---------------------------------------------------------------------------
-- Trigger: an Answer must cite something
-- ---------------------------------------------------------------------------
--
-- An Answer with no sources is a guess wearing a date. This cannot be a CHECK
-- constraint because the sources live in another table, and it cannot be a
-- plain trigger because the page has to be inserted before its sources can
-- reference it. So it is a deferrable constraint trigger: the page and its
-- sources go in together and the rule is tested once, at commit.
--
-- The check re-reads the page by id rather than trusting NEW, because by
-- commit time the row may have been changed again — or deleted — by a later
-- statement in the same transaction.

create or replace function public.alex_assert_answer_has_sources(target_page uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  p public.pages;
begin
  select * into p from public.pages where id = target_page;

  if not found then
    return;                       -- deleted later in this transaction; nothing to check
  end if;

  if p.type <> 'Answer' then
    return;
  end if;

  if exists (select 1 from public.sources s where s.page_id = p.id) then
    return;
  end if;

  raise exception
    using errcode = 'integrity_constraint_violation',
          message = format('page %s (%s/%s) is an Answer with no sources', p.id, p.space, p.slug),
          hint    = 'Insert at least one row in sources for this page in the same '
                    'transaction. An Answer with no sources is a guess wearing a date.';
end;
$$;

create or replace function public.alex_page_answer_sources_check()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform public.alex_assert_answer_has_sources(new.id);
  return null;
end;
$$;

drop trigger if exists pages_answer_needs_sources on public.pages;
create constraint trigger pages_answer_needs_sources
  after insert or update on public.pages
  deferrable initially deferred
  for each row execute function public.alex_page_answer_sources_check();

-- The same rule from the other side: removing the last source of an existing
-- Answer, or moving it to a different page, would otherwise leave an Answer
-- citing nothing. Also deferred, so a swap — delete the old source, insert the
-- new one — is fine as long as the page ends the transaction with at least one.

create or replace function public.alex_source_answer_sources_check()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  -- OLD is assigned for both UPDATE and DELETE; the page it pointed at is the
  -- one that might now be short of a citation.
  perform public.alex_assert_answer_has_sources(old.page_id);

  -- NEW is only touched inside an explicit UPDATE branch. Folding this into
  -- the condition above with AND would not be safe: plpgsql substitutes NEW
  -- into the expression before evaluating it, and on a DELETE there is no NEW.
  if tg_op = 'UPDATE' then
    if new.page_id is distinct from old.page_id then
      perform public.alex_assert_answer_has_sources(new.page_id);
    end if;
  end if;

  return null;
end;
$$;

drop trigger if exists sources_answer_still_cited on public.sources;
create constraint trigger sources_answer_still_cited
  after update or delete on public.sources
  deferrable initially deferred
  for each row execute function public.alex_source_answer_sources_check();

-- ---------------------------------------------------------------------------
-- Trigger: updated_at
-- ---------------------------------------------------------------------------
--
-- pages keeps updated_at inside the version trigger above, because it needs to
-- run in the same pass. uploads just needs the stamp.

create or replace function public.alex_touch_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists uploads_touch_updated_at on public.uploads;
create trigger uploads_touch_updated_at
  before update on public.uploads
  for each row execute function public.alex_touch_updated_at();

-- ---------------------------------------------------------------------------
-- Table privileges
-- ---------------------------------------------------------------------------
--
-- RLS narrows what a role can reach; it does not grant anything. These are the
-- SQL-level privileges the two Supabase client roles get, and they are the
-- outer bound: no DELETE anywhere, no write access at all to chunks, history,
-- spaces, grants or uploads. RLS then narrows the rest row by row.
--
-- Wrapped in a check for the roles existing, so this file also applies to a
-- plain Postgres with no Supabase roles in it.

do $$
declare
  client_role text;
begin
  foreach client_role in array array['anon', 'authenticated'] loop
    if not exists (select 1 from pg_roles where rolname = client_role) then
      continue;
    end if;

    execute format(
      'revoke all on table
         public.pages, public.page_versions, public.questions, public.sources,
         public.asks, public.grants, public.chunks, public.spaces, public.uploads
       from %I', client_role);

    execute format('grant select, insert, update on public.pages     to %I', client_role);
    execute format('grant select, insert, update on public.questions to %I', client_role);
    execute format('grant select, insert, update on public.sources   to %I', client_role);
    execute format('grant select, insert         on public.asks      to %I', client_role);
    execute format('grant select on public.page_versions to %I', client_role);
    execute format('grant select on public.chunks        to %I', client_role);
    execute format('grant select on public.spaces        to %I', client_role);
    execute format('grant select on public.grants        to %I', client_role);
    -- uploads: nothing. Operator only.
  end loop;
end;
$$;

commit;
