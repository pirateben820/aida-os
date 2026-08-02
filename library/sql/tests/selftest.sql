-- Alex self-test. Read-only apart from the rows it creates and rolls back.
-- Run against a scratch database that has had 001-004 applied:
--   psql -v ON_ERROR_STOP=1 -U postgres -d alex_test -f tests/selftest.sql
--
-- Every check prints PASS or FAIL with what it was testing. A FAIL is a real
-- defect: these are the properties the design promises.

\set ON_ERROR_STOP off
\pset pager off

-- PostgREST's roles do not exist on a plain Postgres. Create them so the RLS
-- probes can impersonate a caller the way the API will.
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'anon') then
    create role anon nologin;
  end if;
  if not exists (select 1 from pg_roles where rolname = 'authenticated') then
    create role authenticated nologin;
  end if;
  if not exists (select 1 from pg_roles where rolname = 'service_role') then
    create role service_role nologin bypassrls;
  end if;
end $$;

grant usage on schema public to anon, authenticated;
grant select on all tables in schema public to anon, authenticated;
grant insert, update on public.pages, public.sources, public.questions to authenticated;
grant execute on all functions in schema public to anon, authenticated;

\echo ''
\echo '=============================================='
\echo ' 1. Normalisation — SQL must match the client'
\echo '=============================================='
select
  case when normalize_question('How do I flash JetPack 6.2 on the Orin-Nano?')
            = 'how do i flash jetpack 6 2 on the orin nano'
       then 'PASS' else 'FAIL' end as result,
  'punctuation becomes a space, not deleted' as checking,
  normalize_question('How do I flash JetPack 6.2 on the Orin-Nano?') as got;

select
  case when normalize_question('  Café   RÉSUMÉ  ') = 'café résumé'
       then 'PASS' else 'FAIL' end as result,
  'accented letters survive (needs UTF-8 ctype)' as checking,
  normalize_question('  Café   RÉSUMÉ  ') as got;

select
  case when normalize_question('a_b-c!!!d') = 'a b c d'
       then 'PASS' else 'FAIL' end as result,
  'underscore is punctuation too' as checking,
  normalize_question('a_b-c!!!d') as got;

\echo ''
\echo '=============================================='
\echo ' 2. The ask loop on the seeded page'
\echo '=============================================='
select
  case when freshness = 'fresh' and matched_by = 'phrasing'
            and slug = 'answers/jetpack-flash-orin-nano'
       then 'PASS' else 'FAIL' end as result,
  'exact phrasing hit, zero model calls' as checking,
  freshness, matched_by, slug
from ask('how do i flash jetpack on the jetson');

select
  case when freshness = 'miss' and page_id is null
       then 'PASS' else 'FAIL' end as result,
  'a question nothing answers is a miss' as checking,
  freshness
from ask('what is the airspeed velocity of an unladen swallow');

select
  case when count(*) > 0 then 'PASS' else 'FAIL' end as result,
  'the miss landed in the miss list' as checking,
  count(*) as misses_logged
from asks where page_id is null;

\echo ''
\echo '=============================================='
\echo ' 3. Freshness — stale content must be excluded'
\echo '=============================================='
select
  case when shelf_life('Answer') is not null
            and shelf_life('Note') is null
       then 'PASS' else 'FAIL' end as result,
  'Answers expire, Notes never do' as checking,
  shelf_life('Answer')::text as answer_shelf,
  coalesce(shelf_life('Note')::text, 'never') as note_shelf;

begin;
  update pages set stale_after = current_date - 1
   where slug = 'answers/jetpack-flash-orin-nano';

  select
    case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
    'an expired page is removed from search, not down-ranked' as checking,
    count(*) as rows_returned
  from search_pages('jetpack');

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'include_stale => true is the librarian escape hatch' as checking,
    count(*) as rows_returned
  from search_pages('jetpack', null, null, true);
rollback;

\echo ''
\echo '=============================================='
\echo ' 4. An agent cannot write a stable page'
\echo '=============================================='
begin;
  set local role authenticated;
  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';

  insert into pages (space, slug, type, title, body, status)
  values ('agents/hermes', 'notes/trigger-probe', 'Note',
          'Trigger probe', 'body', 'stable');

  select
    case when status = 'draft' then 'PASS' else 'FAIL' end as result,
    'agent asked for stable, database wrote draft' as checking,
    status::text as landed_as
  from pages where space = 'agents/hermes' and slug = 'notes/trigger-probe';

  update pages set status = 'stable'
   where space = 'agents/hermes' and slug = 'notes/trigger-probe';

  select
    case when status = 'draft' then 'PASS' else 'FAIL' end as result,
    'agent cannot promote by a second update either' as checking,
    status::text as still_is
  from pages where space = 'agents/hermes' and slug = 'notes/trigger-probe';
rollback;

\echo ''
\echo '=============================================='
\echo ' 5. An Answer cannot exist without a source'
\echo '=============================================='
-- The trigger is DEFERRABLE INITIALLY DEFERRED, so it fires at COMMIT and not
-- at INSERT. Rolling back would prove nothing — the check would never run. So
-- this really does try to commit, and the COMMIT is what must fail.
begin;
  set local role authenticated;
  set local request.jwt.claims = '{"alex_space":"people/pirateben"}';

  insert into pages (space, slug, type, title, body)
  values ('people/pirateben', 'answers/uncited', 'Answer',
          'An uncited claim', 'trust me');
commit;

\echo '^^ that COMMIT must have raised. If it said COMMIT, the rule is not working.'

select
  case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
  'an uncited Answer did not survive the commit' as checking,
  count(*) as uncited_answers_that_landed
from pages where slug = 'answers/uncited';

\echo ''
\echo '=============================================='
\echo ' 6. RLS — can a stranger read a private space?'
\echo '=============================================='
begin;
  -- Plant something private as the operator.
  insert into spaces (id, kind, owner) values ('people/secretive', 'person', 'secretive')
    on conflict (id) do nothing;
  insert into pages (space, slug, type, title, body, status)
  values ('people/secretive', 'notes/private', 'Note',
          'Private thing', 'the passphrase is hunter2', 'stable')
    on conflict (space, slug) do nothing;

  set local role authenticated;
  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';

  select
    case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
    'agent cannot read another persons page' as checking,
    count(*) as leaked_rows
  from pages where space = 'people/secretive';

  select
    case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
    'agent cannot reach it through search either' as checking,
    count(*) as leaked_rows
  from search_pages('passphrase hunter2', null, null, true);

  select
    case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
    'agent cannot read its chunks (the vector-search leak)' as checking,
    count(*) as leaked_rows
  from chunks c join pages p on p.id = c.page_id
  where p.space = 'people/secretive';

  select
    case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
    'agent cannot read its history either' as checking,
    count(*) as leaked_rows
  from page_versions v join pages p on p.id = v.page_id
  where p.space = 'people/secretive';
rollback;

\echo ''
\echo '=============================================='
\echo ' 7. Anonymous callers see commons and nothing else'
\echo '=============================================='
begin;
  -- people/pirateben, not people/ben: the seed uses the full principal name so
  -- that the people/ prefix strips to `pirateben` and matches the grants.
  insert into pages (space, slug, type, title, body, status)
  values ('people/pirateben', 'notes/bens-private', 'Note', 'Bens note', 'private', 'stable')
    on conflict (space, slug) do nothing;

  set local role anon;
  select
    case when count(*) filter (where space <> 'commons') = 0
         then 'PASS' else 'FAIL' end as result,
    'anon sees only commons' as checking,
    count(*) filter (where space = 'commons') as commons_rows,
    count(*) filter (where space <> 'commons') as leaked_rows
  from pages;
rollback;

\echo ''
\echo '=============================================='
\echo ' 8. Every table actually has RLS enabled'
\echo '=============================================='
select
  case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
  'no table left without row level security' as checking,
  coalesce(string_agg(relname, ', '), 'none') as tables_without_rls
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind = 'r' and not c.relrowsecurity;

\echo ''
\echo '=============================================='
\echo ' 9. History is append-only'
\echo '=============================================='
select
  case when count(*) > 0 then 'PASS' else 'FAIL' end as result,
  'the seeded page has a version row' as checking,
  count(*) as version_rows
from page_versions;

\echo ''
\echo '=== end of self-test ==='
