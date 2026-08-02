-- Alex inventory self-test. Read-only apart from the rows it creates and rolls
-- back, plus one helper function it creates and drops at the end.
--
-- Run against a scratch database that has had 001-005 applied:
--   psql -v ON_ERROR_STOP=1 -U postgres -d alex_test -f tests/selftest_inventory.sql
--
-- Every check prints PASS or FAIL with what it was testing. A FAIL is a real
-- defect: these are the properties 005_inventory.sql promises.
--
-- The promise, in the owner's words: nothing gets pulled or downloaded twice,
-- and the library can see what we already have. So these checks try to BREAK
-- that rather than confirm it — the same file under two names, the same URL
-- under eleven spellings, two callers racing for the same download, an agent
-- writing straight to the tables instead of through the door.
--
-- Test data uses repeat('f1', 32) and friends: sixty-four hex characters, valid
-- digests, and obviously not real ones.

\set ON_ERROR_STOP off
\pset pager off

-- PostgREST's roles do not exist on a plain Postgres. Create them so the RLS
-- probes can impersonate a caller the way the API will. Same block as
-- tests/selftest.sql — either file can be run first.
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

-- 005's own grant block is skipped entirely when the roles do not exist yet,
-- which on the Pi they did not. Re-apply exactly what it would have done.
grant select on public.holdings, public.holding_locations,
                 public.fetches, public.inventory to anon, authenticated;

-- The inventory view joins pages, and it is security_invoker, so the caller
-- needs the privilege in its own right or the view raises instead of filtering.
grant select on public.pages to anon, authenticated;

grant execute on function public.normalize_url(text)      to anon, authenticated;
grant execute on function public.have_we_got(text)        to anon, authenticated;
grant execute on function public.have_we_fetched(text)    to anon, authenticated;
grant execute on function public.should_fetch(text, interval) to anon, authenticated;
grant execute on function public.alex_fetch_decision(public.fetches, interval)
  to anon, authenticated;

-- The write path, and this REVOKES as well as grants. tests/selftest.sql hands
-- every function in the schema to anon, so without the revoke the "anon cannot
-- record a holding" check below would pass or fail depending on which self-test
-- ran last. This restores what 005 intended.
revoke execute on function
  public.record_holding(text, text, text, bigint, text, text, text, uuid, jsonb),
  public.record_fetch(text, text, text, text, text, bigint, text, text, text, uuid, text, text, text),
  public.record_missing(text, text),
  public.claim_fetch(text, interval)
from public, anon;

grant execute on function
  public.record_holding(text, text, text, bigint, text, text, text, uuid, jsonb),
  public.record_fetch(text, text, text, text, text, bigint, text, text, text, uuid, text, text, text),
  public.record_missing(text, text),
  public.claim_fetch(text, interval)
to authenticated;

-- A write that is supposed to be refused, run so that its refusal does not take
-- the rest of the script with it. Postgres aborts the whole transaction on any
-- error, so without this every denied insert would poison the checks after it.
-- Returns 'allowed' when the write went through — which is the failure we are
-- hunting for — and the SQLSTATE plus the message when it did not.
--
-- SECURITY INVOKER, deliberately: the point is to run the statement with the
-- privileges of whoever is impersonated at the time.
create or replace function alex_selftest_try(p_sql text)
returns text
language plpgsql
volatile
security invoker
set search_path = public, pg_temp
as $fn$
begin
  execute p_sql;
  return 'allowed';
exception when others then
  return sqlstate || ' ' || left(sqlerrm, 52);
end
$fn$;

\echo ''
\echo '=============================================='
\echo ' 1. The URL rule — spellings that collapse'
\echo '=============================================='
-- Eleven ways of writing the same page. If any one of them normalises
-- differently, a downloader asking about that spelling is told we do not have
-- it and pulls the file again. This is the check that matters most.
select
  case when count(distinct normalize_url(u)) = 1
            -- count() ignores nulls, so this is what catches a spelling that
            -- normalised to nothing rather than to the same thing
            and count(normalize_url(u)) = 11
            and min(normalize_url(u)) = 'https://example.com/docs?a=1&b=2'
       then 'PASS' else 'FAIL' end as result,
  'eleven spellings of one page collapse to one key' as checking,
  count(distinct normalize_url(u)) as distinct_keys,
  string_agg(distinct normalize_url(u), ' | ') as keys
from unnest(array[
  'https://example.com/docs?a=1&b=2',
  'https://WWW.Example.COM/docs?a=1&b=2',              -- WWW vs www, host case
  'https://example.com/docs/?a=1&b=2',                 -- trailing slash
  'https://example.com/docs?b=2&a=1',                  -- reordered parameters
  'https://example.com/docs?a=1&b=2&utm_source=news',  -- a tracking parameter
  'https://example.com/docs?fbclid=IwAR123&b=2&a=1',   -- fbclid, and reordered
  'https://example.com:443/docs?a=1&b=2',              -- the default port
  'https://user:pw@example.com/docs?a=1&b=2',          -- credentials
  'example.com/docs?a=1&b=2',                          -- no scheme at all
  'https://example.com./docs?a=1&b=2',                 -- trailing dot on the host
  'https://example.com/docs?a=1&b=2#section-2'         -- an anchor fragment
]) as spellings(u);

-- The same eleven through the real door. One claim is granted, ten are turned
-- away, and one row exists afterwards.
begin;
  set local role authenticated;
  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';

  select
    case when count(*) filter (where c) = 1
              and count(*) filter (where not c) = 10
         then 'PASS' else 'FAIL' end as result,
    'the first caller gets the download, the other ten are turned away' as checking,
    count(*) filter (where c) as claims_granted,
    count(*) filter (where not c) as turned_away
  from unnest(array[
    'https://example.com/docs?a=1&b=2',
    'https://WWW.Example.COM/docs?a=1&b=2',
    'https://example.com/docs/?a=1&b=2',
    'https://example.com/docs?b=2&a=1',
    'https://example.com/docs?a=1&b=2&utm_source=news',
    'https://example.com/docs?fbclid=IwAR123&b=2&a=1',
    'https://example.com:443/docs?a=1&b=2',
    'https://user:pw@example.com/docs?a=1&b=2',
    'example.com/docs?a=1&b=2',
    'https://example.com./docs?a=1&b=2',
    'https://example.com/docs?a=1&b=2#section-2'
  ]) as u(url),
  lateral (select claim_fetch(u.url) as c) x;

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'and eleven attempts left exactly one row in fetches' as checking,
    count(*) as rows_landed
  from fetches where url_normalized = 'https://example.com/docs?a=1&b=2';
rollback;

\echo ''
\echo '=============================================='
\echo ' 2. The URL rule — what must not collapse'
\echo '=============================================='
-- Over-collapsing is the same defect wearing the other face: two genuinely
-- different resources keyed the same means the second one is never fetched at
-- all, and nobody ever finds out.
select
  case when normalize_url('https://www.com/x') = 'https://www.com/x'
       then 'PASS' else 'FAIL' end as result,
  'www.com does not get stripped down to com' as checking,
  normalize_url('https://www.com/x') as got;

select
  case when normalize_url('https://example.com/Docs')
         <> normalize_url('https://example.com/docs')
       then 'PASS' else 'FAIL' end as result,
  'path case is preserved — paths are case sensitive nearly everywhere' as checking,
  normalize_url('https://example.com/Docs') as got;

select
  case when normalize_url('https://app.site/#/library/holdings')
            = 'https://app.site/#/library/holdings'
       then 'PASS' else 'FAIL' end as result,
  'a routing fragment is kept, or a whole single-page app collapses to its front page' as checking,
  normalize_url('https://app.site/#/library/holdings') as got;

select
  case when normalize_url('https://news.site/story#section-2')
            = 'https://news.site/story'
       then 'PASS' else 'FAIL' end as result,
  'an anchor fragment is dropped, or a crawler pulls one page thirty times' as checking,
  normalize_url('https://news.site/story#section-2') as got;

-- The dangerous direction. A missing scheme is assumed to be https, so without
-- the host checks in step 5a a downloader is handed a shopping list to fetch.
select
  case when normalize_url('some notes') is null
            and normalize_url('not a url at all !!') is null
            and normalize_url('plabs-pi/thing.iso') is null
            and normalize_url('   ') is null
       then 'PASS' else 'FAIL' end as result,
  'prose is not a URL — nothing is told to go and download a note' as checking,
  coalesce(normalize_url('some notes'), 'null') as some_notes,
  coalesce(normalize_url('plabs-pi/thing.iso'), 'null') as bare_hostname;

-- The fleet's own short names have to keep working, or nothing internal can be
-- deduplicated at all.
select
  case when normalize_url('http://plabs-pi:3002/pantheon/library')
            = 'http://plabs-pi:3002/pantheon/library'
            and normalize_url('plabs-pi:3002/x')  = 'https://plabs-pi:3002/x'
            and normalize_url('localhost:8080/x') = 'https://localhost:8080/x'
            and normalize_url('file:///srv/media/film.mkv')
                = 'file:///srv/media/film.mkv'
       then 'PASS' else 'FAIL' end as result,
  'host:port, an explicit scheme on a short name, and file:// all survive' as checking,
  normalize_url('plabs-pi:3002/x')  as short_name,
  normalize_url('localhost:8080/x') as localhost,
  normalize_url('file:///srv/media/film.mkv') as file_url;

select
  case when normalize_url('https://[2001:db8::1]:8080/x/')
            = 'https://[2001:db8::1]:8080/x'
       then 'PASS' else 'FAIL' end as result,
  'an IPv6 literal keeps its brackets and its own colons' as checking,
  normalize_url('https://[2001:db8::1]:8080/x/') as got;

-- The database owns the key, not the client. A client with a drifted rule must
-- not be able to plant a row nobody else will ever match.
begin;
  insert into fetches (url, url_normalized)
  values ('https://example.com/planted/', 'a-key-nobody-will-ever-match');

  select
    case when url_normalized = 'https://example.com/planted'
         then 'PASS' else 'FAIL' end as result,
    'the trigger overwrites whatever key the client supplied' as checking,
    url_normalized as stored_key
  from fetches where url = 'https://example.com/planted/';
rollback;

select
  case when t.outcome <> 'allowed' then 'PASS' else 'FAIL' end as result,
  'a row whose URL is not a URL is refused outright, not stored keyless' as checking,
  t.outcome as got
from alex_selftest_try(
  $q$insert into fetches (url, url_normalized) values ('some notes', 'x')$q$
) as t(outcome);

\echo ''
\echo '=============================================='
\echo ' 3. The same file recorded twice is one row'
\echo '=============================================='
begin;
  select record_holding(repeat('f1', 32), 'plabs-pi', '/srv/media/film.mkv',
                        4294967296, 'video/x-matroska', 'media', 'The Film');

  -- Same bytes, shouted. If the lowercase check ever comes off the column this
  -- is two rows and the whole file is pointless.
  select record_holding(upper(repeat('f1', 32)), 'plabs-pi', '/srv/media/film.mkv');

  -- Same bytes, pasted straight out of sha256sum, filename and all.
  select record_holding(repeat('f1', 32) || '  /srv/media/film.mkv');

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'three calls, three spellings of the digest, one holding' as checking,
    count(*) as holdings_created
  from holdings where sha256 = repeat('f1', 32);

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'and one location, because it is the same path each time' as checking,
    count(*) as locations_created
  from holding_locations where host = 'plabs-pi' and path = '/srv/media/film.mkv';

  select
    case when t.outcome like '23505%' then 'PASS' else 'FAIL' end as result,
    'even a direct insert of the same digest is refused by the unique constraint' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$insert into holdings (sha256) values (repeat('f1', 32))$q$
  ) as t(outcome);

  -- Nothing already known is overwritten with a null, and nothing already known
  -- is overwritten with a contradiction: the same bytes have the same size.
  select record_holding(repeat('f1', 32), null, null, 999, null, null, 'Renamed');

  select
    case when size_bytes = 4294967296 and title = 'The Film'
              and media_type = 'video/x-matroska' and kind = 'media'
         then 'PASS' else 'FAIL' end as result,
    'a second caller with worse information does not overwrite the first' as checking,
    size_bytes, title, kind::text as kind
  from holdings where sha256 = repeat('f1', 32);
rollback;

-- A digest that is not one must be refused rather than half-read.
select
  case when t.outcome like '22023%' then 'PASS' else 'FAIL' end as result,
  'a sha512 is not silently truncated to its first 64 characters' as checking,
  t.outcome as got
from alex_selftest_try(
  $q$select record_holding(repeat('ab', 64))$q$
) as t(outcome);

select
  case when t.outcome like '22023%' then 'PASS' else 'FAIL' end as result,
  'and neither is a filename with no digest in it' as checking,
  t.outcome as got
from alex_selftest_try(
  $q$select record_holding('/srv/media/film.mkv')$q$
) as t(outcome);

select
  case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
  'asking about something that is not a digest returns nothing, which reads as no' as checking,
  count(*) as rows_returned
from have_we_got('hello');

-- 'other' is the "nobody said" value and may be filled in later. A kind
-- somebody set on purpose is not second-guessed.
begin;
  select record_holding(repeat('b7', 32));                                    -- no kind
  select record_holding(repeat('b7', 32), null, null, null, null, 'media');   -- now we know
  select record_holding(repeat('b7', 32), null, null, null, null, 'document');-- a later guess

  select
    case when kind = 'media' then 'PASS' else 'FAIL' end as result,
    'an unknown kind can be filled in once, then it stops moving' as checking,
    kind::text as kind
  from holdings where sha256 = repeat('b7', 32);
rollback;

-- last_seen_at moves when something confirms the file exists; first_seen_at
-- never does. Seeded in the past because now() does not advance inside a
-- transaction.
begin;
  insert into holdings (sha256, first_seen_at, last_seen_at)
  values (repeat('c8', 32), now() - interval '30 days', now() - interval '30 days');

  select record_holding(repeat('c8', 32), 'plabs-pi', '/srv/scan/thing.pdf');

  select
    case when last_seen_at > first_seen_at then 'PASS' else 'FAIL' end as result,
    'seeing it again moves last_seen_at and leaves first_seen_at alone' as checking,
    first_seen_at, last_seen_at
  from holdings where sha256 = repeat('c8', 32);
rollback;

\echo ''
\echo '=============================================='
\echo ' 4. Two places, one holding, two locations'
\echo '=============================================='
begin;
  select record_holding(repeat('f1', 32), 'plabs-pi', '/srv/media/film.mkv',
                        4294967296, 'video/x-matroska', 'media', 'The Film');
  select record_holding(repeat('f1', 32), 'zeus', '/mnt/backup/film.mkv');

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'the same file on two disks is still one holding' as checking,
    count(*) as holdings
  from holdings where sha256 = repeat('f1', 32);

  select
    case when count(*) = 2 then 'PASS' else 'FAIL' end as result,
    'with one location row per place it actually is' as checking,
    count(*) as locations,
    string_agg(host || ':' || path, ', ' order by host) as where_it_is
  from holding_locations l
  join holdings h on h.id = l.holding_id
  where h.sha256 = repeat('f1', 32);

  select
    case when count(*) = 2 then 'PASS' else 'FAIL' end as result,
    'and have_we_got answers with both places' as checking,
    count(*) as rows_returned,
    string_agg(host, ', ' order by host) as hosts
  from have_we_got(repeat('f1', 32));

  -- A path holds one thing at a time. Replacing the file there moves the
  -- location to the new holding rather than growing a second row.
  select record_holding(repeat('a5', 32), 'plabs-pi', '/srv/media/film.mkv',
                        99, null, 'media', 'A Different Film');

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'replacing the file at a path moves the location, it does not duplicate it' as checking,
    count(*) as rows_for_that_path
  from holding_locations where host = 'plabs-pi' and path = '/srv/media/film.mkv';

  select
    case when count(*) = 1 and bool_and(h.sha256 = repeat('a5', 32))
         then 'PASS' else 'FAIL' end as result,
    'and it now points at the new bytes' as checking,
    string_agg(left(h.sha256, 12), ', ') as points_at
  from holding_locations l
  join holdings h on h.id = l.holding_id
  where l.host = 'plabs-pi' and l.path = '/srv/media/film.mkv';

  select
    case when count(*) = 1 and bool_and(host = 'zeus')
         then 'PASS' else 'FAIL' end as result,
    'the old holding keeps the copy that is still on the other disk' as checking,
    count(*) as places_left
  from have_we_got(repeat('f1', 32));
rollback;

-- Bytes we know about but cannot currently point at still answer "yes we have
-- it", with a null for where.
begin;
  select record_holding(repeat('b7', 32), null, null, 1024,
                        'application/pdf', 'document', 'A Loose Document');

  select
    case when count(*) = 1 and bool_and(host is null)
         then 'PASS' else 'FAIL' end as result,
    'a holding with no known location is still one row, with a null for where' as checking,
    count(*) as rows_returned
  from have_we_got(repeat('b7', 32));
rollback;

\echo ''
\echo '=============================================='
\echo ' 5. A file that vanishes is marked gone'
\echo '=============================================='
begin;
  select record_holding(repeat('d9', 32), 'plabs-pi', '/srv/media/gone.mkv',
                        100, null, 'media', 'Gone Film');

  select
    case when record_missing('plabs-pi', '/srv/media/gone.mkv')
         then 'PASS' else 'FAIL' end as result,
    'the sweeper reports it looked and the file was not there' as checking;

  select
    case when count(*) = 1 and bool_and(not present) then 'PASS' else 'FAIL' end as result,
    'the location row is kept and marked not present, not deleted' as checking,
    count(*) as rows_kept,
    bool_and(present) as still_present
  from holding_locations where host = 'plabs-pi' and path = '/srv/media/gone.mkv';

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'the holding survives too — we still know what it was' as checking,
    count(*) as holdings_left
  from holdings where sha256 = repeat('d9', 32);

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'and a person finds it on the gone list' as checking,
    count(*) as rows_on_gone_list,
    string_agg(what || ' @ ' || host || path, ', ') as gone
  from inventory where sha256 = repeat('d9', 32) and present = false;

  -- It turned up again.
  select record_holding(repeat('d9', 32), 'plabs-pi', '/srv/media/gone.mkv');

  select
    case when bool_and(present) then 'PASS' else 'FAIL' end as result,
    'finding it again flips it back to present' as checking,
    bool_and(present) as present_now
  from holding_locations where host = 'plabs-pi' and path = '/srv/media/gone.mkv';
rollback;

-- In a transaction like everything else here: record_missing writes, and on a
-- database that is not scratch this must not be the one statement that leaves a
-- mark.
begin;
  select
    case when record_missing('plabs-pi', '/srv/never-existed') = false
         then 'PASS' else 'FAIL' end as result,
    'reporting a path we never knew about says so rather than inventing a row' as checking;
rollback;

\echo ''
\echo '=============================================='
\echo ' 6. Nothing is fetched twice, however spelled'
\echo '=============================================='
begin;
  set local role authenticated;

  -- Two different callers, two different spellings, the same page.
  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';
  select record_fetch(p_url    => 'https://example.com/thing.iso?utm_source=hermes',
                      p_status => 'fetched');

  set local request.jwt.claims = '{"alex_space":"people/pirateben"}';
  select record_fetch(p_url    => 'HTTPS://WWW.Example.com/thing.iso/',
                      p_status => 'fetched');

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'two callers, two spellings, one fetches row' as checking,
    count(*) as rows_landed
  from fetches where url_normalized = 'https://example.com/thing.iso';

  select
    case when attempts = 2 then 'PASS' else 'FAIL' end as result,
    'the row merged and counted both tries rather than being replaced' as checking,
    attempts
  from fetches where url_normalized = 'https://example.com/thing.iso';

  select
    case when url = 'https://example.com/thing.iso?utm_source=hermes'
         then 'PASS' else 'FAIL' end as result,
    'and it still shows the spelling it was first asked for' as checking,
    url as as_written
  from fetches where url_normalized = 'https://example.com/thing.iso';
rollback;

-- One call closes the loop: the URL and the file it produced land together, so
-- the next caller gets the right answer to either question.
begin;
  set local role authenticated;
  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';

  select record_fetch(p_url        => 'https://example.com/ubuntu.iso',
                      p_status     => 'fetched',
                      p_sha256     => repeat('a5', 32),
                      p_host       => 'plabs-pi',
                      p_path       => '/srv/downloads/ubuntu.iso',
                      p_size_bytes => 5905580032,
                      p_kind       => 'archive',
                      p_title      => 'ubuntu.iso');

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'a recorded fetch registers the file at the same time' as checking,
    count(*) as rows_returned,
    string_agg(host || path, ', ') as landed_at
  from have_we_got(repeat('a5', 32));

  select
    case when not fetch_it then 'PASS' else 'FAIL' end as result,
    'and the URL is not worth fetching again' as checking,
    reason
  from should_fetch('https://example.com/ubuntu.iso');

  select
    case when fetched and known and sha256 = repeat('a5', 32)
         then 'PASS' else 'FAIL' end as result,
    'have_we_fetched joins the two up for a person' as checking,
    status, left(sha256, 12) as short_hash
  from have_we_fetched('https://example.com/ubuntu.iso');
rollback;

-- have_we_fetched always returns exactly one row, so a caller never has to
-- check whether it got anything back.
select
  case when count(*) = 1 and bool_and(not known) and bool_and(not fetched)
       then 'PASS' else 'FAIL' end as result,
  'a URL nobody has ever seen still gets exactly one row back' as checking,
  count(*) as rows_returned
from have_we_fetched('https://example.com/nobody-has-ever-asked-for-this');

select
  case when count(*) = 1 and bool_and(error = 'not a URL')
       then 'PASS' else 'FAIL' end as result,
  'and so does a piece of prose, with the reason in it' as checking,
  count(*) as rows_returned,
  string_agg(error, '') as said
from have_we_fetched('some notes');

\echo ''
\echo '=============================================='
\echo ' 7. should_fetch — seen, done, failed, gone'
\echo '=============================================='
select
  case when fetch_it and reason = 'never fetched' then 'PASS' else 'FAIL' end as result,
  'a URL nobody has ever pulled is worth pulling' as checking,
  fetch_it, reason
from should_fetch('https://example.com/never-pulled-this-one');

select
  case when not fetch_it and reason = 'not a URL' then 'PASS' else 'FAIL' end as result,
  'a shopping list is not worth pulling — this is the one that stops a downloader' as checking,
  fetch_it, reason
from should_fetch('remember to buy milk');

-- The timing cases are seeded straight into the table as the operator. They
-- have to be: now() does not advance inside a transaction, and the
-- fetches_touch_updated_at trigger stamps now() over any updated_at an UPDATE
-- tries to backdate.
begin;
  insert into fetches (url, url_normalized, status, fetched_at, attempts,
                       first_seen_at, updated_at)
  values ('https://example.com/done',
          normalize_url('https://example.com/done'),
          'fetched', now() - interval '90 days', 1,
          now() - interval '90 days', now() - interval '90 days');

  select
    case when not fetch_it then 'PASS' else 'FAIL' end as result,
    'something already fetched is never fetched again by default' as checking,
    fetch_it, reason
  from should_fetch('https://example.com/done');

  select
    case when fetch_it then 'PASS' else 'FAIL' end as result,
    'unless you ask for freshness, which is the only way to re-pull' as checking,
    fetch_it, reason
  from should_fetch('https://example.com/done', interval '30 days');

  select
    case when not fetch_it then 'PASS' else 'FAIL' end as result,
    'and a freshness window it still fits inside changes nothing' as checking,
    fetch_it, reason
  from should_fetch('https://example.com/done', interval '365 days');
rollback;

-- A fetch that failed a moment ago is NOT retried immediately. The backoff is
-- one hour per attempt, and hammering a dead link is the same waste as
-- downloading a file twice.
begin;
  set local role authenticated;
  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';

  select record_fetch(p_url    => 'https://example.com/dead-link',
                      p_status => 'failed',
                      p_error  => 'connection reset');

  select
    case when not fetch_it and reason like 'failed 1 times, next try after%'
         then 'PASS' else 'FAIL' end as result,
    'a fetch that just failed waits out its backoff instead of hammering' as checking,
    fetch_it, reason
  from should_fetch('https://example.com/dead-link');
rollback;

begin;
  -- The same row an hour later.
  insert into fetches (url, url_normalized, status, attempts, error,
                       first_seen_at, updated_at)
  values ('https://example.com/dead-link',
          normalize_url('https://example.com/dead-link'),
          'failed', 1, 'connection reset',
          now() - interval '3 hours', now() - interval '3 hours');

  select
    case when fetch_it then 'PASS' else 'FAIL' end as result,
    'once the backoff has passed a failure is worth another try' as checking,
    fetch_it, reason
  from should_fetch('https://example.com/dead-link');
rollback;

begin;
  insert into fetches (url, url_normalized, status, attempts, error,
                       first_seen_at, updated_at)
  values ('https://example.com/really-dead',
          normalize_url('https://example.com/really-dead'),
          'failed', 5, '500 every time',
          now() - interval '30 days', now() - interval '30 days');

  select
    case when not fetch_it and reason = 'failed 5 times, giving up'
         then 'PASS' else 'FAIL' end as result,
    'after five attempts it gives up rather than retrying forever' as checking,
    fetch_it, reason
  from should_fetch('https://example.com/really-dead');
rollback;

begin;
  insert into fetches (url, url_normalized, status, error,
                       first_seen_at, updated_at)
  values ('https://example.com/paywalled',
          normalize_url('https://example.com/paywalled'),
          'skipped', 'paywalled',
          now() - interval '30 days', now() - interval '30 days');

  select
    case when not fetch_it and reason = 'skipped on purpose: paywalled'
         then 'PASS' else 'FAIL' end as result,
    'something skipped on purpose stays skipped, and says why' as checking,
    fetch_it, reason
  from should_fetch('https://example.com/paywalled');
rollback;

-- A claim blocks everyone else, but only until it goes stale — otherwise a
-- downloader that crashes mid-fetch locks that URL out for good.
begin;
  insert into fetches (url, url_normalized, status, first_seen_at, updated_at)
  values ('https://example.com/in-flight',
          normalize_url('https://example.com/in-flight'),
          'pending', now(), now());

  select
    case when not fetch_it and reason like 'another worker claimed it%'
         then 'PASS' else 'FAIL' end as result,
    'a live claim keeps everybody else off it' as checking,
    fetch_it, reason
  from should_fetch('https://example.com/in-flight');
rollback;

begin;
  insert into fetches (url, url_normalized, status, first_seen_at, updated_at)
  values ('https://example.com/abandoned',
          normalize_url('https://example.com/abandoned'),
          'pending', now() - interval '7 hours', now() - interval '7 hours');

  select
    case when fetch_it and reason like 'a claim from %went stale'
         then 'PASS' else 'FAIL' end as result,
    'a claim from a crashed downloader releases itself after six hours' as checking,
    fetch_it, reason
  from should_fetch('https://example.com/abandoned');
rollback;

\echo ''
\echo '=============================================='
\echo ' 8. claim_fetch — only one caller wins'
\echo '=============================================='
-- should_fetch tells you; claim_fetch tells you and takes it. Check-then-act is
-- exactly how a file gets pulled twice on a box running Sonarr, Radarr and
-- jdownloader at once.
begin;
  set local role authenticated;

  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';
  select
    case when claim_fetch('https://example.com/big.iso') then 'PASS' else 'FAIL' end as result,
    'the first caller gets it' as checking;

  set local request.jwt.claims = '{"alex_space":"people/pirateben"}';
  select
    case when not claim_fetch('https://WWW.example.com/big.iso/?utm_source=x')
         then 'PASS' else 'FAIL' end as result,
    'a second caller spelling it differently is still turned away' as checking;

  select
    case when count(*) = 1 and bool_and(status = 'pending')
         then 'PASS' else 'FAIL' end as result,
    'one row, marked as claimed' as checking,
    count(*) as rows_landed,
    string_agg(status::text, ', ') as status
  from fetches where url_normalized = 'https://example.com/big.iso';

  select
    case when attempts = 0 then 'PASS' else 'FAIL' end as result,
    'claiming is not an attempt — it must not burn the retry budget' as checking,
    attempts
  from fetches where url_normalized = 'https://example.com/big.iso';
rollback;

select
  case when not claim_fetch('remember to buy milk') then 'PASS' else 'FAIL' end as result,
  'and nothing that is not a URL can ever be claimed' as checking;

\echo ''
\echo '=============================================='
\echo ' 9. Row level security on the new tables'
\echo '=============================================='
select
  case when count(*) = 3 then 'PASS' else 'FAIL' end as result,
  'holdings, holding_locations and fetches all have row level security on' as checking,
  coalesce(string_agg(relname, ', ' order by relname), 'none') as with_rls
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind = 'r' and c.relrowsecurity
  and c.relname in ('holdings', 'holding_locations', 'fetches');

-- The general form, re-run because 005 added tables after tests/selftest.sql
-- last looked.
select
  case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
  'no table in the schema left without row level security' as checking,
  coalesce(string_agg(relname, ', ' order by relname), 'none') as tables_without_rls
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind = 'r' and not c.relrowsecurity;

-- There is no write policy on any of them, on purpose: the guard functions are
-- the only door, and that is what keeps the digest checked and the URL
-- normalised. A write policy appearing here is a hole, not a feature.
select
  case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
  'no insert, update or delete policy exists — the guard functions are the only door' as checking,
  coalesce(string_agg(tablename || '.' || policyname || ' (' || cmd || ')', ', '), 'none')
    as write_policies
from pg_policies
where schemaname = 'public'
  and tablename in ('holdings', 'holding_locations', 'fetches')
  and cmd <> 'SELECT';

-- Reads are open to everyone, deliberately, and that is load-bearing: a
-- downloader with no token has to be able to ask "have we got this" or the
-- deduplication does not happen at all. If this ever starts failing, the double
-- downloads have quietly come back.
begin;
  select record_holding(repeat('f1', 32), 'plabs-pi', '/srv/media/film.mkv',
                        100, null, 'media', 'The Film');

  set local role anon;

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'a caller with no token can still check whether we have a file' as checking,
    count(*) as rows_visible
  from have_we_got(repeat('f1', 32));

  -- 006_inventory_privacy.sql deliberately closed this. Before it, anyone with
  -- no token at all could list every filename, path and URL we hold. Asking
  -- about a hash you already have is fine; browsing the register is not.
  select
    case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
    'but a caller with no token cannot browse the register' as checking,
    count(*) as rows_visible
  from holdings where sha256 = repeat('f1', 32);

  -- ...while somebody who has been given an identity still can, because knowing
  -- what the household already has is shared operational knowledge.
  set local request.jwt.claims = '{"alex_space":"people/pirateben"}';
  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'an identified caller can browse the register' as checking,
    count(*) as rows_visible
  from holdings where sha256 = repeat('f1', 32);

  -- The paths are the sensitive part: this is what would have leaked.
  select
    case when count(*) >= 1 then 'PASS' else 'FAIL' end as result,
    'and can see where it lives' as checking,
    count(*) as locations_visible
  from holding_locations where path = '/srv/media/film.mkv';
rollback;

\echo ''
\echo '=============================================='
\echo '10. Writes go through the guard functions'
\echo '=============================================='
begin;
  set local role authenticated;
  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';

  select
    case when t.outcome <> 'allowed' then 'PASS' else 'FAIL' end as result,
    'an agent cannot insert a holding directly' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$insert into holdings (sha256) values (repeat('9a', 32))$q$) as t(outcome);

  select
    case when t.outcome <> 'allowed' then 'PASS' else 'FAIL' end as result,
    'an agent cannot insert a fetch directly' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$insert into fetches (url, url_normalized)
       values ('https://example.com/forged', 'https://example.com/forged')$q$) as t(outcome);

  select
    case when t.outcome <> 'allowed' then 'PASS' else 'FAIL' end as result,
    'an agent cannot invent a location either' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$insert into holding_locations (holding_id, host, path)
       values (gen_random_uuid(), 'zeus', '/nowhere')$q$) as t(outcome);

  select
    case when t.outcome <> 'allowed' then 'PASS' else 'FAIL' end as result,
    'an agent cannot delete the register out from under everyone' as checking,
    t.outcome as got
  from alex_selftest_try($q$delete from holdings$q$) as t(outcome);

  -- The door itself must actually open, or none of the above is a permission
  -- system — it is just a wall.
  select
    case when t.outcome = 'allowed' then 'PASS' else 'FAIL' end as result,
    'the same agent CAN record a holding through the guard function' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$select record_holding(repeat('9a', 32), 'plabs-pi', '/srv/scan/x.pdf')$q$) as t(outcome);

  -- One check each, so a failure says which door is stuck.
  select
    case when t.outcome = 'allowed' then 'PASS' else 'FAIL' end as result,
    'and can record a fetch' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$select record_fetch('https://example.com/guarded')$q$) as t(outcome);

  select
    case when t.outcome = 'allowed' then 'PASS' else 'FAIL' end as result,
    'and can claim a URL' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$select claim_fetch('https://example.com/claimed')$q$) as t(outcome);

  select
    case when t.outcome = 'allowed' then 'PASS' else 'FAIL' end as result,
    'and can report a file gone' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$select record_missing('plabs-pi', '/srv/scan/x.pdf')$q$) as t(outcome);
rollback;

-- Hand the agent the SQL privilege it is missing and see whether row level
-- security still holds. It has to: the grants are the outer bound, the policies
-- are the actual rule, and only one of the two survives somebody being generous
-- with GRANT.
begin;
  select record_holding(repeat('7c', 32), 'plabs-pi', '/srv/scan/real.pdf',
                        10, 'application/pdf', 'document', 'Real title');

  grant insert, update, delete on holdings to authenticated;

  set local role authenticated;
  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';

  select
    case when t.outcome <> 'allowed' then 'PASS' else 'FAIL' end as result,
    'with INSERT granted, the policy still refuses the row' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$insert into holdings (sha256) values (repeat('8d', 32))$q$) as t(outcome);

  -- UPDATE and DELETE do not raise under RLS with no policy. They quietly match
  -- nothing, which is why these two count rows rather than catching an error.
  with u as (
    update holdings set title = 'hijacked'
     where sha256 = repeat('7c', 32) returning 1
  )
  select
    case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
    'with UPDATE granted, the policy still lets it change nothing' as checking,
    count(*) as rows_changed
  from u;

  select
    case when title = 'Real title' then 'PASS' else 'FAIL' end as result,
    'and the title really is untouched' as checking,
    title
  from holdings where sha256 = repeat('7c', 32);

  with d as (
    delete from holdings where sha256 = repeat('7c', 32) returning 1
  )
  select
    case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
    'with DELETE granted, the policy still lets it remove nothing' as checking,
    count(*) as rows_deleted
  from d;

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'and the holding is still there' as checking,
    count(*) as rows_left
  from holdings where sha256 = repeat('7c', 32);
rollback;

-- An unauthenticated caller reads, and only reads. It must not be able to grow
-- these tables or reserve URLs nobody will ever release.
begin;
  set local role anon;

  select
    case when t.outcome <> 'allowed' then 'PASS' else 'FAIL' end as result,
    'a caller with no token cannot record a holding' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$select record_holding(repeat('9a', 32))$q$) as t(outcome);

  select
    case when t.outcome <> 'allowed' then 'PASS' else 'FAIL' end as result,
    'nor claim a URL and sit on it' as checking,
    t.outcome as got
  from alex_selftest_try(
    $q$select claim_fetch('https://example.com/anon-claim')$q$) as t(outcome);
rollback;

\echo ''
\echo '=============================================='
\echo '11. The inventory view, for a person'
\echo '=============================================='
begin;
  select record_holding(repeat('f1', 32), 'plabs-pi', '/srv/media/the-film.mkv',
                        4294967296, 'video/x-matroska', 'media', 'The Film');

  select
    case when what = 'The Film' and kind = 'media' and host = 'plabs-pi'
              and path = '/srv/media/the-film.mkv' and present
         then 'PASS' else 'FAIL' end as result,
    'one row says what it is, where it is, and whether it is still there' as checking,
    what, kind, size, host, path, present
  from inventory where sha256 = repeat('f1', 32);

  select
    case when size ~ '^[0-9.]+ (bytes|kB|MB|GB|TB|PB)$' then 'PASS' else 'FAIL' end as result,
    'the size is written for a person, not as a raw byte count' as checking,
    size, size_bytes
  from inventory where sha256 = repeat('f1', 32);

  -- No title. A person still needs a name for it, so the filename stands in.
  select record_holding(repeat('a5', 32), 'plabs-pi', '/srv/downloads/ubuntu.iso',
                        5905580032, 'application/x-iso9660-image', 'archive');

  select
    case when what = 'ubuntu.iso' then 'PASS' else 'FAIL' end as result,
    'with no title, the filename is what a person sees' as checking,
    what
  from inventory where sha256 = repeat('a5', 32);

  -- Bytes we know about but cannot currently point at. A holding with no
  -- location must still be listed, or "what have we got" quietly under-reports.
  select record_holding(repeat('b7', 32), null, null, 2048,
                        'application/pdf', 'document', 'A Loose Document');

  select
    case when count(*) = 1 and bool_and(host is null)
              and bool_and(what = 'A Loose Document')
         then 'PASS' else 'FAIL' end as result,
    'a holding with nowhere to point at is still listed, with nulls for where' as checking,
    count(*) as rows_returned,
    string_agg(coalesce(host, 'nowhere'), ', ') as host
  from inventory where sha256 = repeat('b7', 32);
rollback;

-- The view runs as the caller. Without that it would quietly hand out the space
-- and slug of pages the caller may not read — a view is a very easy place to
-- lose the protection 002 spent a whole file building.
select
  case when 'security_invoker=true' = any (c.reloptions)
       then 'PASS' else 'FAIL' end as result,
  'the view runs as the caller, not as its owner' as checking,
  array_to_string(c.reloptions, ', ') as reloptions
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relname = 'inventory';

begin;
  insert into spaces (id, kind, owner) values ('people/secretive', 'person', 'secretive')
    on conflict (id) do nothing;
  insert into pages (space, slug, type, title, body, status)
  values ('people/secretive', 'notes/private', 'Note',
          'Private thing', 'the passphrase is hunter2', 'stable')
    on conflict (space, slug) do nothing;

  select record_holding(repeat('c3', 32), 'zeus', '/srv/private/tax-2026.pdf',
                        5000, 'application/pdf', 'document', 'tax-2026.pdf',
                        (select id from pages
                          where space = 'people/secretive' and slug = 'notes/private'));

  set local role authenticated;
  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';

  select
    case when count(*) = 1 and bool_and(page is null) and bool_and(read_into_a_page)
         then 'PASS' else 'FAIL' end as result,
    'the view says something has read it without naming a page you cannot read' as checking,
    count(*) as rows_seen,
    count(*) filter (where page is not null) as page_names_leaked
  from inventory where sha256 = repeat('c3', 32);

  -- The documented cost of open reads, asserted so it stays a decision rather
  -- than becoming a surprise: the PATH of a private file is not a secret under
  -- these rules. If this ever needs to change, 005 says how — add a `space`
  -- column to holdings. Do not turn the reads off.
  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'but the path itself IS visible to anyone — the known cost of open reads' as checking,
    string_agg(host || path, ', ') as visible_to_an_agent
  from inventory where sha256 = repeat('c3', 32);
rollback;

\echo ''
\echo '=============================================='
\echo '12. The queries a person runs to check'
\echo '=============================================='
-- These are the queries at the bottom of 005_inventory.sql, the ones an operator
-- types at a psql prompt. They are in the test because a query nobody ever runs
-- is a query that has quietly stopped working.
select
  case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
  'no file is recorded twice, anywhere in the library' as checking,
  count(*) as files_recorded_twice
from (select sha256 from holdings group by sha256 having count(*) > 1) d;

select
  case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
  'no URL is recorded twice, anywhere in the library' as checking,
  count(*) as urls_recorded_twice
from (select url_normalized from fetches group by url_normalized having count(*) > 1) d;

-- The known hole, asserted as it actually behaves. 005 refuses to fold http
-- into https on purpose — folding them would key an http-only internal service
-- under a scheme it does not answer on — so the same bytes pulled over both
-- schemes really are two rows and one wasted download. That is a documented
-- trade, not a passing test dressed up: what this checks is that the two
-- queries which make the hole VISIBLE still find it. If they ever go quiet
-- while duplicates exist, the hole has stopped being visible and has started
-- being a bug.
begin;
  set local role authenticated;
  set local request.jwt.claims = '{"alex_space":"agents/hermes"}';

  select record_fetch(p_url    => 'http://example.com/same-bytes',
                      p_status => 'fetched',
                      p_sha256 => repeat('e4', 32));
  select record_fetch(p_url    => 'https://example.com/same-bytes',
                      p_status => 'fetched',
                      p_sha256 => repeat('e4', 32));

  select
    case when count(*) = 2 then 'PASS' else 'FAIL' end as result,
    'http and https stay two rows — the deliberate gap, not a defect' as checking,
    count(*) as rows_kept,
    string_agg(url_normalized, ', ' order by url_normalized) as both
  from fetches where url_normalized like '%//example.com/same-bytes';

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'the scheme-difference query finds the gap, which is how it stays visible' as checking,
    count(*) as pairs_found
  from (
    select regexp_replace(url_normalized, '^https?:', '') as same_but_for_scheme
      from fetches
     where url_normalized ~ '^https?:'
     group by 1 having count(*) > 1
  ) g
  where g.same_but_for_scheme = '//example.com/same-bytes';

  select
    case when count(*) = 1 then 'PASS' else 'FAIL' end as result,
    'and the same bytes pulled from two URLs shows up as a download paid for twice' as checking,
    count(*) as paid_for_twice
  from (
    select h.sha256
      from fetches f join holdings h on h.id = f.holding_id
     group by h.sha256 having count(*) > 1
  ) d
  where d.sha256 = repeat('e4', 32);
rollback;

\echo ''
\echo '=============================================='
\echo 'Cleanup'
\echo '=============================================='
-- The helper was the only thing this file left behind. Everything else was
-- inside a transaction that rolled back.
drop function if exists alex_selftest_try(text);

select
  case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
  'the self-test left nothing of its own behind' as checking,
  count(*) as leftovers
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.proname = 'alex_selftest_try';

select
  case when count(*) = 0 then 'PASS' else 'FAIL' end as result,
  'and none of its test data committed' as checking,
  count(*) as test_rows_left
from holdings
where sha256 in (repeat('f1', 32), repeat('a5', 32), repeat('b7', 32),
                 repeat('c3', 32), repeat('c8', 32), repeat('d9', 32),
                 repeat('e4', 32), repeat('7c', 32), repeat('9a', 32));

\echo ''
\echo '=== end of inventory self-test ==='
