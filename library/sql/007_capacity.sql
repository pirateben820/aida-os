-- Alex — know your own size, and say so before it becomes a problem.
--
-- WHY THIS EXISTS
--
-- Alex starts small on purpose: one person and one agent, on a Pi that is
-- already running twenty-six other containers. That is the right way to start.
-- It is the wrong way to *stay* if the library actually gets used, and the
-- failure mode of getting it wrong is ugly — a disk that fills at 3am, a vector
-- search that quietly takes four seconds, an intake queue that stops draining.
-- None of those announce themselves. They are discovered.
--
-- So Alex measures itself and says something while there is still room to act.
-- The owner's words: "when it needs to grow it tells the user — hey, I need more
-- and faster, I'm being stopped by size and files."
--
-- THE MISTAKE TO AVOID
--
-- The obvious version of this is a cron job that emails when the disk hits 90%.
-- That is too late and too coarse: by 90% on a 256GB volume you have hours, and
-- "the disk is full" does not tell you WHICH of the several things Alex does has
-- been growing. Worse, it measures the host and not the library — a disk filled
-- by Jellyfin is not Alex needing to grow.
--
-- The second mistake is guessing. Postgres cannot see the host's free space from
-- inside a container. A function that returns a made-up number for disk headroom
-- is worse than one that admits it does not know, because the made-up number
-- gets believed. `record_capacity_sample()` therefore ACCEPTS free space from
-- whatever runs outside, and every report says plainly when nobody has told it.
--
-- THE FIX
--
-- Three pieces:
--
--   capacity_policy   what "too big" means at the current tier. Rows, not
--                     constants, so growing is an UPDATE and not a migration.
--   capacity_samples  a measurement over time, so Alex can say "three weeks"
--                     rather than "78%". A percentage is a fact; a trend is a
--                     decision.
--   capacity_report() the verdict, per metric, in plain English.
--
-- and one function that answers the only question that matters:
--
--   needs_room()      null when fine. One sentence when not.
--
-- SIZE IS NOT THE ONLY PRESSURE
--
-- "More AND faster." A library can be comfortably small and still slow, so the
-- report covers sequential scans over the big tables too — the signal that a
-- query is reading everything because an index stopped being used or was never
-- built. That is what "being stopped by files" feels like from the inside long
-- before anything runs out of space.
--
-- Apply after 006_inventory_privacy.sql. Safe to re-run.

begin;

-- ---------------------------------------------------------------------------
-- What "full" means right now
-- ---------------------------------------------------------------------------

-- One row per tier. `active` marks the one in force; exactly one is active, and
-- growing Alex is `update capacity_policy set active = ...` rather than editing
-- a constant in a function nobody remembers exists.
--
-- The numbers below are deliberately modest. `solo` is the shape Alex is in
-- today: one person, one agent, sharing a Pi. They are not a licence check and
-- nothing enforces them -- crossing a limit makes Alex TALK, never refuse. A
-- library that locks you out for being too full is a library that eats your
-- notes at the worst possible moment.
create table if not exists capacity_policy (
  tier              text primary key,
  active            boolean not null default false,
  max_db_bytes      bigint  not null,
  max_pages         integer not null,
  max_holdings      integer not null,
  -- Fraction of a limit at which Alex starts mentioning it. 0.75 gives a
  -- quarter of the runway left to act in, which on a slow-growing library is
  -- weeks and on a fast one is still more than one night.
  warn_at           numeric not null default 0.75,
  -- Sequential scans on a big table past this many is the "getting slow"
  -- signal. Small tables are always seq-scanned and that is correct, so the
  -- report only applies this above min_rows_for_scan_check.
  max_seq_scans     bigint  not null default 50000,
  note              text    not null default ''
);

insert into capacity_policy (tier, active, max_db_bytes, max_pages, max_holdings, note)
values
  ('solo',   true,   2147483648::bigint,   5000,   20000,
   'One person and one agent, sharing a Pi with everything else. Where Alex starts.'),
  ('shared', false, 16106127360::bigint,  50000,  250000,
   'A handful of people and agents. Wants its own disk, not its own machine.'),
  ('house',  false, 107374182400::bigint, 500000, 2000000,
   'The library is the point of the machine. Own volume, own backups, probably own box.')
on conflict (tier) do nothing;

-- Exactly one active tier, enforced rather than remembered.
create unique index if not exists capacity_policy_one_active
  on capacity_policy ((active)) where active;

-- ---------------------------------------------------------------------------
-- Measurements over time
-- ---------------------------------------------------------------------------

-- A trend needs history, and history needs to not become the thing that fills
-- the disk. One sample is ~60 bytes; sampled hourly that is half a megabyte a
-- year, which is affordable enough to keep forever.
--
-- disk_free_bytes is NULLABLE and that nullability is the honest part: Postgres
-- inside a container cannot see the host volume. Null means "nobody told us",
-- and every report says so out loud rather than reporting a comfortable zero.
create table if not exists capacity_samples (
  id              bigserial primary key,
  taken_at        timestamptz not null default now(),
  db_bytes        bigint      not null,
  pages_count     integer     not null,
  holdings_count  integer     not null,
  disk_free_bytes bigint
);

create index if not exists capacity_samples_taken_at
  on capacity_samples (taken_at desc);

-- ---------------------------------------------------------------------------
-- Taking a measurement
-- ---------------------------------------------------------------------------

-- SECURITY DEFINER so a scheduled caller does not need rights over the whole
-- catalogue to record one row. Pass disk free from outside when you have it:
--
--   select record_capacity_sample( (statvfs free bytes) );
--
-- and omit it when you do not, rather than passing a placeholder.
create or replace function record_capacity_sample(p_disk_free_bytes bigint default null)
returns capacity_samples
language plpgsql
security definer
set search_path = public, pg_catalog
as $$
declare
  v_row capacity_samples;
begin
  insert into capacity_samples (db_bytes, pages_count, holdings_count, disk_free_bytes)
  values (
    pg_database_size(current_database()),
    (select count(*) from pages),
    (select count(*) from holdings),
    p_disk_free_bytes
  )
  returning * into v_row;
  return v_row;
end;
$$;

-- ---------------------------------------------------------------------------
-- What is big right now
-- ---------------------------------------------------------------------------

-- Per-table size, biggest first. The answer to "what exactly is growing?" --
-- which is the question that follows "you are at 78%", and the one a bare
-- percentage cannot answer.
create or replace function capacity_by_table()
returns table (relation text, total_bytes bigint, pretty text)
language sql
security definer
set search_path = public, pg_catalog
as $$
  select c.relname::text,
         pg_total_relation_size(c.oid),
         pg_size_pretty(pg_total_relation_size(c.oid))
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind = 'r'
  order by pg_total_relation_size(c.oid) desc;
$$;

-- ---------------------------------------------------------------------------
-- The verdict
-- ---------------------------------------------------------------------------

-- One row per thing that could stop Alex, with the state spelled out. `state`
-- is 'ok' | 'warn' | 'full' | 'unknown' -- 'unknown' exists so the disk row can
-- be honest when nothing has reported free space, instead of reading 'ok'.
create or replace function capacity_report()
returns table (
  metric    text,
  current   bigint,
  limit_at  bigint,
  pct       numeric,
  state     text,
  message   text
)
language plpgsql
security definer
set search_path = public, pg_catalog
as $$
declare
  p         capacity_policy;
  v_db      bigint;
  v_pages   bigint;
  v_hold    bigint;
  v_free    bigint;
  v_freshness timestamptz;
begin
  select * into p from capacity_policy where active;
  if not found then
    metric := 'policy'; current := 0; limit_at := 0; pct := 0; state := 'unknown';
    message := 'No active capacity tier. Set one: update capacity_policy set active = true where tier = ''solo''.';
    return next;
    return;
  end if;

  v_db    := pg_database_size(current_database());
  v_pages := (select count(*) from pages);
  v_hold  := (select count(*) from holdings);
  select s.disk_free_bytes, s.taken_at into v_free, v_freshness
    from capacity_samples s
    where s.disk_free_bytes is not null
    order by s.taken_at desc limit 1;

  -- database size
  metric   := 'database';
  current  := v_db;
  limit_at := p.max_db_bytes;
  pct      := round(100.0 * v_db / nullif(p.max_db_bytes, 0), 1);
  state    := case when v_db >= p.max_db_bytes then 'full'
                   when v_db >= p.max_db_bytes * p.warn_at then 'warn'
                   else 'ok' end;
  message  := format('%s of %s used (%s tier).',
                     pg_size_pretty(v_db), pg_size_pretty(p.max_db_bytes), p.tier);
  return next;

  -- pages
  metric   := 'pages';
  current  := v_pages;
  limit_at := p.max_pages;
  pct      := round(100.0 * v_pages / nullif(p.max_pages, 0), 1);
  state    := case when v_pages >= p.max_pages then 'full'
                   when v_pages >= p.max_pages * p.warn_at then 'warn'
                   else 'ok' end;
  message  := format('%s of %s pages.', v_pages, p.max_pages);
  return next;

  -- holdings
  metric   := 'holdings';
  current  := v_hold;
  limit_at := p.max_holdings;
  pct      := round(100.0 * v_hold / nullif(p.max_holdings, 0), 1);
  state    := case when v_hold >= p.max_holdings then 'full'
                   when v_hold >= p.max_holdings * p.warn_at then 'warn'
                   else 'ok' end;
  message  := format('%s of %s files known.', v_hold, p.max_holdings);
  return next;

  -- host disk. Reported from outside or not at all -- see the header.
  metric   := 'disk';
  current  := coalesce(v_free, 0);
  limit_at := 0;
  pct      := null;
  if v_free is null then
    state   := 'unknown';
    message := 'Nobody has reported free disk space. Alex cannot see the host volume from inside Postgres -- call record_capacity_sample(<free bytes>) from something that can.';
  else
    state   := case when v_free < p.max_db_bytes then 'warn' else 'ok' end;
    message := format('%s free on the volume as of %s.',
                      pg_size_pretty(v_free), to_char(v_freshness, 'YYYY-MM-DD HH24:MI'));
  end if;
  return next;

  -- speed, not size: a big table being read end to end.
  for metric, current, limit_at, pct, state, message in
    select 'scans:' || st.relname,
           st.seq_scan,
           p.max_seq_scans,
           round(100.0 * st.seq_scan / nullif(p.max_seq_scans, 0), 1),
           case when st.seq_scan >= p.max_seq_scans then 'warn' else 'ok' end,
           format('%s sequential scans over %s live rows -- if this keeps climbing, something is reading the whole table.',
                  st.seq_scan, st.n_live_tup)
    from pg_stat_user_tables st
    where st.schemaname = 'public'
      and st.n_live_tup > 10000
      and st.seq_scan >= p.max_seq_scans
  loop
    return next;
  end loop;
end;
$$;

-- ---------------------------------------------------------------------------
-- The sentence Alex says
-- ---------------------------------------------------------------------------

-- Null when there is nothing to say. That is the whole interface: a caller does
-- `select needs_room()` and speaks up only if it gets a string back. No
-- thresholds in the client, no formatting in the client, no way for two callers
-- to disagree about whether things are fine.
create or replace function needs_room()
returns text
language plpgsql
security definer
set search_path = public, pg_catalog
as $$
declare
  v_full text[];
  v_warn text[];
begin
  select array_agg(message order by pct desc nulls last) into v_full
    from capacity_report() where state = 'full';
  select array_agg(message order by pct desc nulls last) into v_warn
    from capacity_report() where state = 'warn';

  if v_full is not null then
    return 'I am out of room. ' || array_to_string(v_full, ' ')
           || ' I have not stopped working, but I will get slower and I cannot promise to keep everything. Time to grow: see capacity_policy.';
  elsif v_warn is not null then
    return 'I am getting full. ' || array_to_string(v_warn, ' ')
           || ' Still fine, but worth planning the next tier.';
  end if;
  return null;
end;
$$;

-- ---------------------------------------------------------------------------
-- How long have I got
-- ---------------------------------------------------------------------------

-- A trend beats a percentage. Uses the oldest and newest samples inside the
-- window; returns null rather than a guess when there is not enough history or
-- when growth is flat or negative -- "no estimate" is a legitimate answer and
-- an invented date is not.
create or replace function capacity_runway(p_window interval default interval '30 days')
returns table (metric text, bytes_per_day numeric, days_left numeric, estimate text)
language plpgsql
security definer
set search_path = public, pg_catalog
as $$
declare
  p       capacity_policy;
  v_old   capacity_samples;
  v_new   capacity_samples;
  v_days  numeric;
  v_rate  numeric;
begin
  select * into p from capacity_policy where active;
  select * into v_old from capacity_samples
    where taken_at >= now() - p_window order by taken_at asc limit 1;
  select * into v_new from capacity_samples order by taken_at desc limit 1;

  if v_old is null or v_new is null or v_old.id = v_new.id then
    metric := 'database'; bytes_per_day := null; days_left := null;
    estimate := 'Not enough history yet -- needs at least two samples. Call record_capacity_sample() on a schedule.';
    return next;
    return;
  end if;

  v_days := greatest(extract(epoch from (v_new.taken_at - v_old.taken_at)) / 86400.0, 0.0001);
  v_rate := (v_new.db_bytes - v_old.db_bytes) / v_days;

  metric := 'database';
  bytes_per_day := round(v_rate, 0);
  if v_rate <= 0 then
    days_left := null;
    estimate  := 'Not growing over this window. No estimate, which is the honest answer.';
  else
    days_left := round((p.max_db_bytes - v_new.db_bytes) / v_rate, 1);
    estimate  := format('Growing %s/day. About %s days of room left at the %s tier.',
                        pg_size_pretty(v_rate::bigint), round((p.max_db_bytes - v_new.db_bytes) / v_rate, 0), p.tier);
  end if;
  return next;
end;
$$;

-- ---------------------------------------------------------------------------
-- Who may ask
-- ---------------------------------------------------------------------------

-- Same split 006 drew for the inventory: knowing how full the library is tells
-- you roughly how much is in it, so browsing the numbers needs an identity.
-- needs_room() is the exception -- it is the one an agent should be able to ask
-- constantly and act on, and it reveals only whether Alex is comfortable.
alter table capacity_policy  enable row level security;
alter table capacity_samples enable row level security;

drop policy if exists capacity_policy_read on capacity_policy;
create policy capacity_policy_read on capacity_policy
  for select to authenticated, service_role using (true);

drop policy if exists capacity_samples_read on capacity_samples;
create policy capacity_samples_read on capacity_samples
  for select to authenticated, service_role using (true);

-- REVOKE FROM PUBLIC FIRST. Postgres grants EXECUTE on every new function to
-- PUBLIC by default, and PUBLIC includes anon. Revoking from `anon` alone is a
-- no-op that reads like a lock -- which is exactly what it did here: the first
-- run of this migration left capacity_report() answering unauthenticated
-- callers with the library's size, table by table. Caught by asking the API
-- rather than by reading the grants.
--
-- These are SECURITY DEFINER, so a stray PUBLIC grant does not merely expose
-- them -- it runs them as the owner.
revoke execute on function
  capacity_report(), capacity_by_table(), capacity_runway(interval),
  record_capacity_sample(bigint), needs_room()
from public;

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'revoke all on capacity_policy, capacity_samples from anon';
    -- The one question anon may ask: am I comfortable? It answers yes/no
    -- about pressure and reveals no number.
    execute 'grant execute on function needs_room() to anon';
  end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    execute 'grant select on capacity_policy, capacity_samples to authenticated';
    execute 'grant execute on function needs_room(), capacity_report(), capacity_by_table(), capacity_runway(interval) to authenticated';
  end if;
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    execute 'grant select, insert, update on capacity_policy to service_role';
    execute 'grant select, insert on capacity_samples to service_role';
    execute 'grant usage, select on sequence capacity_samples_id_seq to service_role';
    execute 'grant execute on function needs_room(), capacity_report(), capacity_by_table(), capacity_runway(interval), record_capacity_sample(bigint) to service_role';
  end if;
end $$;

commit;
