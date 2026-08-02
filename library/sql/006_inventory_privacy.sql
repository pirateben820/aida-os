-- Alex — restrict who can browse the inventory register.
--
-- WHY THIS EXISTS
--
-- 005_inventory.sql shipped the three register tables with `for select to public
-- using (true)`. On an empty database that is harmless. The moment the scanner
-- runs over real disks it is not: `holding_locations` then contains the full
-- path of every file on every machine, and `fetches` contains every URL anything
-- ever pulled. Under `using (true)` a caller with no token at all can read the
-- lot. "/srv/private/tax-2026.pdf exists on zeus" is not a secret worth keeping
-- from nobody in particular — it is a secret worth keeping from everybody who
-- has not been given an identity.
--
-- THE MISTAKE TO AVOID
--
-- The obvious fix — turn the reads off — breaks deduplication, and dedupe is the
-- entire point of the feature. If a downloader cannot ask "do we have this
-- already", it downloads it again, which is the bug we were closing.
--
-- THE FIX
--
-- Separate *browsing the register* from *asking about one thing you can already
-- name*.
--
--   Browsing  — listing holdings, paths, URLs — now needs an identity.
--   Asking    — have_we_got(<sha256>), should_fetch(<url>) — stays open to
--               everyone, because the caller has to supply the hash or the URL
--               to get an answer. You cannot guess a sha256, and if you already
--               hold the URL you are not learning anything new by being told we
--               have it too.
--
-- So the three read-only guard functions become SECURITY DEFINER: they answer
-- past the policies, on purpose, for the one row you named. Everything that
-- writes was already SECURITY DEFINER in 005 and is untouched here.
--
-- Apply after 005_inventory.sql. Safe to re-run.

begin;

-- ---------------------------------------------------------------------------
-- 1. Browsing the register requires an identity
-- ---------------------------------------------------------------------------
-- The test is "did anything set a JWT claim for this transaction", not "which
-- space are you". Any authenticated caller — person or agent — may see the
-- register, because knowing what the household already has is shared
-- operational knowledge. A caller with no token at all sees nothing.
--
-- Deliberately written against current_setting rather than the current_space()
-- helper: this file must apply even if that helper is ever renamed, and an
-- unreadable register fails closed, which is the safe direction.
--
-- The table owner is unaffected. RLS is not FORCEd on these tables, so psql as
-- postgres, the nightly backup and the scanner running with the owner role all
-- keep working exactly as before.

create or replace function alex_has_identity()
returns boolean
language sql
stable
security invoker
set search_path = public, pg_temp
as $fn$
  select nullif(current_setting('request.jwt.claims', true), '') is not null;
$fn$;

comment on function alex_has_identity() is
  'True when the transaction carries a JWT claim, i.e. somebody rather than nobody. '
  'Gates browsing of the inventory register; the per-item guard functions stay open.';

drop policy if exists holdings_read on holdings;
create policy holdings_read on holdings
  for select to public
  using (alex_has_identity());

drop policy if exists holding_locations_read on holding_locations;
create policy holding_locations_read on holding_locations
  for select to public
  using (alex_has_identity());

drop policy if exists fetches_read on fetches;
create policy fetches_read on fetches
  for select to public
  using (alex_has_identity());

-- ---------------------------------------------------------------------------
-- 2. Asking about one named thing stays open to everyone
-- ---------------------------------------------------------------------------
-- Without this, step 1 would have silently broken dedupe for any caller that
-- has no token — which today is every downloader on the box, since PostgREST is
-- not installed and nothing is minting JWTs yet.
--
-- These three only read. Nothing here can write, so definer rights cannot be
-- turned into an escalation. search_path is pinned on each so a caller cannot
-- shadow a table name and change what the function sees.

alter function have_we_got(text)              security definer;
alter function have_we_fetched(text)          security definer;
alter function should_fetch(text, interval)   security definer;

alter function have_we_got(text)              set search_path = public, pg_temp;
alter function have_we_fetched(text)          set search_path = public, pg_temp;
alter function should_fetch(text, interval)   set search_path = public, pg_temp;

comment on function have_we_got(text) is
  'Do we already have this file, by sha256, and where is it. SECURITY DEFINER on '
  'purpose: the caller must already know the hash to ask, so this reveals nothing '
  'browsable, and dedupe has to work for callers with no identity.';

comment on function should_fetch(text, interval) is
  'The one call anything makes before downloading or crawling. SECURITY DEFINER for '
  'the same reason as have_we_got: you must already hold the URL to ask about it.';

commit;

-- ---------------------------------------------------------------------------
-- Check it did what it says
-- ---------------------------------------------------------------------------
-- Run as a non-owner role with no claim. Browsing must come back empty; asking
-- must still answer.
--
--   set local role authenticated;
--   select count(*) from holding_locations;              -- expect 0
--   select fetch_it, reason from should_fetch('https://example.com/x');  -- expect an answer
--   reset role;
--
-- And with an identity, browsing works again:
--
--   set local role authenticated;
--   set local request.jwt.claims = '{"alex_space":"people/pirateben"}';
--   select count(*) from holding_locations;              -- expect the real count
