-- Alex — give service_role the privileges Supabase would have given it.
--
-- WHY THIS EXISTS
--
-- `002_rls.sql` grants table privileges to `anon` and `authenticated` and
-- deliberately stops there, because on Supabase the third role is provisioned
-- by the platform. Alex does not run Supabase (DECISIONS.md, "where it actually
-- runs"), so nothing ever provisioned it, and `service_role` ended up in the
-- worst possible state: it EXISTS, it has BYPASSRLS, and it holds no grants.
--
-- That combination is genuinely misleading. A caller presenting a valid
-- service_role token authenticates cleanly, passes every policy check — there
-- are none to fail, it bypasses them — and then dies on
-- `permission denied for table pages`. It reads like a row level security
-- problem and it is the opposite of one: RLS is being skipped and the SQL-level
-- grant underneath was never there.
--
-- THE DISTINCTION WORTH REMEMBERING
--
--   BYPASSRLS   skips the row policies.   Says nothing about table privileges.
--   GRANT       gives table privileges.   Says nothing about row policies.
--
-- You need both. Having only the first is what happened here, and it cost an
-- hour of looking at policies that were working correctly.
--
-- WHAT THIS ROLE IS FOR
--
-- Operator work that has to see past every space: the disk scanner filling
-- `holdings`, the capacity sampler, a restore. It is not a client role, and
-- nothing member-facing should ever hold a token minted for it.
--
-- SO TREAT A service_role TOKEN LIKE THE DATABASE PASSWORD. It reads every
-- private space and writes anywhere. It is not a smaller credential than the
-- Postgres password; it is the same power over the same data, reachable over
-- HTTP. Agents get `authenticated` and a space claim, never this.
--
-- Apply after 007_capacity.sql. Safe to re-run.

begin;

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'service_role') then
    -- Matches the definition the self-tests use (tests/selftest.sql), so a
    -- scratch database and the real one agree about what this role is.
    create role service_role nologin bypassrls;
  end if;

  -- Everything that exists now.
  execute 'grant usage on schema public to service_role';
  execute 'grant all privileges on all tables in schema public to service_role';
  execute 'grant all privileges on all sequences in schema public to service_role';
  execute 'grant execute on all functions in schema public to service_role';

  -- ...and everything a later migration adds. Without this, every new table
  -- silently repeats the exact bug this file exists to fix -- which is how it
  -- happened the first time: 005_inventory.sql and 007_capacity.sql each added
  -- tables that no grant covered.
  execute 'alter default privileges in schema public
             grant all privileges on tables to service_role';
  execute 'alter default privileges in schema public
             grant all privileges on sequences to service_role';
  execute 'alter default privileges in schema public
             grant execute on functions to service_role';
end $$;

commit;

-- Verify, rather than assume it took:
--
--   select count(*) from information_schema.role_table_grants
--   where grantee = 'service_role' and privilege_type = 'SELECT';
--
-- and from the outside, with a service_role JWT:
--
--   curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:3010/pages
