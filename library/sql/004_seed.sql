-- Alex — 004_seed.sql
-- The minimum contents needed for the tables to be worth querying: the three
-- kinds of space, a few grants, and one fully worked Answer page with its
-- questions and its sources.
--
-- Run after 001_schema.sql (and 002_rls.sql / 003_search.sql if they exist).
-- Safe to re-run: every insert either has a fixed key and does nothing on
-- conflict, or is guarded by a not-exists check.
--
-- No chunks or embeddings are seeded. Embeddings come from Ollama
-- nomic-embed-text on the Jetson, and the Jetson is not flashed yet. Full-text
-- search over this page works today; vector search starts working when the
-- indexer runs.

begin;

set search_path = public, extensions;

-- ---------------------------------------------------------------------------
-- Spaces
-- ---------------------------------------------------------------------------
--
-- The space id and the owner name have to line up, and an earlier draft got
-- this wrong. 002_rls.sql derives the principal by stripping `people/` off the
-- caller's space, so a person in `people/ben` is the principal `ben` — which
-- matched no grant row and owned nothing, because every grant here says
-- `pirateben`. The login name is `pirateben` on every machine in the fleet, so
-- the space is `people/pirateben` and the two agree.

insert into spaces (id, kind, owner, title) values
  ('commons',           'commons', 'pirateben', 'Commons — shared and checked'),
  ('people/pirateben',  'person',  'pirateben', 'Ben'),
  ('agents/hermes',     'agent',   'pirateben', 'Hermes')
on conflict (id) do nothing;

-- ---------------------------------------------------------------------------
-- Grants
--
-- Default deny. These rows are the whole of what is currently allowed.
-- ---------------------------------------------------------------------------

insert into grants (space, who, verbs, granted_by) values
  -- Everyone reads the commons. Writing to it, and promoting to stable, does not
  -- come free with that.
  ('commons',          '*',              array['read'],                    'pirateben'),
  ('commons',          'pirateben',      array['read','write','promote'],  'pirateben'),

  -- Hermes may read Ben's space and write into it, but cannot promote anything
  -- out of it, and anything it writes lands as draft.
  ('people/pirateben', 'agents/hermes',  array['read','write'],            'pirateben'),

  -- Ben can read what Hermes keeps in its own space.
  ('agents/hermes',    'pirateben',      array['read'],                    'pirateben')
on conflict (space, who) do nothing;

-- Ben owns all three spaces (see `spaces.owner` above) and ownership carries
-- every verb, so these rows are belt and braces for him. They matter anyway:
-- they are what the UI shows when it lists who has access, and if the owner
-- column is ever changed they are what is left.

-- ---------------------------------------------------------------------------
-- One worked example: an Answer page in the commons
--
-- A real lookup: how to flash JetPack 6.2 onto the Orin Nano. Type Answer, so
-- it needs both questions and sources — the rows below supply them.
-- How-to content, so a six month shelf life: verified 2026-07-27,
-- stale_after 2027-01-27. That explicit date is doing real work — the default
-- clock for an Answer is 30 days, and this is a procedure, not a price.
--
-- Two things here are written and then overwritten, on purpose, so this file
-- also works against a database that only has 001 applied:
--
--   `version`     the trigger in 002 forces 1 on every insert
--   `updated_at`  the same trigger stamps now()
--
-- `status = 'stable'` survives because this file is applied by the operator,
-- and the draft/promote trigger leaves the operator alone. Run the same insert
-- through PostgREST as an agent and it would land as a draft.
--
-- The whole insert, its questions and its sources are one transaction. They
-- have to be: the Answer-needs-a-source rule is checked at COMMIT, so a page
-- committed on its own would be rejected. Same reason alex_write_page() exists.
-- ---------------------------------------------------------------------------

insert into pages (
  id, space, slug, type, title, description, body, status, tags, extra,
  generated_by, generated_at, verified_by, verified_at, stale_after,
  usage_count, version, created_at, updated_at
) values (
  '4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94',
  'commons',
  'answers/jetpack-flash-orin-nano',
  'Answer',
  'How to flash JetPack 6.2 to the Orin Nano',
  'The SD card image path, not the SDK Manager bridge route.',
$md$The Orin Nano dev kit already ships with JetPack 6 firmware, so write the
JetPack 6.2 SD card image straight to the card. Do not go through the 5.1.3
bridge — that step only exists for kits still on JetPack 5 firmware, and running
it on a JetPack 6 board wastes an afternoon.

## Steps

1. Download the **JetPack 6.2 SD Card Image** for Jetson Orin Nano from the
   NVIDIA JetPack page.
2. Write it to a 64 GB or larger UHS-1 card with Balena Etcher or `dd`. Verify
   the write; a silently bad card looks identical to a bricked board.
3. Insert the card, connect a monitor and keyboard, and power on.
4. Complete the on-screen setup. Use `pirateben` as the username, to match every
   other machine in the fleet.
5. Confirm the version once it is up:

   ```
   cat /etc/nv_tegra_release
   ```

## Notes

- The SDK Manager route over USB is only needed for NVMe installs or for
  recovering a board that will not boot from SD.
- Nothing about this needs the Pi. Do the download and the write from a desktop.
$md$,
  'stable',
  array['jetson', 'hardware', 'install'],
  '{"resource": "https://developer.nvidia.com/embedded/jetpack"}'::jsonb,
  'pirateben', '2026-07-27T00:00:00Z',
  'pirateben', '2026-07-27T00:00:00Z',
  '2027-01-27',
  3, 1,
  '2026-07-27T00:00:00Z', '2026-07-27T00:00:00Z'
)
on conflict (id) do nothing;

-- Every phrasing that has landed on this page. The next person to word it any
-- of these ways gets an instant hit with no model call.
insert into questions (page_id, text, normalized) values
  ('4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94',
   'how do I flash JetPack on the Jetson?',
   'how do i flash jetpack on the jetson'),
  ('4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94',
   'Jetson Orin Nano SD image',
   'jetson orin nano sd image'),
  ('4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94',
   'what JetPack version for the Orin Nano?',
   'what jetpack version for the orin nano')
on conflict (page_id, normalized) do nothing;

-- What it was built from. An Answer with no rows here is invalid.
insert into sources (page_id, resource, title, last_modified) values
  ('4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94',
   'https://developer.nvidia.com/embedded/jetpack',
   'JetPack SDK — SD Card Image downloads',
   '2026-06-02'),
  ('4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94',
   'https://developer.nvidia.com/embedded/jetson-linux',
   'Jetson Linux 36.4 release notes',
   '2026-06-02')
on conflict (page_id, resource) do nothing;

-- The first saved version of the page, so history is not empty.
insert into page_versions (page_id, version, body, header, changed_by, changed_at)
select
  p.id,
  p.version,
  p.body,
  jsonb_build_object(
    'type',        p.type,
    'title',       p.title,
    'description', p.description,
    'status',      p.status,
    'tags',        to_jsonb(p.tags),
    'generated',   jsonb_build_object('by', p.generated_by, 'at', p.generated_at),
    'verified',    jsonb_build_object('by', p.verified_by,  'at', p.verified_at),
    'stale_after', p.stale_after,
    'extra',       p.extra
  ),
  'pirateben',
  p.created_at
from pages p
where p.id = '4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94'
on conflict (page_id, version) do nothing;

-- ---------------------------------------------------------------------------
-- Two asks: one that hit, one that missed.
--
-- The missed one is the point — it is what the miss list looks like, and what
-- the librarian picks up as the next thing to go and learn.
--
-- `asked_by` holds a SPACE ID, not a username. The asks policies in
-- 002_rls.sql compare it against current_space(), so 'pirateben' here would be
-- a row Ben could never read back and a miss list that looks empty to the
-- person who filled it.
-- ---------------------------------------------------------------------------

insert into asks (question, normalized, asked_by, page_id, asked_at)
select
  'how do I flash JetPack on the Jetson?',
  'how do i flash jetpack on the jetson',
  'people/pirateben',
  '4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94',
  '2026-07-27T09:14:00Z'
where not exists (
  select 1 from asks
  where normalized = 'how do i flash jetpack on the jetson'
    and asked_at = '2026-07-27T09:14:00Z'
);

insert into asks (question, normalized, asked_by, page_id, asked_at)
select
  'can the Orin Nano boot from NVMe instead of the SD card?',
  'can the orin nano boot from nvme instead of the sd card',
  'agents/hermes',
  null,
  '2026-07-27T09:31:00Z'
where not exists (
  select 1 from asks
  where normalized = 'can the orin nano boot from nvme instead of the sd card'
    and asked_at = '2026-07-27T09:31:00Z'
);

commit;

-- ---------------------------------------------------------------------------
-- Check it landed:
--
--   select space, slug, type, status, verified_at, stale_after, usage_count
--   from pages;
--
--   select q.normalized from questions q
--   join pages p on p.id = q.page_id
--   where p.slug = 'answers/jetpack-flash-orin-nano';
--
--   -- the miss list
--   select normalized, count(*), max(asked_at)
--   from asks where page_id is null
--   group by normalized order by count(*) desc;
--
--   -- full-text search, no embeddings needed
--   select title, ts_rank(search, plainto_tsquery('english','flash jetpack')) as rank
--   from pages
--   where search @@ plainto_tsquery('english','flash jetpack')
--   order by rank desc;
-- ---------------------------------------------------------------------------
