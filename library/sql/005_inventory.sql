-- Alex — 005_inventory.sql
-- What we already have, and what we have already pulled.
--
-- 001-004 built the library of pages. This file builds the part underneath it:
-- a record of the actual THINGS on the machines, and of every URL anything has
-- ever fetched. It answers three questions with one index lookup each, for a
-- person at a psql prompt just as much as for an agent over an API:
--
--   A. Do we already have this exact file?   have_we_got(<sha256>)
--   B. Have we already fetched this URL?     have_we_fetched(<url>)
--   C. What do we have, and where is it?     select * from inventory
--
-- The reason it exists: the Pi runs Sonarr, Radarr, qBittorrent, jdownloader,
-- Immich and Jellyfin, and none of them knows what the others already pulled.
-- Nothing should ever be downloaded, crawled or fetched twice. The two unique
-- constraints in this file are the whole mechanism — `holdings.sha256` and
-- `fetches.url_normalized`. Everything else is convenience around them.
--
-- Apply order: 001_schema.sql, 002_rls.sql, 003_search.sql, 004_seed.sql, then
-- this. One transaction, safe to re-run.
--
-- DEPLOYMENT NOTE. This runs on plain Postgres 16 + pgvector on the Pi
-- (container `alex-db`, `~/alex/deploy`, 127.0.0.1:5433), not on Supabase.
-- PostgREST is not installed yet. So:
--   * every GRANT to anon / authenticated / service_role is wrapped in a check
--     that the role exists, exactly as 002 and 003 do;
--   * identity still comes from current_space(), which reads the `alex_space`
--     claim out of request.jwt.claims. Nothing here invents a second identity;
--   * for now the only caller is the operator at psql, and that is fine — the
--     guard functions are written to be read aloud, not just called by code.
--
-- OPERATOR NOTE — apply this as the role that owns the tables, same as 002.
-- The record_* and claim_fetch functions are SECURITY DEFINER so they can write
-- tables that have row level security on and no write policy. If they end up
-- owned by some other role, every write silently fails.

begin;

set search_path = public, extensions;

-- ---------------------------------------------------------------------------
-- Types
-- ---------------------------------------------------------------------------

do $$ begin
  create type holding_kind as enum ('document', 'media', 'archive', 'dataset', 'other');
exception when duplicate_object then null;
end $$;

do $$ begin
  create type fetch_status as enum ('fetched', 'failed', 'skipped', 'pending');
exception when duplicate_object then null;
end $$;

-- ---------------------------------------------------------------------------
-- holdings — one row per distinct thing we have
-- ---------------------------------------------------------------------------
--
-- Content addressed. The identity of a holding is its bytes, nothing else: not
-- its filename, not where it sits, not which app pulled it. The same film ripped
-- twice under two names is one row. The same PDF mailed to two people is one
-- row. That is the point of the unique on sha256 — the same bytes cannot be
-- stored twice, and "do we already have this" is a single index hit.
--
-- Relationship to `uploads` in 001_schema.sql: uploads tracks the two intake
-- buckets — things dropped in waiting to be read, and things held back after a
-- failed extraction. It is a queue, one machine wide. holdings is the register
-- of everything we hold anywhere in the fleet. A file that arrives through the
-- scan bucket should get a row in both; the intake job calls record_holding()
-- with the same digest, and then have_we_got() finds it however it arrived.
-- They are deliberately not joined by a foreign key: `uploads.hash` has no
-- format check on it and predates this file, so it is not guaranteed to be a
-- sha256 at all. There is a backfill query at the bottom of this file.

create table if not exists holdings (
  id             uuid primary key default gen_random_uuid(),

  -- Lowercase hex, enforced. Without the check, the same file recorded as
  -- ABC... and abc... would be two rows and the whole file would be pointless.
  sha256         text not null check (sha256 ~ '^[0-9a-f]{64}$'),

  size_bytes     bigint check (size_bytes >= 0),
  media_type     text,
  kind           holding_kind not null default 'other',
  title          text,

  first_seen_at  timestamptz not null default now(),
  last_seen_at   timestamptz not null default now(),

  -- Set once this has been turned into a Reference page — a converted PDF, a
  -- crawled article. Null means we hold the bytes and have not read them yet.
  page_id        uuid references pages(id) on delete set null,

  extra          jsonb not null default '{}'::jsonb,

  constraint holdings_sha256_key unique (sha256)
);

comment on table holdings is
  'One row per distinct thing we have, keyed on the sha256 of its contents. The '
  'same bytes can never be stored twice, whatever they are called or wherever '
  'they sit. This is what makes "do we already have this file" one index hit.';
comment on column holdings.sha256 is
  'Lowercase hex sha256 of the file contents. The dedupe key, and the only '
  'identity a holding has. Get one with: sha256sum <file>.';
comment on column holdings.kind is
  'Rough class, for browsing: document, media, archive, dataset, other. Not a '
  'mime type — media_type carries that. Defaults to other rather than guessing.';
comment on column holdings.title is
  'What a person would call it. Usually the filename it arrived under, or the '
  'title of the document once something has read it. Free text, may be null.';
comment on column holdings.last_seen_at is
  'Last time anything confirmed this exists — a scan, a fetch, a location '
  'check. first_seen_at never moves; this one does.';
comment on column holdings.page_id is
  'The Reference page made from this, once one exists. Null means we hold the '
  'bytes and nothing has read them yet.';
comment on column holdings.extra is
  'Anything a scanner knows that has no column: duration, page count, resolution, '
  'which app pulled it, the torrent infohash. Kept, never rejected.';

create index if not exists holdings_kind_idx      on holdings (kind);
create index if not exists holdings_last_seen_idx on holdings (last_seen_at desc);

-- "What is eating the disk", which is the question an operator actually asks.
create index if not exists holdings_size_idx      on holdings (size_bytes desc nulls last);

-- Which holdings have become pages, and which are still just bytes. Partial, so
-- it stays the size of the answer rather than the size of the library.
create index if not exists holdings_page_idx
  on holdings (page_id) where page_id is not null;

-- Finding a thing by name without pg_trgm. Indexed on lower(title) with
-- text_pattern_ops so `where lower(title) like 'ubuntu%'` is an index scan
-- whatever the database collation is. Prefix matching only — that is the
-- trade for not installing another extension on the Pi.
create index if not exists holdings_title_idx
  on holdings (lower(title) text_pattern_ops) where title is not null;

-- ---------------------------------------------------------------------------
-- holding_locations — one row per place a holding exists
-- ---------------------------------------------------------------------------
--
-- The same file on two disks is ONE holding with TWO locations. This table is
-- how the library "can see what we have": the holding says what it is, the
-- location says where to go and get it.
--
-- Unique on (host, path), not on (holding_id, host, path). A path holds exactly
-- one thing at a time. When the file at a path is replaced, the row moves to the
-- new holding rather than a second row appearing — record_holding() does that on
-- conflict, and it is the correct reading of "the file at /data/x.iso changed".

create table if not exists holding_locations (
  id               bigint generated always as identity primary key,
  holding_id       uuid not null references holdings(id) on delete cascade,

  host             text not null check (length(btrim(host)) > 0),
  path             text not null check (length(btrim(path)) > 0),

  discovered_at    timestamptz not null default now(),
  last_checked_at  timestamptz not null default now(),

  -- False means we looked and it was gone. The row is kept on purpose: knowing
  -- a thing used to be at a path is worth more than a clean table, and it is
  -- what stops a sweeper re-discovering and re-downloading the same gap.
  present          boolean not null default true,

  constraint holding_locations_host_path_key unique (host, path)
);

comment on table holding_locations is
  'Where each holding actually is. One row per place: the same file on two disks '
  'is one holding with two locations. Unique on (host, path) because a path '
  'holds one thing at a time — when the file there is replaced, this row moves '
  'to the new holding.';
comment on column holding_locations.host is
  'The machine, as a person names it: plabs-pi, zeus, jetson. Not an IP — '
  'addresses move and this has to still read correctly in a year.';
comment on column holding_locations.path is
  'Absolute path on that host, or a bucket path for the two intake buckets. '
  'Stored as given, case preserved.';
comment on column holding_locations.present is
  'False means we looked and it was not there. The row stays: "we used to have '
  'this and it is gone" is information, and deleting it invites re-downloading.';

create index if not exists holding_locations_holding_idx
  on holding_locations (holding_id);

-- The gone list. Partial, so it is the size of the problem, not of the fleet.
create index if not exists holding_locations_gone_idx
  on holding_locations (host, last_checked_at desc) where not present;

-- ---------------------------------------------------------------------------
-- fetches — every URL anything has ever pulled
-- ---------------------------------------------------------------------------
--
-- One row per URL, keyed on the normalised form. This is the table that makes
-- "have we downloaded this" a single index hit, and it is the table a downloader
-- or a crawler must consult before it pulls anything.
--
-- A row exists for failures and refusals too, not just successes. A URL that
-- five-hundred'd four times is exactly as important to remember as one that
-- worked — otherwise every crawl re-walks the same dead links.

create table if not exists fetches (
  id                  uuid primary key default gen_random_uuid(),

  -- As it was written. Kept so a person can see what was actually asked for.
  url                 text not null check (length(btrim(url)) > 0),

  -- The key. Maintained by a trigger below, never by the caller.
  url_normalized      text not null check (length(btrim(url_normalized)) > 0),

  holding_id          uuid references holdings(id) on delete set null,
  page_id             uuid references pages(id) on delete set null,

  status              fetch_status not null default 'pending',

  -- Both stored as the server sent them, verbatim. http_last_modified is text
  -- and not a timestamptz on purpose: it goes straight back out as an
  -- If-Modified-Since header, and round-tripping it through a timestamp risks
  -- re-formatting it into something the origin will not accept.
  http_etag           text,
  http_last_modified  text,

  fetched_at          timestamptz,
  attempts            integer not null default 0 check (attempts >= 0),
  error               text,

  first_seen_at       timestamptz not null default now(),
  updated_at          timestamptz not null default now(),

  constraint fetches_url_normalized_key unique (url_normalized)
);

comment on table fetches is
  'Every URL anything has ever pulled, successfully or not. Unique on the '
  'normalised URL, which is what makes "have we already downloaded this" one '
  'index lookup. Failures are kept too — a dead link re-walked every crawl is '
  'the same waste as a file downloaded twice.';
comment on column fetches.url is
  'The URL as it was written, whitespace trimmed. Kept for a person to read. '
  'Nothing is ever matched on this column.';
comment on column fetches.url_normalized is
  'The key. Recomputed from `url` by a trigger on every insert and update, so a '
  'client can never store a normal form no other client will produce. See the '
  'normalisation rule above normalize_url().';
comment on column fetches.status is
  'fetched = we have it, failed = it broke and may be worth retrying, skipped = '
  'deliberately not fetching this, pending = somebody has claimed it and is '
  'working on it right now.';
comment on column fetches.http_last_modified is
  'The Last-Modified header verbatim, as text. Sent straight back as '
  'If-Modified-Since; parsing and re-formatting it only risks breaking it.';
comment on column fetches.attempts is
  'How many times we have actually tried. Claiming a URL does not count; only '
  'fetched and failed increment it. Drives the retry backoff in should_fetch().';
comment on column fetches.holding_id is
  'What the fetch produced, once it has been hashed. Null for a failure, a skip, '
  'or a crawl whose output went straight to a page without a file.';

-- The three questions this table answers, in index form.
create index if not exists fetches_holding_idx
  on fetches (holding_id) where holding_id is not null;
create index if not exists fetches_page_idx
  on fetches (page_id) where page_id is not null;
create index if not exists fetches_fetched_at_idx
  on fetches (fetched_at desc nulls last);

-- The retry queue. Partial, so it stays the size of the backlog rather than the
-- size of everything ever fetched — the same reason 001 makes the draft queue
-- and the miss list partial.
create index if not exists fetches_retry_idx
  on fetches (updated_at) where status = 'failed';

-- Claims in flight, and the stale ones a crashed downloader left behind.
create index if not exists fetches_pending_idx
  on fetches (updated_at) where status = 'pending';

-- ===========================================================================
-- THE URL NORMALISATION RULE
-- ===========================================================================
--
-- The same page under different spellings must collapse to one row, or the
-- unique constraint above protects nothing. This is the same contract as
-- normalize_question() in 003_search.sql: the Python client MUST implement it
-- identically, or it will look up a URL we already have and be told we do not.
--
-- The rule, in order:
--
--   1. trim whitespace. Empty input is not a URL: null out.
--   2. no scheme at all -> assume https. "plabs.cloud/x" and
--      "https://plabs.cloud/x" are the same thing and must not be two rows.
--      Guessing like that will swallow anything, so it is paid for in step 5a.
--      "host:port/path" counts as having no scheme, even though "localhost:" is
--      a legal scheme spelling. RFC 3986 says the scheme wins and RFC 3986 is
--      wrong about what a person means by "localhost:8080/x" — read strictly,
--      the scheme is "localhost" and the path is "8080/x". A colon followed by
--      digits and then /, ?, # or the end of the string is a port. No real
--      scheme looks like that (mailto:, magnet:, file:, urn: and data: are all
--      followed by something that is not a bare number); "tel:1234" is the one
--      casualty, and a phone number has no business in a fetch queue.
--   3. lowercase the scheme.
--   4. drop any user:password@ from the authority. Credentials are not part of
--      what a URL identifies, and they have no business sitting in an index.
--   5. lowercase the host; strip ONE trailing dot ("example.com." is
--      example.com); strip a leading "www." — but only when what is left still
--      contains a dot, so "www.com" does not become "com".
--   5a. refuse anything that cannot be a host. Two checks, and they exist
--      because step 2 is a guess: without them `should_fetch('some notes')`
--      answers "yes, go and download https://some notes/", which is worse than
--      useless — it is a downloader being told to pull a shopping list.
--        * a host containing whitespace is never a host. Null out.
--        * if the scheme was GUESSED, the host must look deliberate: contain a
--          dot, or carry an explicit port, or be localhost. An explicit scheme
--          is the caller saying "this is a URL" and is taken at its word, so
--          "http://plabs-pi/x" is fine while a bare "plabs-pi/x" is not —
--          that one is indistinguishable from a relative path. The port clause
--          is what keeps the fleet's own short names working: "plabs-pi:3002/x"
--          and "localhost:8080/x" are obviously URLs and normalise fine.
--   6. strip the port when it is the default for the scheme: 80 http, 443 https,
--      21 ftp, 80 ws, 443 wss. An empty port ("https://x:/y") is also dropped.
--   7. empty path becomes "/" — but only when there was an authority, so
--      "magnet:?xt=..." does not grow a slash it never had.
--   8. strip ONE trailing slash from a path longer than one character.
--      "/docs/" -> "/docs", "/" -> "/".
--   9. query: split on "&", drop empty parts, drop tracking parameters, sort
--      what is left as whole "k=v" strings in C (byte) order, rejoin with "&".
--      Nothing left means no query at all.
--  10. fragment: see below.
--
-- Tracking parameters dropped, and this list is the contract — add to it here
-- and in the client together or the two silently stop agreeing:
--
--   anything starting utm_   (utm_source, utm_medium, utm_campaign, ...)
--   fbclid   gclid   ref   si
--
-- The key is compared lowercased for that test only; the stored value keeps its
-- original case. Note that "ref" is genuinely load-bearing on a few sites — a
-- Gitea or GitHub tree URL uses it — so dropping it is a deliberate trade:
-- collapsing the share-link noise is worth more than keeping those apart, and if
-- that ever bites, take "ref" out of the list on both sides.
--
-- WHAT IS NOT DONE, on purpose:
--   * http is NOT folded into https. "http://x/y" and "https://x/y" stay two
--     rows, and that is a real hole in "never twice" — nearly every site serves
--     the same bytes on both, so an indexer handing out http links while a
--     person pastes https will get the same file pulled twice. It is left open
--     because the alternative is worse: folding them would key an http-only
--     internal service (Gitea on :3002, a NAS) under a scheme it does not
--     answer on, and would silently merge two genuinely different resources
--     with no way to tell afterwards. The gap is made visible instead — there
--     is a query at the bottom of this file that lists URLs differing only by
--     scheme. If that list ever has real duplicates in it, fold them here and
--     in the client together.
--   * percent-escapes are left exactly as written. Normalising %2f to %2F, or
--     decoding safe escapes, is another rule to keep in sync in two languages
--     for very little.
--   * duplicate slashes in a path are left alone. Some servers do treat // as a
--     different path.
--   * path case is preserved. Paths are case sensitive nearly everywhere; only
--     the host is not.
--
-- FRAGMENTS ARE NOT STRIPPED BLINDLY. On most pages "#section-2" is a scroll
-- position and two URLs differing only in it are the same document — dropping
-- it is right and stops a crawler pulling one page thirty times. But plenty of
-- single-page apps use the fragment as the real path, and stripping it there
-- collapses an entire site to its front page. So:
--
--   fragment starts with "/" or "!"   -> KEPT   ("#/library/holdings", "#!/thread/12")
--   anything else, or empty           -> DROPPED ("#section-2", "#top", "#")
--
-- Those two shapes are the two conventions apps actually use for routing.
-- Everything else is an anchor.
--
-- KNOWN GAP: a magnet link normalises like any other URI, so the same torrent
-- advertised with a different display name (&dn=) is two rows. Its real identity
-- is the xt=urn:btih: value and this function does not know that. Worth fixing
-- the day qBittorrent is actually wired in; harmless until then.
--
-- Worked examples:
--
--   'HTTPS://WWW.Example.COM:443/Docs/'          -> 'https://example.com/Docs'
--   'http://example.com'                         -> 'http://example.com/'
--   'example.com/a/'                             -> 'https://example.com/a'
--   'https://example.com/a?b=2&a=1&utm_source=x' -> 'https://example.com/a?a=1&b=2'
--   'https://example.com/?fbclid=abc'            -> 'https://example.com/'
--   'https://user:pw@example.com/x'              -> 'https://example.com/x'
--   'https://Example.com./x'                     -> 'https://example.com/x'
--   'https://example.com:8443/x'                 -> 'https://example.com:8443/x'
--   'https://[2001:db8::1]:8080/x/'              -> 'https://[2001:db8::1]:8080/x'
--   'https://news.site/story#section-2'          -> 'https://news.site/story'
--   'https://app.site/#/library/holdings'        -> 'https://app.site/#/library/holdings'
--   'https://old.site/page#!/thread/12'          -> 'https://old.site/page#!/thread/12'
--   'file:///srv/media/film.mkv'                 -> 'file:///srv/media/film.mkv'
--   'http://plabs-pi:3002/pantheon/library'      -> 'http://plabs-pi:3002/pantheon/library'
--   'localhost:8080/x'                           -> 'https://localhost:8080/x'
--   'plabs-pi:3002/x'                            -> 'https://plabs-pi:3002/x'
--   '192.168.88.9:3002/x'                        -> 'https://192.168.88.9:3002/x'
--   '   '                                        -> null
--   'not a url at all !!'                        -> null   (whitespace in host)
--   'some notes'                                 -> null   (whitespace in host)
--   'somenotes'                                  -> null   (guessed, no dot, no port)
--   'plabs-pi/thing.iso'                         -> null   (say http:// if you mean it)
--
-- Python equivalent, for library/client/alex_client.py. Byte-for-byte the same
-- rule; the differences from the obvious spelling are marked:
--
--     import re
--
--     _HAS_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
--     _HOST_PORT  = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:[0-9]+([/?#]|\Z)")
--     _URI = re.compile(
--         r"^(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?\Z")
--     _DEFAULT_PORT = {("http", "80"), ("https", "443"), ("ftp", "21"),
--                      ("ws", "80"), ("wss", "443")}
--     _TRACKING = {"fbclid", "gclid", "ref", "si"}
--
--     def normalize_url(url: str | None) -> str | None:
--         raw = (url or "").strip()
--         if not raw:
--             return None
--         guessed_scheme = (not _HAS_SCHEME.match(raw)) or bool(_HOST_PORT.match(raw))
--         if guessed_scheme:
--             raw = "https://" + raw
--         m = _URI.match(raw)           # \Z not $: Postgres does not let $ match
--         if not m:                     # before a trailing newline, and Python does
--             return None
--         scheme, authority, path, query, fragment = m.groups()
--         scheme = (scheme or "").lower()
--
--         host = port = None
--         if authority is not None:
--             authority = re.sub(r"^[^@]*@", "", authority)
--             a = re.match(r"^(\[[^\]]*\]|[^:]*)(?::([0-9]*))?\Z", authority)
--             host, port = (a.group(1), a.group(2)) if a else (authority, None)
--             host = host.lower()
--             if host.endswith("."):    # ONE dot, not rstrip('.')
--                 host = host[:-1]
--             if host.startswith("www.") and "." in host[4:]:
--                 host = host[4:]
--             if re.search(r"\s", host):            # step 5a
--                 return None
--             if (guessed_scheme and "." not in host
--                     and not port and host != "localhost"):
--                 return None
--             if not port or (scheme, port) in _DEFAULT_PORT:
--                 port = None
--
--         path = path or ""
--         if authority is not None and path == "":
--             path = "/"
--         if len(path) > 1 and path.endswith("/"):
--             path = path[:-1]
--
--         if query is not None:
--             keep = []
--             for part in query.split("&"):
--                 if not part:
--                     continue
--                 key = part.split("=", 1)[0].lower()
--                 if key.startswith("utm_") or key in _TRACKING:
--                     continue
--                 keep.append(part)
--             query = "&".join(sorted(keep)) if keep else None
--
--         if not fragment or fragment[0] not in "!/":
--             fragment = None
--
--         out = scheme + ":"
--         if authority is not None:
--             out += "//" + host + (":" + port if port else "")
--         out += path
--         if query:
--             out += "?" + query
--         if fragment:
--             out += "#" + fragment
--         return out
--
-- sorted() on Python strings is codepoint order; the SQL below says
-- `collate pg_catalog."C"`, which on UTF-8 text is byte order and therefore the
-- same order. Leaving the collation off would make the sort depend on the
-- database's locale, and the two implementations would drift the moment anyone
-- put a non-ASCII query parameter in a URL.
-- ===========================================================================

drop function if exists normalize_url(text);

create function normalize_url(p_url text)
returns text
language plpgsql
immutable
parallel safe
set search_path = ''
as $fn$
declare
  v_raw       text;
  v_parts     text[];
  v_scheme    text;
  v_authority text;
  v_path      text;
  v_query     text;
  v_fragment  text;
  v_host      text;
  v_port      text;
  v_kept      text;
  v_out       text;
  v_guessed   boolean := false;
begin
  v_raw := btrim(coalesce(p_url, ''));
  if v_raw = '' then
    return null;
  end if;

  -- Step 2: a bare host is https. Done before parsing, because without a scheme
  -- the RFC 3986 regex reads "example.com/x" as a path and there is no host to
  -- lowercase. Remembered, because a guess has to be checked in step 5a.
  --
  -- The second test is the host:port case. "localhost:8080/x" satisfies the
  -- scheme pattern — read strictly the scheme is "localhost" — so without it
  -- that URL normalises to itself, unchanged and unmatched by anything.
  if v_raw !~ '^[a-zA-Z][a-zA-Z0-9+.-]*:'
     or v_raw ~ '^[a-zA-Z][a-zA-Z0-9+.-]*:[0-9]+([/?#]|$)'
  then
    v_raw     := 'https://' || v_raw;
    v_guessed := true;
  end if;

  -- The RFC 3986 reference regex, with the groups that only exist to bracket
  -- punctuation made non-capturing:
  --   1 scheme   2 authority   3 path   4 query   5 fragment
  v_parts := regexp_match(
    v_raw,
    '^(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$'
  );

  if v_parts is null then
    -- Not URI-shaped at all — a newline in the middle, most likely. Null rather
    -- than a guess: the caller keeps the raw text and nothing gets a wrong key.
    return null;
  end if;

  v_scheme    := lower(coalesce(v_parts[1], ''));
  v_authority := v_parts[2];
  v_path      := coalesce(v_parts[3], '');
  v_query     := v_parts[4];
  v_fragment  := v_parts[5];

  -- An authority that is present but empty is legitimate: file:///srv/x has one.
  -- Test for null, never for ''.
  if v_authority is not null then
    v_authority := regexp_replace(v_authority, '^[^@]*@', '');   -- step 4

    -- IPv6 literals keep their brackets and their internal colons; everything
    -- else splits host from port on the one colon before the digits.
    v_parts := regexp_match(v_authority, '^(\[[^\]]*\]|[^:]*)(?::([0-9]*))?$');
    if v_parts is null then
      v_host := v_authority;
      v_port := null;
    else
      v_host := v_parts[1];
      v_port := v_parts[2];
    end if;

    v_host := lower(v_host);
    v_host := regexp_replace(v_host, '\.$', '');                 -- one dot only

    -- The dot test is the guard against turning www.com into com.
    if v_host ~ '^www\.' and substring(v_host from 5) ~ '\.' then
      v_host := substring(v_host from 5);
    end if;

    -- Step 5a. Both of these are the price of guessing a scheme in step 2.
    -- Without them "some notes" parses as the host "some notes" and
    -- should_fetch() cheerfully tells a downloader to go and get it.
    if v_host ~ '[[:space:]]' then
      return null;
    end if;

    -- The port clause keeps "plabs-pi:3002/x" and "localhost:8080/x" working.
    -- v_port is still the raw parsed value here; default ports are stripped
    -- below, after this has had its say.
    if v_guessed
       and v_host !~ '\.'
       and coalesce(v_port, '') = ''
       and v_host <> 'localhost'
    then
      return null;
    end if;

    if v_port is null or v_port = '' then
      v_port := null;
    elsif (v_scheme = 'http'  and v_port = '80')
       or (v_scheme = 'https' and v_port = '443')
       or (v_scheme = 'ftp'   and v_port = '21')
       or (v_scheme = 'ws'    and v_port = '80')
       or (v_scheme = 'wss'   and v_port = '443')
    then
      v_port := null;
    end if;

    if v_path = '' then
      v_path := '/';
    end if;
  end if;

  if length(v_path) > 1 then
    v_path := regexp_replace(v_path, '/$', '');
  end if;

  if v_query is not null then
    select string_agg(kv, '&' order by kv collate pg_catalog."C")
      into v_kept
      from unnest(string_to_array(v_query, '&')) as kv
     where kv <> ''
       -- LIKE's escape character is backslash, so '\_' is a literal underscore
       -- and this really does mean "starts with utm_".
       and lower(split_part(kv, '=', 1)) not like 'utm\_%'
       and lower(split_part(kv, '=', 1)) <> all (array['fbclid', 'gclid', 'ref', 'si']);

    v_query := v_kept;      -- null when everything was dropped, which is right
  end if;

  -- Kept only when it is being used as a route. See the block above.
  if v_fragment is null or v_fragment = '' then
    v_fragment := null;
  elsif left(v_fragment, 1) not in ('!', '/') then
    v_fragment := null;
  end if;

  v_out := v_scheme || ':';
  if v_authority is not null then
    v_out := v_out || '//' || v_host
          || case when v_port is not null then ':' || v_port else '' end;
  end if;
  v_out := v_out || v_path;
  if v_query is not null then
    v_out := v_out || '?' || v_query;
  end if;
  if v_fragment is not null then
    v_out := v_out || '#' || v_fragment;
  end if;

  return v_out;
end
$fn$;

comment on function normalize_url(text) is
  'The one URL normalisation rule: lowercase scheme and host, drop credentials '
  'and default ports and "www.", strip one trailing slash, sort and de-track the '
  'query, keep a fragment only when it is a route ("#/x" or "#!x"). Null for '
  'anything that is not a URL — including plain prose, which matters because a '
  'missing scheme is assumed to be https. Clients must implement this identically — the '
  'Python version is in the header of 005_inventory.sql. Immutable, so it can be '
  'used in an index expression.';

-- The stored key is always the database's, never the client's — same rule and
-- same reasoning as `questions.normalized` in 003_search.sql. A client with a
-- drifted rule can then fail to FIND a row, which the checks at the bottom of
-- this file catch, but it can no longer CREATE one nobody else will ever match.
--
-- BEFORE triggers run before conflict detection, so the
-- `on conflict (url_normalized)` upserts further down still match the
-- recomputed value. That ordering is what makes this safe.

-- CASCADE here and nowhere else in this file: the only thing that can depend on
-- this function is its own trigger, which is recreated three lines below. The
-- guard functions further down are dropped without it, on purpose, so that
-- re-applying fails loudly rather than quietly removing something built on them.
drop function if exists alex_normalize_fetches_row() cascade;

create function alex_normalize_fetches_row()
returns trigger
language plpgsql
set search_path = ''
as $fn$
begin
  new.url            := btrim(coalesce(new.url, ''));
  new.url_normalized := public.normalize_url(new.url);

  if new.url_normalized is null then
    raise exception using errcode = 'invalid_parameter_value',
      message = format('%L is not a URL', new.url),
      hint    = 'fetches is keyed on the normalised form, so a row with no '
                'usable URL has no key and cannot be deduplicated.';
  end if;

  return new;
end
$fn$;

drop trigger if exists fetches_normalize on fetches;
create trigger fetches_normalize
  before insert or update on fetches
  for each row execute function alex_normalize_fetches_row();

alter table fetches enable always trigger fetches_normalize;

-- updated_at is what the retry backoff reads, so it has to move on every write.
-- Reusing 002's stamp function rather than writing a second one.
drop trigger if exists fetches_touch_updated_at on fetches;
create trigger fetches_touch_updated_at
  before update on fetches
  for each row execute function alex_touch_updated_at();

-- ---------------------------------------------------------------------------
-- The guard functions
-- ---------------------------------------------------------------------------
--
-- Re-runnable: dropped by exact signature first, because `create or replace`
-- cannot change a function's return columns and these will be tuned. No CASCADE,
-- so if anything ever comes to depend on one of these, re-applying this file
-- fails loudly instead of quietly dropping it.

drop function if exists claim_fetch(text, interval);
drop function if exists should_fetch(text, interval);
drop function if exists should_fetch(text);
drop function if exists alex_fetch_decision(fetches, interval);
drop function if exists have_we_fetched(text);
drop function if exists have_we_got(text);
drop function if exists record_fetch(text, text, text, text, text, bigint, text, text, text, uuid, text, text, text);
drop function if exists record_missing(text, text);
drop function if exists record_holding(text, text, text, bigint, text, text, text, uuid, jsonb);

-- ---------------------------------------------------------------------------
-- have_we_got — "do we already have this exact file?"
-- ---------------------------------------------------------------------------
--
-- Zero rows means no. One row per place we hold it, or one row with a null host
-- when we know the bytes but not where they are.
--
-- The digest is pulled out of whatever is pasted in, rather than demanded
-- clean. That is not sloppiness: it means a person can pipe sha256sum straight
-- in, brackets and filename and all, and it means `sha256:abc...` from a
-- manifest works too. Anchored on word boundaries so a sha512 is not silently
-- truncated to its first 64 characters and answered about.
--
-- SECURITY INVOKER. holdings and holding_locations are readable by everyone (see
-- the RLS section), but the join to `pages` runs under the caller's own
-- policies, so the page column comes back null for a page they may not read
-- rather than naming it.

create function have_we_got(p_sha256 text)
returns table (
  sha256           text,
  title            text,
  kind             text,
  size_bytes       bigint,
  media_type       text,
  host             text,
  path             text,
  present          boolean,
  last_checked_at  timestamptz,
  page             text,
  first_seen_at    timestamptz,
  last_seen_at     timestamptz
)
language plpgsql
stable
security invoker
set search_path = public, pg_temp
as $fn$
declare
  v_hex text := substring(lower(btrim(coalesce(p_sha256, ''))) from '\m[0-9a-f]{64}\M');
begin
  if v_hex is null then
    return;                       -- no rows, which reads as "no" at a prompt
  end if;

  return query
    select h.sha256,
           h.title,
           h.kind::text,
           h.size_bytes,
           h.media_type,
           l.host,
           l.path,
           l.present,
           l.last_checked_at,
           case when p.id is null then null else p.space || '/' || p.slug end,
           h.first_seen_at,
           h.last_seen_at
      from holdings h
      left join holding_locations l on l.holding_id = h.id
      left join pages p on p.id = h.page_id
     where h.sha256 = v_hex
     order by l.present desc nulls last, l.host, l.path;
end
$fn$;

comment on function have_we_got(text) is
  'Do we already have this exact file, and where is it. Takes anything with a '
  'sha256 in it — paste sha256sum output straight in. No rows means no. One row '
  'per place we hold it.';

-- ---------------------------------------------------------------------------
-- have_we_fetched — "have we already pulled this URL?"
-- ---------------------------------------------------------------------------
--
-- Always returns exactly one row, the same discipline ask() follows in 003, so a
-- caller can always read the answer without checking whether it got anything
-- back. `known` false means the URL has never been seen at all.

create function have_we_fetched(p_url text)
returns table (
  fetched         boolean,
  known           boolean,
  status          text,
  fetched_at      timestamptz,
  attempts        integer,
  error           text,
  sha256          text,
  page            text,
  url_normalized  text
)
language plpgsql
stable
security invoker
set search_path = public, pg_temp
as $fn$
declare
  v_norm text := normalize_url(p_url);
begin
  if v_norm is null then
    return query
      select false, false, null::text, null::timestamptz, null::integer,
             'not a URL'::text, null::text, null::text, null::text;
    return;
  end if;

  return query
    select f.status = 'fetched',
           true,
           f.status::text,
           f.fetched_at,
           f.attempts,
           f.error,
           h.sha256,
           case when p.id is null then null else p.space || '/' || p.slug end,
           f.url_normalized
      from fetches f
      left join holdings h on h.id = f.holding_id
      left join pages p on p.id = f.page_id
     where f.url_normalized = v_norm;

  if not found then
    return query
      select false, false, null::text, null::timestamptz, null::integer,
             null::text, null::text, null::text, v_norm;
  end if;
end
$fn$;

comment on function have_we_fetched(text) is
  'Have we already pulled this URL, when, and what did it produce. Always '
  'returns exactly one row; known = false means never seen. Read-only — it is '
  'should_fetch() that decides, and claim_fetch() that books it.';

-- ---------------------------------------------------------------------------
-- alex_fetch_decision — the rule, in one place
-- ---------------------------------------------------------------------------
--
-- should_fetch() and claim_fetch() both need the same answer, and two copies of
-- a retry policy is two policies. Takes the fetches row (or a null one, meaning
-- never seen) and returns the verdict plus a reason a person can read.
--
-- p_max_age is the freshness escape hatch and defaults to null, which means
-- "never re-fetch something we already have". Pass an interval when you actually
-- want a re-pull — re-verifying the sources of a stale page, for instance.

create function alex_fetch_decision(f fetches, p_max_age interval default null)
returns table (fetch_it boolean, reason text)
language plpgsql
stable
security invoker
set search_path = public, pg_temp
as $fn$
declare
  -- The three knobs. Nothing else in this file hardcodes a duration.
  --
  -- k_stale_claim exists because a downloader that crashes mid-fetch leaves its
  -- row on 'pending' forever, and without a timeout that URL is blocked for
  -- good — the failure mode of a lock nobody can release. The clock it reads is
  -- updated_at, which the trigger on fetches stamps on every write, so a claim
  -- can only be released by hand by changing the status — see the note at the
  -- bottom of this file.
  k_max_attempts constant integer  := 5;
  k_retry_base   constant interval := interval '1 hour';
  k_stale_claim  constant interval := interval '6 hours';

  v_next timestamptz;
begin
  if f.url_normalized is null then
    return query select true, 'never fetched'::text;
    return;
  end if;

  if f.status = 'fetched' then
    if p_max_age is not null
       and f.fetched_at is not null
       and f.fetched_at < now() - p_max_age
    then
      return query select true,
        format('fetched on %s, older than the %s you asked for',
               to_char(f.fetched_at, 'YYYY-MM-DD'), p_max_age);
      return;
    end if;

    return query select false,
      format('already fetched on %s',
             coalesce(to_char(f.fetched_at, 'YYYY-MM-DD'), 'a date nobody recorded'));
    return;
  end if;

  if f.status = 'skipped' then
    return query select false,
      coalesce('skipped on purpose: ' || f.error, 'skipped on purpose');
    return;
  end if;

  if f.status = 'pending' then
    if f.updated_at < now() - k_stale_claim then
      return query select true,
        format('a claim from %s went stale', to_char(f.updated_at, 'YYYY-MM-DD HH24:MI'));
    else
      return query select false,
        format('another worker claimed it at %s', to_char(f.updated_at, 'YYYY-MM-DD HH24:MI'));
    end if;
    return;
  end if;

  -- failed
  if f.attempts >= k_max_attempts then
    return query select false,
      format('failed %s times, giving up', f.attempts);
    return;
  end if;

  -- Backoff grows one hour per attempt. Deliberately arithmetic and not
  -- exponential: a person has to be able to work out when the next try is by
  -- reading the row, and five attempts never spans more than fifteen hours.
  v_next := f.updated_at + k_retry_base * greatest(f.attempts, 1);

  if v_next > now() then
    return query select false,
      format('failed %s times, next try after %s',
             f.attempts, to_char(v_next, 'YYYY-MM-DD HH24:MI'));
    return;
  end if;

  return query select true,
    format('failed %s times, worth another try', f.attempts);
end
$fn$;

comment on function alex_fetch_decision(fetches, interval) is
  'The retry policy, in one place, so should_fetch() and claim_fetch() can never '
  'disagree. Takes a fetches row or a null one (never seen) and returns the '
  'verdict with a reason in plain words.';

-- ---------------------------------------------------------------------------
-- should_fetch — the call every downloader makes first
-- ---------------------------------------------------------------------------
--
-- TRUE only when we have never successfully fetched it, or the fetch failed and
-- is worth another try, or a claim on it went stale. Read-only and safe to run
-- at a prompt as often as you like.
--
-- This tells you. It does not book it. Two downloaders asking at the same moment
-- both get TRUE and both pull — for the Pi's stack, with Sonarr and Radarr and
-- jdownloader all running at once, use claim_fetch() below, which asks the same
-- question and takes the row at the same time.

create function should_fetch(p_url text, p_max_age interval default null)
returns table (fetch_it boolean, reason text, url_normalized text)
language plpgsql
stable
security invoker
set search_path = public, pg_temp
as $fn$
declare
  v_norm text := normalize_url(p_url);
  v_row  fetches;
  v_dec  record;
begin
  if v_norm is null then
    return query select false, 'not a URL'::text, null::text;
    return;
  end if;

  select * into v_row from fetches x where x.url_normalized = v_norm;

  select d.fetch_it, d.reason into v_dec
    from alex_fetch_decision(v_row, p_max_age) d;

  return query select v_dec.fetch_it, v_dec.reason, v_norm;
end
$fn$;

comment on function should_fetch(text, interval) is
  'The single call a downloader or a crawler makes BEFORE pulling anything. True '
  'only when we have never fetched it, the fetch failed and is worth retrying, '
  'or a claim went stale. Returns the reason too, so a person can see why. '
  'Read-only: it does not reserve the URL — claim_fetch() does.';

-- ---------------------------------------------------------------------------
-- claim_fetch — should_fetch, and take it
-- ---------------------------------------------------------------------------
--
-- "Nothing gets downloaded twice, ever" does not survive check-then-act. Two
-- workers call should_fetch() in the same second, both are told yes, and the
-- file comes down twice. This does both halves under one row lock: true means
-- the URL is now yours and marked pending, false means somebody else has it or
-- it is already done.
--
-- Keep the transaction that calls this short. It holds a lock on one row of
-- fetches until commit, and any other worker asking about the same URL waits.
--
-- SECURITY DEFINER: fetches has row level security on and no write policy, so
-- the only way in is through here. It writes nothing a caller could otherwise
-- forge — the URL is normalised by the trigger and the status is fixed.

create function claim_fetch(p_url text, p_max_age interval default null)
returns boolean
language plpgsql
volatile
security definer
set search_path = public, pg_temp
as $fn$
declare
  v_norm text := normalize_url(p_url);
  v_row  fetches;
  v_go   boolean;
  v_id   uuid;
begin
  if v_norm is null then
    return false;
  end if;

  -- The common case, and the cheap one: nobody has ever seen this URL. The
  -- unique index does the arbitration — exactly one concurrent inserter wins.
  insert into fetches (url, url_normalized, status)
  values (p_url, v_norm, 'pending')
  on conflict (url_normalized) do nothing
  returning id into v_id;

  if v_id is not null then
    return true;
  end if;

  -- Somebody has. Lock the row before deciding, so the decision and the claim
  -- are one act.
  select * into v_row from fetches x where x.url_normalized = v_norm for update;

  if not found then
    return false;             -- deleted between the two statements; ask again
  end if;

  select d.fetch_it into v_go from alex_fetch_decision(v_row, p_max_age) d;

  if not coalesce(v_go, false) then
    return false;
  end if;

  update fetches set status = 'pending' where id = v_row.id;
  return true;
end
$fn$;

comment on function claim_fetch(text, interval) is
  'should_fetch() and a reservation in one atomic step. True means the URL is '
  'yours and is now marked pending; false means somebody else has it or it is '
  'already done. Use this rather than should_fetch() wherever more than one '
  'downloader runs at a time.';

-- ---------------------------------------------------------------------------
-- record_holding — we have this, and it is here
-- ---------------------------------------------------------------------------
--
-- Idempotent by construction. Calling it twice with the same digest updates
-- last_seen_at and nothing else of consequence, which is what makes it safe to
-- call from a scanner that walks the same disk every night.
--
-- Nothing already known is ever overwritten with a null. The same bytes have the
-- same size, so a caller reporting a different one has hashed the wrong file and
-- the first value stands.
--
-- SECURITY DEFINER for the same reason as claim_fetch: these tables have row
-- level security on and no write policy, so this is the door. It re-checks the
-- caller's right to the page it is asked to link, the way internal_record_ask()
-- does in 003 — otherwise passing page ids in here would be a way to find out
-- which ones exist.

create function record_holding(
  p_sha256      text,
  p_host        text   default null,
  p_path        text   default null,
  p_size_bytes  bigint default null,
  p_media_type  text   default null,
  p_kind        text   default null,
  p_title       text   default null,
  p_page_id     uuid   default null,
  p_extra       jsonb  default null
)
returns uuid
language plpgsql
volatile
security definer
set search_path = public, pg_temp
as $fn$
declare
  v_hex   text := substring(lower(btrim(coalesce(p_sha256, ''))) from '\m[0-9a-f]{64}\M');
  v_kind  holding_kind;
  v_page  uuid := p_page_id;
  v_title text := nullif(btrim(coalesce(p_title, '')), '');
  v_id    uuid;
begin
  if v_hex is null then
    raise exception using errcode = 'invalid_parameter_value',
      message = format('%L does not contain a sha256 digest', p_sha256),
      hint    = 'Sixty-four hex characters. Get one with: sha256sum <file>';
  end if;

  if p_kind is null then
    v_kind := 'other';
  elsif p_kind in ('document', 'media', 'archive', 'dataset', 'other') then
    v_kind := p_kind::holding_kind;
  else
    raise exception using errcode = 'invalid_parameter_value',
      message = format('%L is not a holding kind', p_kind),
      hint    = 'document, media, archive, dataset or other.';
  end if;

  if v_page is not null
     and not (alex_is_operator() or alex_page_readable(v_page))
  then
    v_page := null;           -- quietly, so this cannot be used to probe for ids
  end if;

  insert into holdings (sha256, size_bytes, media_type, kind, title, page_id, extra)
  values (v_hex, p_size_bytes, p_media_type, v_kind, v_title, v_page,
          coalesce(p_extra, '{}'::jsonb))
  on conflict (sha256) do update
     set last_seen_at = now(),
         size_bytes   = coalesce(holdings.size_bytes, excluded.size_bytes),
         media_type   = coalesce(holdings.media_type, excluded.media_type),
         title        = coalesce(holdings.title,      excluded.title),
         page_id      = coalesce(holdings.page_id,    excluded.page_id),
         -- 'other' is the "nobody said" value, so a later caller that does know
         -- may fill it in. A kind somebody set on purpose is not second-guessed.
         kind         = case when holdings.kind = 'other' then excluded.kind
                             else holdings.kind end,
         extra        = holdings.extra || excluded.extra
  returning id into v_id;

  -- A place, if one was given. Conflicting on (host, path) and moving the row is
  -- how "the file at that path was replaced" is recorded.
  if coalesce(btrim(p_host), '') <> '' and coalesce(btrim(p_path), '') <> '' then
    insert into holding_locations (holding_id, host, path)
    values (v_id, btrim(p_host), btrim(p_path))
    on conflict (host, path) do update
       set holding_id      = excluded.holding_id,
           last_checked_at = now(),
           present         = true;
  end if;

  return v_id;
end
$fn$;

comment on function record_holding(text, text, text, bigint, text, text, text, uuid, jsonb) is
  'We have this file, and optionally it is at this host and path. Returns the '
  'holding id. Idempotent: safe to call from a scanner every night. Never '
  'overwrites something already known with a null.';

-- ---------------------------------------------------------------------------
-- record_missing — we looked, it is gone
-- ---------------------------------------------------------------------------
--
-- The only way present ever becomes false, and therefore the only thing that
-- makes the gone list worth having. A sweeper that walks a disk calls
-- record_holding() for what it finds and this for what it expected and did not.
-- The row is kept, not deleted: "we used to have this" is what stops the next
-- pass deciding it needs downloading again.

create function record_missing(p_host text, p_path text)
returns boolean
language plpgsql
volatile
security definer
set search_path = public, pg_temp
as $fn$
declare
  n integer;
begin
  update holding_locations
     set present = false,
         last_checked_at = now()
   where host = btrim(coalesce(p_host, ''))
     and path = btrim(coalesce(p_path, ''));

  get diagnostics n = row_count;
  return n > 0;
end
$fn$;

comment on function record_missing(text, text) is
  'We looked at this host and path and the file was not there. Marks the '
  'location not present and keeps the row — knowing a thing has gone is what '
  'stops it being downloaded again by accident. False means we had no such '
  'location recorded.';

-- ---------------------------------------------------------------------------
-- record_fetch — write the result back
-- ---------------------------------------------------------------------------
--
-- The other half of should_fetch/claim_fetch. One call closes the loop for a
-- downloader: here is the URL I pulled, here is the digest of what came down,
-- here is where I put it. When a digest is supplied it goes through
-- record_holding(), so the fetch and the holding land together and the next
-- caller asking either question gets the right answer.
--
-- attempts counts real tries, so only 'fetched' and 'failed' increment it.
-- Claiming a URL with 'pending' does not — a claim is not an attempt, and
-- counting it would burn the retry budget without anything having been tried.

create function record_fetch(
  p_url            text,
  p_status         text   default 'fetched',
  p_sha256         text   default null,
  p_host           text   default null,
  p_path           text   default null,
  p_size_bytes     bigint default null,
  p_media_type     text   default null,
  p_kind           text   default null,
  p_title          text   default null,
  p_page_id        uuid   default null,
  p_etag           text   default null,
  p_last_modified  text   default null,
  p_error          text   default null
)
returns uuid
language plpgsql
volatile
security definer
set search_path = public, pg_temp
as $fn$
declare
  v_norm    text := normalize_url(p_url);
  v_status  fetch_status;
  v_holding uuid;
  v_page    uuid := p_page_id;
  v_id      uuid;
begin
  if v_norm is null then
    raise exception using errcode = 'invalid_parameter_value',
      message = format('%L is not a URL', p_url),
      hint    = 'fetches is keyed on the normalised form; check it with '
                'select normalize_url(''...'').';
  end if;

  if p_status is null or p_status not in ('fetched', 'failed', 'skipped', 'pending') then
    raise exception using errcode = 'invalid_parameter_value',
      message = format('%L is not a fetch status', p_status),
      hint    = 'fetched, failed, skipped or pending.';
  end if;
  v_status := p_status::fetch_status;

  if p_sha256 is not null then
    v_holding := record_holding(
      p_sha256, p_host, p_path, p_size_bytes, p_media_type, p_kind,
      p_title, p_page_id);
  end if;

  if v_page is not null
     and not (alex_is_operator() or alex_page_readable(v_page))
  then
    v_page := null;
  end if;

  insert into fetches (
    url, url_normalized, status, holding_id, page_id,
    http_etag, http_last_modified, fetched_at, attempts, error
  ) values (
    p_url, v_norm, v_status, v_holding, v_page,
    p_etag, p_last_modified,
    case when v_status = 'fetched' then now() end,
    case when v_status in ('fetched', 'failed') then 1 else 0 end,
    case when v_status = 'fetched' then null else p_error end
  )
  on conflict (url_normalized) do update
     -- `url` is deliberately not updated. The first spelling seen is kept, so a
     -- person reading the row sees what was originally asked for; the key is
     -- url_normalized and it has not changed.
     set status             = excluded.status,
         holding_id         = coalesce(excluded.holding_id,         fetches.holding_id),
         page_id            = coalesce(excluded.page_id,            fetches.page_id),
         http_etag          = coalesce(excluded.http_etag,          fetches.http_etag),
         http_last_modified = coalesce(excluded.http_last_modified, fetches.http_last_modified),
         fetched_at         = case when excluded.status = 'fetched' then now()
                                   else fetches.fetched_at end,
         attempts           = fetches.attempts
                              + case when excluded.status in ('fetched', 'failed')
                                     then 1 else 0 end,
         error              = case when excluded.status = 'fetched' then null
                                   else excluded.error end
  returning id into v_id;

  return v_id;
end
$fn$;

comment on function record_fetch(text, text, text, text, text, bigint, text, text, text, uuid, text, text, text) is
  'Write back what a fetch did. Pass a sha256 and it registers the holding at '
  'the same time, so the next caller asking either "have we got this file" or '
  '"have we pulled this URL" gets the right answer. Returns the fetches id. '
  'Only fetched and failed count as attempts.';

-- ---------------------------------------------------------------------------
-- inventory — what we have, in a shape a person can read
-- ---------------------------------------------------------------------------
--
-- `select * from inventory` should be the answer to "what have we got", typed
-- by somebody who does not want to write a join. One row per place a thing
-- lives; a holding with no known location still appears, with nulls for where.
--
-- security_invoker is on, so the join to `pages` is filtered by the caller's own
-- row level security. Without it the view would run as its owner and quietly
-- hand out the space and slug of pages the caller may not read — a view is a
-- very easy place to lose the protection 002 spent a whole file building.

drop view if exists inventory;

create view inventory
  with (security_invoker = true)
as
select
  coalesce(h.title, regexp_replace(l.path, '^.*/', ''))  as what,
  h.kind::text                                            as kind,
  pg_size_pretty(h.size_bytes)                            as size,
  l.host                                                  as host,
  l.path                                                  as path,
  l.present                                               as present,
  (h.page_id is not null)                                 as read_into_a_page,
  case when p.id is null then null
       else p.space || '/' || p.slug end                  as page,
  h.media_type                                            as media_type,
  left(h.sha256, 12)                                      as short_hash,
  h.sha256                                                as sha256,
  h.size_bytes                                            as size_bytes,
  l.last_checked_at                                       as last_checked_at,
  h.first_seen_at                                         as first_seen_at,
  h.last_seen_at                                          as last_seen_at,
  h.id                                                    as holding_id
from holdings h
left join holding_locations l on l.holding_id = h.id
left join pages p on p.id = h.page_id;

comment on view inventory is
  'What we have, how big it is, where it lives, whether it is still there, and '
  'whether anything has read it into a page. One row per place. Runs as the '
  'caller (security_invoker), so a page in a space you cannot read shows as '
  'null rather than by name.';

-- ---------------------------------------------------------------------------
-- Row level security
-- ---------------------------------------------------------------------------
--
-- Every table here gets RLS on, no exceptions — the self-test checks for a table
-- without it and treats one as a defect.
--
-- READS ARE OPEN, to everyone, the same way the commons is. That is a deliberate
-- decision and worth stating plainly: holdings and fetches are OPERATIONAL
-- knowledge, not content. Their whole value is that any process, and any person,
-- can ask "do we have this" and get a straight answer without a token. Making
-- the register private would mean the download clients could not consult it,
-- which is the one thing it exists for.
--
-- WHAT THAT COSTS, eyes open: a filename, a path, a size and a URL are visible
-- to anyone who can reach the database, including an unauthenticated caller,
-- even when the thing itself is private. The bytes are not exposed and the page
-- made from it is still behind 002's policies — but the fact that
-- /srv/private/tax-2026.pdf exists on zeus is not a secret under these rules. If
-- that ever needs to change, the shape is: add a `space` column to holdings,
-- default 'commons', and make the read policy
-- `space = 'commons' or alex_can_read(space)`, mirroring pages. Do not solve it
-- by turning the reads off — that breaks the deduplication and quietly brings
-- the double downloads back.
--
-- WRITES GO THROUGH THE GUARD FUNCTIONS ONLY. There is no insert, update or
-- delete policy on any of these three tables, so the only writers are the
-- SECURITY DEFINER functions above and the operator. That keeps the invariants
-- in one place: the digest is validated, the URL is normalised, attempts are
-- counted honestly, and nothing can plant a holding with a made-up hash.
--
-- This depends on 002_rls.sql NOT using `force row level security`, which is
-- what leaves the table owner — and therefore the definer functions — exempt.
-- If that ever changes, either give the owning role BYPASSRLS or add owner-only
-- write policies for these three tables, or every record_* call silently writes
-- nothing.

alter table holdings          enable row level security;
alter table holding_locations enable row level security;
alter table fetches           enable row level security;

drop policy if exists holdings_read on holdings;
create policy holdings_read on holdings
  for select to public
  using (true);

drop policy if exists holding_locations_read on holding_locations;
create policy holding_locations_read on holding_locations
  for select to public
  using (true);

drop policy if exists fetches_read on fetches;
create policy fetches_read on fetches
  for select to public
  using (true);

-- ---------------------------------------------------------------------------
-- Privileges
-- ---------------------------------------------------------------------------
--
-- RLS narrows what a role can reach; it does not grant anything. These are the
-- SQL-level privileges, and they are the outer bound: SELECT and nothing else on
-- all three tables, for every client role. Every write is a function call.
--
-- Wrapped in existence checks throughout, because on the Pi none of PostgREST's
-- roles exist yet and this file has to apply cleanly anyway.

do $$
declare
  client_role text;
begin
  foreach client_role in array array['anon', 'authenticated'] loop
    if not exists (select 1 from pg_roles where rolname = client_role) then
      continue;
    end if;

    execute format(
      'revoke all on table public.holdings, public.holding_locations,
                            public.fetches, public.inventory
       from %I', client_role);

    execute format('grant select on public.holdings          to %I', client_role);
    execute format('grant select on public.holding_locations to %I', client_role);
    execute format('grant select on public.fetches           to %I', client_role);
    execute format('grant select on public.inventory         to %I', client_role);
  end loop;
end;
$$;

-- The definer functions are the write path, so PUBLIC loses them everywhere,
-- Supabase roles or not. They are handed back to authenticated below. anon never
-- gets them: an unauthenticated caller must not be able to grow these tables or
-- reserve URLs nobody will ever release.
revoke all on function record_holding(text, text, text, bigint, text, text, text, uuid, jsonb) from public;
revoke all on function record_fetch(text, text, text, text, text, bigint, text, text, text, uuid, text, text, text) from public;
revoke all on function record_missing(text, text) from public;
revoke all on function claim_fetch(text, interval) from public;

-- Not an interface. It exists to be fired by the trigger.
revoke all on function alex_normalize_fetches_row() from public;

do $do$
declare
  r text;
begin
  -- The read side: anyone who can reach the database at all. These are the
  -- questions a person or an agent asks, and none of them writes a row.
  foreach r in array array['anon', 'authenticated', 'service_role'] loop
    if not exists (select 1 from pg_roles where rolname = r) then
      continue;
    end if;
    execute format('grant execute on function public.normalize_url(text) to %I', r);
    execute format('grant execute on function public.have_we_got(text) to %I', r);
    execute format('grant execute on function public.have_we_fetched(text) to %I', r);
    execute format('grant execute on function public.should_fetch(text, interval) to %I', r);
    execute format('grant execute on function public.alex_fetch_decision(public.fetches, interval) to %I', r);
  end loop;

  -- The write side: identified callers only.
  foreach r in array array['authenticated', 'service_role'] loop
    if not exists (select 1 from pg_roles where rolname = r) then
      continue;
    end if;
    execute format('grant execute on function public.record_holding(text, text, text, bigint, text, text, text, uuid, jsonb) to %I', r);
    execute format('grant execute on function public.record_fetch(text, text, text, text, text, bigint, text, text, text, uuid, text, text, text) to %I', r);
    execute format('grant execute on function public.record_missing(text, text) to %I', r);
    execute format('grant execute on function public.claim_fetch(text, interval) to %I', r);
  end loop;
end
$do$;

commit;

-- ---------------------------------------------------------------------------
-- Check it landed
-- ---------------------------------------------------------------------------
--
-- These are for a person, at a psql prompt, with no model anywhere near them.
--
--   psql -h 127.0.0.1 -p 5433 -U postgres -d alex
--
-- Do we already have this file? Paste sha256sum output straight in, filename
-- and all — the function pulls the digest out of whatever you give it:
--
--   select * from have_we_got('sha256sum output goes here');
--
-- From a shell, in one line:
--
--   psql -h 127.0.0.1 -p 5433 -U postgres -d alex \
--     -c "select * from have_we_got('$(sha256sum /srv/media/film.mkv)')"
--
-- No rows means we do not have it. Rows means we do, and they say where.
--
-- Have we already pulled this URL?
--
--   select * from have_we_fetched('https://example.com/thing.iso');
--
-- Should I pull it? This is the one a downloader asks first, and the reason
-- column says why in words:
--
--   select * from should_fetch('https://example.com/thing.iso');
--   --  fetch_it | reason            | url_normalized
--   --  t        | never fetched     | https://example.com/thing.iso
--
-- What have we got?
--
--   select what, kind, size, host, path, present from inventory
--    order by size_bytes desc nulls last limit 20;
--
--   select * from inventory where host = 'plabs-pi';
--   select what, host, path, last_checked_at from inventory where present = false;
--   select what, page from inventory where read_into_a_page;
--
-- Anything downloaded twice? This must always return no rows. It is the whole
-- promise of the file, written as a query:
--
--   select sha256, count(*) from holdings group by sha256 having count(*) > 1;
--   select url_normalized, count(*) from fetches group by url_normalized having count(*) > 1;
--
-- The one hole those two do not cover: http and https are deliberately not
-- folded together (see WHAT IS NOT DONE, above), so the same file pulled over
-- both schemes is two rows and two downloads. This is the query that finds it.
-- Empty is the healthy answer; if it stops being empty, fold the two schemes in
-- normalize_url() and in the Python client together.
--
--   select regexp_replace(url_normalized, '^https?:', '') as same_but_for_scheme,
--          array_agg(url_normalized order by url_normalized)
--     from fetches
--    where url_normalized ~ '^https?:'
--    group by 1 having count(*) > 1;
--
-- The same thing one level down, and the more useful one: two URLs that both
-- produced the identical bytes. That is a download we paid for twice.
--
--   select h.sha256, count(*) as pulled_from, array_agg(f.url order by f.url)
--     from fetches f join holdings h on h.id = f.holding_id
--    group by h.sha256 having count(*) > 1;
--
-- What is stuck?
--
--   select url, attempts, error, updated_at from fetches
--    where status = 'failed' order by updated_at;
--
--   select url, updated_at from fetches
--    where status = 'pending' and updated_at < now() - interval '6 hours';
--
-- Those stale claims release themselves after six hours. To release one now,
-- change the STATUS — do not try to backdate updated_at, because the
-- fetches_touch_updated_at trigger stamps it to now() on every update and will
-- quietly undo you:
--
--   update fetches set status = 'failed', attempts = 0, error = 'claim released by hand'
--    where url_normalized = normalize_url('https://example.com/thing.iso');
--
-- The normalisation rule agrees with itself:
--
--   select normalize_url('HTTPS://WWW.Example.COM:443/Docs/');          -- https://example.com/Docs
--   select normalize_url('example.com/a/');                             -- https://example.com/a
--   select normalize_url('https://x.dev/a?b=2&a=1&utm_source=news');    -- https://x.dev/a?a=1&b=2
--   select normalize_url('https://x.dev/p#section-2');                  -- https://x.dev/p
--   select normalize_url('https://x.dev/#/library/holdings');           -- https://x.dev/#/library/holdings
--
-- Every one of those must match what library/client/alex_client.py returns for
-- the same input. This is the thing that rots silently: when the two drift, the
-- client asks "have we got this" about a URL nobody else will ever spell that
-- way, is told no, and downloads it again.
--
-- A round trip, start to finish:
--
--   select claim_fetch('https://example.com/thing.iso');      -- t, it is yours
--   select claim_fetch('https://example.com/thing.iso');      -- f, you already have it
--   select record_fetch(
--     p_url    => 'https://example.com/thing.iso',
--     p_status => 'fetched',
--     p_sha256 => 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
--     p_host   => 'plabs-pi',
--     p_path   => '/srv/downloads/thing.iso',
--     p_size_bytes => 4294967296,
--     p_kind   => 'archive');
--   select * from should_fetch('https://example.com/thing.iso');  -- f, already fetched
--   select * from have_we_got('e3b0c442...');                     -- one row, plabs-pi
--
-- Clean that up with:
--
--   delete from fetches  where url_normalized = normalize_url('https://example.com/thing.iso');
--   delete from holdings where sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
--
-- Re-pulling something on purpose. There is no force flag, on purpose — the
-- honest way is to say so in the row:
--
--   update fetches set status = 'pending', attempts = 0
--    where url_normalized = normalize_url('https://example.com/thing.iso');
--
-- Or, for a re-verify sweep, ask for freshness instead:
--
--   select * from should_fetch('https://example.com/thing.iso', interval '30 days');
--
-- ---------------------------------------------------------------------------
-- One-time backfill from uploads
--
-- Everything that came in through the scan bucket already has a hash. If those
-- are sha256 — check before trusting it — they belong in holdings too:
--
--   select count(*) from uploads where hash !~ '^[0-9a-f]{64}$';   -- want 0
--
--   select record_holding(
--            u.hash,
--            'plabs-pi',
--            'buckets/' || u.bucket || '/' || u.filename,
--            u.bytes,
--            u.content_type,
--            null,
--            u.filename,
--            u.page_id)
--     from uploads u
--    where u.hash ~ '^[0-9a-f]{64}$';
--
-- ---------------------------------------------------------------------------
-- Cost on the Pi
--
-- All three questions are single index lookups and stay that way as the tables
-- grow: unique btree on holdings.sha256, unique btree on fetches.url_normalized,
-- unique btree on (host, path). None of them scans.
--
-- The `inventory` view is a three-way join with no filter, so `select * from
-- inventory` with no WHERE reads everything — fine at thousands of rows, not at
-- millions. Filter by host or by present when it gets big.
--
-- What to watch:
--
--   * claim_fetch() holds a row lock until the calling transaction commits. A
--     downloader that opens a transaction, claims, downloads for an hour and
--     then commits blocks every other worker asking about that URL for an hour.
--     Claim, commit, download, then call record_fetch() separately.
--   * normalize_url() is plpgsql, so it is not inlined. It runs once per call in
--     the guard functions, which is nothing; putting it in a WHERE clause over a
--     large table would not be.
--   * holdings has no index on `extra`. Add a jsonb_path_ops GIN one the day
--     anything actually queries it, the way pages_extra_gin does in 001.
-- ---------------------------------------------------------------------------
