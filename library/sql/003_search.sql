-- Alex — 003_search.sql
-- Freshness and hybrid search. The read half of the library.
--
-- Apply order: 001_schema.sql, 002_rls.sql, 003_search.sql, 004_seed.sql.
-- Safe to re-run: every function is dropped and recreated.
--
-- What is here:
--   shelf_life(page_type)        how long a page of that type stays true
--   is_stale(pages)              has this page passed its date
--   normalize_question(text)     the one normalisation rule (see below)
--   current_principal()          who is asking, for the asks log
--   search_pages(...)            full-text + vector, fused, stale excluded
--   ask(q)                       the cached-answer loop, as far as SQL goes
--   record_phrasing(page, text)  teach a page a new wording
--   alex_write_page(...)         a page and its sources in ONE transaction
--
-- What is NOT here, on purpose:
--   * Permissions. Row level security in 002_rls.sql does that. Every function
--     below is SECURITY INVOKER so the caller's own policies apply, apart from
--     the two `internal_` helpers, which say why in their own comments and
--     which check the caller's read right themselves before touching anything.
--   * Research. ask() never calls a model, never fetches a URL. It returns what
--     the library already holds plus a marker saying how good that is. Deciding
--     to go and research is the Alex service's job.
--
-- WHY alex_write_page() EXISTS. 002_rls.sql enforces "an Answer must cite at
-- least one source" with a deferred constraint trigger, checked at COMMIT.
-- PostgREST gives every HTTP request its own transaction, so a client that
-- POSTs the page and then POSTs the sources commits the page alone and the
-- trigger fires with no sources in sight — an Answer becomes impossible to
-- create over the REST API at all. A function body is one transaction, so
-- alex_write_page() is how a client writes an Answer. Do not remove it and do
-- not weaken the trigger to work around it.
--
-- pgvector's `<=>` operator is written as OPERATOR(extensions.<=>) throughout,
-- so nothing here depends on the calling role having `extensions` in its
-- search_path. Supabase's roles do; a cron job running as postgres may not.
--
-- ===========================================================================
-- THE NORMALISATION RULE
-- ===========================================================================
--
-- Every question is reduced to a normal form before it is stored or matched.
-- `questions.normalized` and `asks.normalized` hold this form. Matching is a
-- plain string equality on it, which is what makes a repeated question cost one
-- index lookup and zero tokens.
--
-- The client MUST use the identical rule, or a question that has been asked
-- before will look new and trigger research for nothing.
--
--   1. lowercase                     Postgres lower(), Unicode aware
--   2. every run of characters that is not a letter or a digit becomes one
--      space                         [^[:alnum:]]+  ->  ' '
--   3. trim leading and trailing space
--
-- That is all. No stemming, no stopword removal, no accent folding, no
-- reordering. Anything cleverer has to be reimplemented byte-for-byte in every
-- client, and the moment the two drift the cache silently stops hitting.
-- Fuzzy matching is search_pages()'s job, not this function's.
--
-- Python equivalent, for library/client/alex_client.py:
--
--     import re, unicodedata
--     _KEEP = ("Lu","Ll","Lt","Lm","Lo","Nd")     # POSIX alpha + digit
--     def normalize_question(q: str) -> str:
--         out, gap = [], True
--         for ch in q.lower():
--             if unicodedata.category(ch) in _KEEP:
--                 out.append(ch); gap = False
--             elif not gap:
--                 out.append(" "); gap = True
--         return "".join(out).strip()
--
-- Note that underscore is punctuation here: [:alnum:] excludes it and Python's
-- \w includes it, which is why the client does not use \w.
--
-- The client deliberately does NOT use str.isalnum(). That also accepts the
-- Unicode "other number" and "letter number" categories — '½', '②', 'Ⅷ' —
-- which glibc's [:alnum:] does not, so the two would disagree on those
-- characters and the cache would silently stop hitting for any question
-- containing one. Letters and decimal digits only, on both sides.
--
-- Residual difference, worth knowing about: Postgres resolves [:alnum:]
-- through the database's LC_CTYPE. On a UTF-8 locale it is Unicode aware and
-- matches the rule above; on a database created with LC_CTYPE=C it is ASCII
-- only, and every accented letter becomes a space. Check with the query in
-- library/sql/README.md before trusting the cache with non-English text.
--
-- Belt and braces: 003 also puts a BEFORE trigger on `questions` and `asks`
-- that recomputes `normalized` from the raw text using the function below. A
-- client can therefore never *store* a divergent normal form, only fail to
-- look one up — and the README check catches that.
--
-- Known wart, accepted: "jetpack-6.2" normalises to "jetpack 6 2". Version
-- numbers get split. Both sides of every comparison apply the same rule, so
-- exact matching still works; it only means the normal form is uglier to read.
--
-- Worked examples (these are the values in 004_seed.sql):
--   'how do I flash JetPack on the Jetson?'  -> 'how do i flash jetpack on the jetson'
--   'Jetson Orin Nano SD image'              -> 'jetson orin nano sd image'
--   '  What JetPack version, for the Orin Nano?? ' -> 'what jetpack version for the orin nano'
-- ===========================================================================

begin;

set search_path = public, extensions;

-- Re-runnable: drop by exact signature first. `create or replace` cannot change
-- a function's return columns, and these will be tuned.
--
-- No CASCADE, on purpose. If 002_rls.sql ever writes a policy that calls
-- is_stale() or normalize_question(), re-applying this file will fail loudly
-- instead of quietly dropping that policy and opening the space up.
--
-- Signatures that existed in earlier drafts are listed too, so applying this
-- file over an older database does not leave a stale overload behind that
-- PostgREST would then have to choose between.
drop trigger if exists questions_normalize on questions;
drop trigger if exists asks_normalize      on asks;

drop function if exists alex_write_page(text, text, text, text, text, text, text[], jsonb, jsonb, text[], date, integer, text);
drop function if exists ask(text);
drop function if exists record_phrasing(uuid, text);
drop function if exists search_pages(text, vector, text[], boolean);
drop function if exists search_pages(text, vector, text[], boolean, text[], text[], integer);
drop function if exists internal_record_ask(uuid, text, text, text);
drop function if exists internal_record_ask(uuid, text, text);
drop function if exists internal_append_phrasing(uuid, text, text);
drop function if exists alex_normalize_questions_row();
drop function if exists alex_normalize_asks_row();
drop function if exists is_stale(pages);
drop function if exists shelf_life(text);
drop function if exists normalize_question(text);
drop function if exists current_principal();

-- ---------------------------------------------------------------------------
-- normalize_question
-- ---------------------------------------------------------------------------

create function normalize_question(q text)
returns text
language sql
immutable
parallel safe
as $fn$
  select btrim(regexp_replace(lower(coalesce(q, '')), '[^[:alnum:]]+', ' ', 'g'))
$fn$;

comment on function normalize_question(text) is
  'The one normalisation rule: lowercase, every run of non-alphanumeric becomes '
  'a single space, trim. Clients must implement this identically — see the '
  'header of 003_search.sql for the Python version. Immutable, so it can be '
  'used in an index if exact-phrasing lookup ever needs one.';

-- ---------------------------------------------------------------------------
-- shelf_life
-- ---------------------------------------------------------------------------
--
-- DECISIONS.md gives shelf life by kind of content, not by page type. The
-- mapping onto the six page types:
--
--   kind (DECISIONS)                                shelf life   page types
--   ---------------------------------------------   ----------   --------------
--   versions, prices, model names, vendor facts     30 days      Answer
--   how-to and install steps                        6 months     Reference
--   people, roles, decisions, project state         1 year       Person,
--                                                                Decision,
--                                                                Project
--   concepts, definitions, maths                    never        Note
--
-- Two judgement calls in there, both deliberate:
--
--   Answer gets the strictest clock, 30 days. An Answer is whatever got looked
--   up — it may be a version number or it may be an install procedure, and the
--   type alone cannot tell you which. Serving an expired fact is worse than
--   rechecking a how-to too often, so the default is the short one. A how-to
--   Answer overrides it by setting `stale_after` explicitly, which always wins:
--   the seeded JetPack page does exactly that with a six month date.
--
--   Reference gets 6 months. A Reference is a captured document — a crawled
--   page, a converted PDF, a spec. The volatile claim is in the Answer that
--   cites it, and that Answer carries the 30 day clock. Expiring the raw
--   material on the same schedule would empty the library of its source
--   material every month with nothing to refill it.
--
--   Note is a person's own thinking, not a claim about the world, so it never
--   expires. Null means never.
--
-- To change any of this, edit the case below. Nothing else in this file
-- hardcodes a duration.

create function shelf_life(page_type text)
returns interval
language sql
immutable
parallel safe
as $fn$
  select case page_type
           when 'Answer'    then interval '30 days'
           when 'Reference' then interval '6 months'
           when 'Person'    then interval '1 year'
           when 'Decision'  then interval '1 year'
           when 'Project'   then interval '1 year'
           when 'Note'      then null
           else interval '30 days'   -- unknown type: assume the worst
         end
$fn$;

comment on function shelf_life(text) is
  'How long a page of this type stays true without being re-verified. Null '
  'means never expires. Takes text, not the page_type enum, so callers pass '
  'p.type::text; an unknown value gets the strictest shelf life rather than '
  'being treated as permanent.';

-- ---------------------------------------------------------------------------
-- is_stale
-- ---------------------------------------------------------------------------
--
-- An explicit `stale_after` always wins — it is the per-page override. With no
-- explicit date, the clock runs from the last time someone confirmed the page,
-- falling back to when it was generated and then to when the row was created.
-- That fallback matters: an AI-written draft has no verified_at, and without it
-- such a page would never expire, which is precisely backwards.
--
-- Deliberately `language sql` with no SET clause, so Postgres inlines it into
-- whatever query calls it. That is what keeps `where not is_stale(p)` from
-- pulling every page's body and tsvector off disk. Do not rewrite it in
-- plpgsql and do not add `set search_path` to it.

create function is_stale(p pages)
returns boolean
language sql
stable
parallel safe
as $fn$
  select case
    when p.stale_after is not null
      then current_date >= p.stale_after
    when shelf_life(p.type::text) is null
      then false
    else
      coalesce(p.verified_at, p.generated_at, p.created_at)
        + shelf_life(p.type::text) < now()
  end
$fn$;

comment on function is_stale(pages) is
  'True when a page has passed its date: stale_after reached, or last '
  'verification plus the shelf life for its type is in the past. Null shelf '
  'life (Note) is never stale. Takes the whole row, so it can be called as '
  'is_stale(p) or p.is_stale in any query over pages.';

-- ---------------------------------------------------------------------------
-- current_principal
-- ---------------------------------------------------------------------------
--
-- Who is asking, for the asks log.
--
-- THIS MUST AGREE WITH 002_rls.sql, EXACTLY. `asks.asked_by` is compared
-- against `current_space()` by the asks policies, so if this function returns
-- anything else — an email address, a `sub` uuid, a database role name — every
-- row it writes is a row its own author can never read back, and the miss list
-- looks permanently empty to the person who filled it.
--
-- An earlier draft of this file did exactly that: it read `principal`, `email`
-- and `sub` from the token and fell back to `current_user`, none of which is a
-- space id. It is a one-liner over 002's identity function now, and it is a
-- one-liner on purpose — there is nothing here to drift.
--
-- `alex.principal` stays as the psql and cron escape hatch: set it and a
-- script can log asks under a real space id.
--
--   set local alex.principal = 'people/pirateben';
--
-- Null is a legal answer. It means the operator, and `asks.asked_by` is
-- nullable for exactly that case.

create function current_principal()
returns text
language sql
stable
set search_path = ''
as $fn$
  select coalesce(
    public.current_space(),
    nullif(current_setting('alex.principal', true), '')
  )
$fn$;

comment on function current_principal() is
  'The caller as a space id — the same string current_space() returns and the '
  'same string the asks policies compare against. Falls back to the '
  'alex.principal setting for psql and cron. Null means the operator.';

-- ---------------------------------------------------------------------------
-- Internal write helpers
-- ---------------------------------------------------------------------------
--
-- Both are SECURITY DEFINER, and both are deliberately tiny.
--
-- The reason: a caller with read access to a space has no write access to it.
-- Logging an ask and bumping usage_count are bookkeeping the library does to
-- itself, not something the reader is asking to write. Under plain RLS the
-- UPDATE would silently match zero rows and every counter would stay at zero.
--
-- These two functions are the only place in Alex where RLS is bypassed, so
-- each one re-checks the caller's read right itself, against the same
-- `alex_page_readable()` the policies use. That check is not decoration.
-- Without it any authenticated caller could call
-- internal_append_phrasing() directly and staple the wording "how do I flash
-- jetpack" onto a page of their choosing — and since the exact-phrasing lookup
-- is the first and cheapest step of ask(), they would be redirecting
-- *everyone else's* answer to that question, in a space they cannot even read.
-- An earlier draft left this open and called it a noisy log; it was cache
-- poisoning.
--
-- What is still accepted, eyes open: a caller who can read a page can inflate
-- its usage_count and attach phrasings to it. Both are things they could
-- achieve anyway by asking the same question repeatedly. usage_count is a
-- re-verification priority hint, not a ledger.
--
-- asked_by is NOT a parameter. It is taken from current_principal(), so the
-- name in the log is the identity the policies filter on and a caller cannot
-- log an ask under somebody else's name.
--
-- Depends on 002_rls.sql NOT using `force row level security` on pages, asks or
-- questions. Force makes policies apply to the table owner too, which is who
-- these run as, and then usage_count silently stops moving again. If 002 does
-- force it, give the owning role BYPASSRLS or add owner-only policies for these
-- three writes.

create function internal_record_ask(
  p_page_id     uuid,
  p_question    text,
  p_normalized  text
)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare
  v_page_id uuid := p_page_id;
begin
  -- A page id the caller cannot read is not a hit; it is a probe, or a bug.
  -- Log it as a miss rather than refusing, so the ask still reaches the miss
  -- list and nothing about the page's existence is confirmed either way.
  if v_page_id is not null
     and not (public.alex_is_operator() or public.alex_page_readable(v_page_id))
  then
    v_page_id := null;
  end if;

  insert into asks (question, normalized, asked_by, page_id)
  values (p_question, normalize_question(p_question), current_principal(), v_page_id);

  -- A hit, fresh or stale, counts. usage_count drives re-verification order,
  -- and a stale page that keeps getting asked is exactly the one to recheck
  -- first.
  if v_page_id is not null then
    update pages set usage_count = usage_count + 1 where id = v_page_id;
  end if;
end
$fn$;

comment on function internal_record_ask(uuid, text, text) is
  'Internal. Writes one asks row and increments usage_count on a hit. Security '
  'definer because reading a page does not imply the right to write to it; it '
  'checks the caller can read the page before recording it as the answer. '
  'asked_by comes from current_principal(), never from the caller. The '
  'p_normalized argument is accepted for interface stability and ignored — the '
  'stored value is always computed by normalize_question().';

create function internal_append_phrasing(
  p_page_id     uuid,
  p_text        text,
  p_normalized  text
)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare
  n integer;
begin
  if p_page_id is null or normalize_question(p_text) = '' then
    return false;
  end if;

  -- Reading the page is the price of teaching it a wording. Anything less and
  -- this becomes a way to hijack the exact-phrasing route for other callers.
  if not (public.alex_is_operator() or public.alex_page_readable(p_page_id)) then
    return false;
  end if;

  insert into questions (page_id, text, normalized)
  values (p_page_id, p_text, normalize_question(p_text))
  on conflict (page_id, normalized) do nothing;

  get diagnostics n = row_count;
  return n > 0;
end
$fn$;

comment on function internal_append_phrasing(uuid, text, text) is
  'Internal. Adds one phrasing to a page the caller can read, ignoring '
  'duplicates. Returns true only when a new row was written, and false — never '
  'an error — for a page the caller cannot see, so it cannot be used to probe '
  'for page ids. The p_normalized argument is accepted for interface stability '
  'and ignored; the stored value is always computed by normalize_question().';

-- ---------------------------------------------------------------------------
-- search_pages
-- ---------------------------------------------------------------------------
--
--   q              the question or keywords. Parsed with websearch_to_tsquery,
--                  so "quoted phrases" and -negation from a user work.
--   q_embedding    768-dim nomic-embed-text vector of q, or null. Null means
--                  full-text only, which is the entire behaviour until the
--                  Jetson is flashed and chunks have embeddings.
--   want_types     restrict to these page types, or null for all.
--   include_stale  see below. Default false.
--   want_spaces    restrict to these spaces, or null for everything the caller
--                  may read. A filter, never a widening — RLS still decides.
--   want_statuses  restrict to these statuses, or null for the default, which
--                  is stable and draft. Deprecated pages need include_stale.
--   max_rows       how many results to return. Capped at 100.
--
-- The last three exist because the client asks for them. library/client
-- passes spaces, statuses and a limit on every search; before they were
-- parameters here the client could not use this function at all and silently
-- fell back to plain full-text over `pages`.
--
-- STALE PAGES ARE DROPPED, NOT DOWN-RANKED. An expired fact must not reach a
-- model at all — a down-ranked wrong answer is still a wrong answer once it is
-- in the context window. include_stale => true is the librarian's escape hatch:
-- it is how the re-verify job finds the pages that need rechecking, and how a
-- person looks at what expired. Nothing on the serving path should pass it.
-- Deprecated pages ride the same switch, for the same reason: "no longer true"
-- is the same hazard as "expired".
--
-- SECURITY INVOKER (the default, stated explicitly). Row level security from
-- 002_rls.sql runs as the caller, so a caller can never learn that a page
-- exists in a space they cannot read. The vector arm reads `chunks`, but every
-- candidate is joined back to `pages` before anything is returned, so page-level
-- RLS is the gate regardless of what policies chunks carries.
--
-- HOW THE TWO SCORES ARE FUSED
--
-- The two arms produce numbers that are not comparable. ts_rank_cd is unbounded
-- and its scale depends on the query — a two word query and a ten word query
-- return ranks an order of magnitude apart. Cosine similarity is bounded but
-- compressed: nomic-embed-text gives unrelated text roughly 0.4 to 0.5, so the
-- interesting range is narrow and its bottom is not zero.
--
-- So each arm is divided by the best value it produced for this query, giving
-- "how good is this compared to the best thing this arm found", and the two are
-- combined with fixed weights. A page found by only one arm scores zero on the
-- other and is penalised accordingly — which is intended, since agreement
-- between keyword and meaning is the strongest signal either one gives.
--
-- Weights: vector slightly ahead of full-text, because the common failure is
-- "same question, different words" and that is the half full-text cannot do.
-- The opposite failure — version numbers, error codes, hostnames, paths, where
-- embeddings are useless — is covered by full-text still carrying real weight
-- and by the exact-phrasing lookup in ask(), which runs before search at all.
--
-- With no embedding, the vector arm is empty and every page scores zero on it,
-- so the result is ordered by full-text alone. The ordering is right but the
-- numbers are small — the best possible score becomes w_text, 0.40. `score` is
-- only ever meaningful against the other rows of the same call. Do not build a
-- quality threshold on it.
--
-- Tune the three numbers in the `k` CTE. Nothing else depends on them.

create function search_pages(
  q              text,
  q_embedding    vector(768) default null,
  want_types     text[]      default null,
  include_stale  boolean     default false,
  want_spaces    text[]      default null,
  want_statuses  text[]      default null,
  max_rows       integer     default 20
)
returns table (
  id            uuid,
  space         text,
  slug          text,
  type          text,
  title         text,
  description   text,
  status        text,
  tags          text[],
  snippet       text,
  verified_at   timestamptz,
  stale_after   date,
  stale         boolean,
  usage_count   integer,
  text_score    double precision,
  vector_score  double precision,
  score         double precision
)
language sql
stable
parallel safe
security invoker
as $fn$
  with k as (
    -- The tuning knobs. These three numbers are the whole of it.
    --
    -- min_vector_similarity is a floor for the vector arm. nomic-embed-text
    -- scores unrelated text around 0.4 to 0.5, so without a floor a query with
    -- no real neighbours still produces a "best" chunk, which then normalises
    -- to 1.0 and looks excellent. 0.50 is a first guess; raise it once there
    -- are real numbers to look at.
    select
      0.40::double precision as w_text,     -- weight on full-text rank
      0.60::double precision as w_vector,   -- weight on best-chunk similarity
      0.50::double precision as min_vector_similarity
  ),

  -- Blank input yields a null query rather than a tsquery, so the vector arm
  -- can still run on its own and the snippet falls back to the description.
  -- Stopword-only input ("what is the") is different: websearch_to_tsquery
  -- returns an *empty* tsquery, which matches nothing and highlights nothing.
  -- That is the right answer for the full-text arm and harmless for the rest.
  tsq as (
    select case
             when q is null or btrim(q) = '' then null
             else websearch_to_tsquery('english', q)
           end as query
  ),

  -- Full-text arm. LIMIT is a literal on purpose: the candidate cap is a plan
  -- shape, not a tuning knob, and 200 is already far more than the fuse needs.
  --
  -- Every eligibility filter is repeated here rather than left to `scored`
  -- below, and that is a correctness fix, not a tidy-up. With the filters only
  -- downstream, the cap kept the 200 best-ranked matches and *then* threw the
  -- stale ones away — so a question whose top 200 keyword matches happened to
  -- be expired returned nothing at all, while a perfectly good fresh page sat
  -- at rank 201.
  text_hits as (
    select p.id as page_id,
           ts_rank_cd(p.search, t.query)::double precision as raw
    from pages p
    cross join tsq t
    where t.query is not null
      and p.search @@ t.query
      and (want_types    is null or p.type::text   = any (want_types))
      and (want_spaces   is null or p.space        = any (want_spaces))
      and (want_statuses is null or p.status::text = any (want_statuses))
      and (include_stale or (not public.is_stale(p) and p.status <> 'deprecated'))
    order by raw desc
    limit 200
  ),

  -- Vector arm, best chunk per page. `1 - distance` because <=> is cosine
  -- distance; the greatest() clamps the theoretical negative tail to zero.
  --
  -- The operator is schema-qualified so this works whatever the calling role's
  -- search_path is. OPERATOR(extensions.<=>) is ugly and it is also the only
  -- form that cannot break when a cron job runs as a role Supabase did not set
  -- up. The cosine ops in the HNSW index sketched in 001_schema.sql match it.
  --
  -- No eligibility filters here: they all live on `pages`, and joining chunks
  -- back to pages before the aggregate would cost more than the cap saves.
  vec_hits as (
    select c.page_id,
           greatest(
             0.0,
             1.0 - min(c.embedding OPERATOR(extensions.<=>) q_embedding)
           )::double precision as sim
    from chunks c
    where q_embedding is not null
      and c.embedding is not null
    group by c.page_id
    having 1.0 - min(c.embedding OPERATOR(extensions.<=>) q_embedding)
             >= (select k.min_vector_similarity from k)
    order by sim desc
    limit 200
  ),

  cand as (
    select th.page_id from text_hits th
    union
    select vh.page_id from vec_hits vh
  ),

  -- Only the small columns. Body and tsvector stay on disk until the final
  -- twenty rows are known — on a Pi that is the difference between detoasting
  -- twenty pages and detoasting two hundred.
  scored as (
    select p.id, p.space, p.slug, p.type, p.title, p.description, p.status,
           p.tags, p.verified_at, p.stale_after, p.usage_count,
           public.is_stale(p) as stale,
           coalesce(th.raw, 0.0) as t_raw,
           coalesce(vh.sim, 0.0) as v_sim
    from cand
    join pages p on p.id = cand.page_id
    left join text_hits th on th.page_id = p.id
    left join vec_hits  vh on vh.page_id = p.id
    where (want_types    is null or p.type::text   = any (want_types))
      and (want_spaces   is null or p.space        = any (want_spaces))
      and (want_statuses is null or p.status::text = any (want_statuses))
      and (
        include_stale
        or (not public.is_stale(p) and p.status <> 'deprecated')
      )
  ),

  fused as (
    select s.*,
           case when max(s.t_raw) over () > 0
                then s.t_raw / max(s.t_raw) over () else 0.0 end as t_norm,
           case when max(s.v_sim) over () > 0
                then s.v_sim / max(s.v_sim) over () else 0.0 end as v_norm
    from scored s
  ),

  ranked as (
    select f.*,
           k.w_text * f.t_norm + k.w_vector * f.v_norm as final_score
    from fused f
    cross join k
    order by final_score desc,
             f.usage_count desc,
             f.verified_at desc nulls last
    limit least(greatest(coalesce(max_rows, 20), 1), 100)
  )

  select
    r.id,
    r.space,
    r.slug,
    r.type::text,
    r.title,
    r.description,
    r.status::text,
    r.tags,
    case
      when t.query is null then left(coalesce(r.description, pp.body), 240)
      else ts_headline(
             'english',
             left(pp.body, 4000),
             t.query,
             'StartSel="**", StopSel="**", MaxFragments=2, MinWords=8, MaxWords=24, ShortWord=3'
           )
    end as snippet,
    r.verified_at,
    r.stale_after,
    r.stale,
    r.usage_count,
    r.t_norm,
    r.v_norm,
    r.final_score
  from ranked r
  join pages pp on pp.id = r.id
  cross join tsq t
  order by r.final_score desc, r.usage_count desc
$fn$;

comment on function search_pages(text, vector, text[], boolean, text[], text[], integer) is
  'Hybrid search: Postgres full-text over pages.search fused with cosine '
  'distance over each page''s best chunk. Stale and deprecated pages are '
  'excluded, not down-ranked — expired content must never reach a model. '
  'include_stale => true is the librarian''s escape hatch. Security invoker, so '
  'RLS filters results to what the caller may read.';

-- ---------------------------------------------------------------------------
-- ask
-- ---------------------------------------------------------------------------
--
-- The loop from DECISIONS.md, as far as SQL can take it:
--
--   1. normalise
--   2. exact phrasing hit in questions.normalized  -> that page
--   3. otherwise hybrid search, fresh pages only   -> best page
--   4. otherwise hybrid search including stale     -> best page, marked stale
--   5. log the ask; on a hit, usage_count += 1
--
-- Step 4 is what feeds the re-verify branch of the loop. Without it a page
-- whose date has passed is invisible and every stale page looks like a miss,
-- so the cheap "recheck its sources, nothing moved, re-stamp the date" path
-- could never fire.
--
-- freshness is 'fresh', 'stale' or 'miss'.
--
--   fresh  the body may go to a model as-is, cited.
--   stale  the page is returned, but the caller MUST re-verify before using it.
--          Compare its rows in `sources` first; if nothing moved, re-stamp
--          verified_at and it becomes fresh without any research.
--   miss   one row, every page column null. Research it, write a page, and the
--          null-page_id row this call just logged drops off the miss list.
--
-- Always returns exactly one row, so a caller can always read freshness.
--
-- This function does no research and calls no model — that is the service's
-- job. It also does not append the phrasing to the page. A search hit is a
-- guess about which page answers the question; binding that wording to that
-- page permanently is a stronger claim than a fuzzy match earns. The service
-- calls record_phrasing() once it has actually served the page.

create function ask(q text)
returns table (
  page_id      uuid,
  space        text,
  slug         text,
  type         text,
  title        text,
  description  text,
  body         text,
  status       text,
  verified_at  timestamptz,
  stale_after  date,
  freshness    text,
  matched_by   text,
  score        double precision
)
language plpgsql
volatile
security invoker
as $fn$
declare
  v_norm      text;
  v_hit       pages%rowtype;
  v_id        uuid;
  v_score     double precision;
  v_matched   text;
begin
  v_norm := normalize_question(q);

  if v_norm = '' then
    return query
      select null::uuid, null::text, null::text, null::text, null::text,
             null::text, null::text, null::text, null::timestamptz, null::date,
             'miss'::text, null::text, null::double precision;
    return;
  end if;

  -- 1. Exact phrasing. One index lookup, no ranking, no embedding, no tokens.
  --    This is the path most asks should take. Joined through pages so RLS
  --    still decides: a phrasing recorded on a page in a space the caller
  --    cannot read finds nothing.
  --
  --    Deprecated pages are skipped. A deprecated page that still carries the
  --    wording is the worst possible hit — "no longer true" served instantly,
  --    ahead of the replacement page, for as long as the phrasing row exists.
  select p.* into v_hit
  from questions qq
  join pages p on p.id = qq.page_id
  where qq.normalized = v_norm
    and p.status <> 'deprecated'
  order by p.usage_count desc, p.updated_at desc
  limit 1;

  if found then
    v_id      := v_hit.id;
    v_matched := 'phrasing';
    v_score   := 1.0;
  end if;

  -- 2. Hybrid search, fresh pages only. No embedding is passed: generating one
  --    needs a round trip to Ollama on the Jetson, which is the service's call
  --    to make, not something a SQL function should block on. A service that
  --    has an embedding should call search_pages() directly.
  --
  --    The question goes in positionally and everything else by name. Two
  --    reasons, both boring: `q => q` puts a plpgsql variable on both sides of
  --    a named-argument arrow, and spelling out the middle arguments would
  --    mean writing `null::vector(768)` here — a type that only resolves if
  --    the calling role happens to have `extensions` in its search_path. Let
  --    the default supply it instead.
  if v_id is null then
    select s.id, s.score into v_id, v_score
    from search_pages(q, include_stale => false, max_rows => 1) s
    order by s.score desc
    limit 1;

    if v_id is not null then
      v_matched := 'search';
    end if;
  end if;

  -- 3. Nothing fresh. Look again including stale, so a page that only needs
  --    its date re-stamped is not mistaken for a gap in the library.
  if v_id is null then
    select s.id, s.score into v_id, v_score
    from search_pages(q, include_stale => true, max_rows => 1) s
    order by s.score desc
    limit 1;

    if v_id is not null then
      v_matched := 'search';
    end if;
  end if;

  if v_id is null then
    -- Miss. The row with a null page_id is the entry on the miss list.
    perform internal_record_ask(null, q, v_norm);

    return query
      select null::uuid, null::text, null::text, null::text, null::text,
             null::text, null::text, null::text, null::timestamptz, null::date,
             'miss'::text, null::text, null::double precision;
    return;
  end if;

  if v_matched = 'search' then
    select p.* into v_hit from pages p where p.id = v_id;
    if not found then
      -- Vanished between the search and now. Treat as a miss rather than
      -- returning half a row.
      perform internal_record_ask(null, q, v_norm);
      return query
        select null::uuid, null::text, null::text, null::text, null::text,
               null::text, null::text, null::text, null::timestamptz, null::date,
               'miss'::text, null::text, null::double precision;
      return;
    end if;
  end if;

  perform internal_record_ask(v_hit.id, q, v_norm);

  return query
    select v_hit.id, v_hit.space, v_hit.slug, v_hit.type::text, v_hit.title,
           v_hit.description, v_hit.body, v_hit.status::text,
           v_hit.verified_at, v_hit.stale_after,
           case when is_stale(v_hit) then 'stale' else 'fresh' end::text,
           v_matched,
           v_score;
end
$fn$;

comment on function ask(text) is
  'The cached-answer loop: normalise, exact phrasing, then hybrid search fresh, '
  'then hybrid search including stale. Logs every ask (null page_id on a miss) '
  'and increments usage_count on a hit. Always returns exactly one row, with '
  'freshness = fresh | stale | miss. Does no research and calls no model.';

-- ---------------------------------------------------------------------------
-- record_phrasing
-- ---------------------------------------------------------------------------
--
-- This is how the library gets better at being asked. Every wording that
-- actually landed on a page is kept, so the next person to phrase it that way
-- gets an exact hit with no search, no embedding and no model.
--
-- Returns true only when a new phrasing was added. Duplicates, blanks, and
-- pages the caller cannot read all return false — the last of those on purpose,
-- since a distinguishable error would confirm that a page exists in a space
-- the caller has no grant on.
--
-- The visibility check runs as the caller (invoker), and only then does the
-- definer helper write. Reading a page is enough to teach it a wording; writing
-- to the space is not required, and must not be, or the cache would only learn
-- from people who can edit.

create function record_phrasing(page_id uuid, phrasing text)
returns boolean
language plpgsql
volatile
security invoker
as $fn$
declare
  v_norm    text;
  v_visible boolean;
begin
  v_norm := normalize_question(phrasing);

  if page_id is null or v_norm = '' then
    return false;
  end if;

  select true into v_visible
  from pages p
  where p.id = record_phrasing.page_id;

  if not coalesce(v_visible, false) then
    return false;
  end if;

  return internal_append_phrasing(record_phrasing.page_id, phrasing, v_norm);
end
$fn$;

comment on function record_phrasing(uuid, text) is
  'Adds one phrasing to a page''s questions list, ignoring duplicates. Returns '
  'true only if a new row was written. Needs read access to the page, not '
  'write. Argument names are part of the interface — PostgREST passes them by '
  'name.';

-- ---------------------------------------------------------------------------
-- The stored normal form is always the database's
-- ---------------------------------------------------------------------------
--
-- `questions.normalized` and `asks.normalized` are what the cache is keyed on.
-- Every client computes the normal form locally — that is the whole point, it
-- saves a round trip on the hot path — but nothing good comes of letting a
-- client *store* its own version of it. One client with a slightly different
-- rule, or one caller sending the column by hand, and half the rows are keyed
-- on a string no other client will ever produce.
--
-- So the column is recomputed here from the raw text, on every insert and
-- every update. A divergent client can then fail to find a cached answer, but
-- it can no longer create one that nobody else can find, and the two rows can
-- never disagree with each other about the same wording.
--
-- BEFORE triggers run before conflict detection, so the ON CONFLICT
-- (page_id, normalized) upsert in internal_append_phrasing() still matches on
-- the recomputed value. That ordering is what makes this safe.

create function alex_normalize_questions_row()
returns trigger
language plpgsql
set search_path = ''
as $fn$
begin
  new.normalized := public.normalize_question(new.text);
  return new;
end
$fn$;

create trigger questions_normalize
  before insert or update on questions
  for each row execute function alex_normalize_questions_row();

alter table questions enable always trigger questions_normalize;

create function alex_normalize_asks_row()
returns trigger
language plpgsql
set search_path = ''
as $fn$
begin
  new.normalized := public.normalize_question(new.question);
  return new;
end
$fn$;

create trigger asks_normalize
  before insert or update on asks
  for each row execute function alex_normalize_asks_row();

alter table asks enable always trigger asks_normalize;

-- ---------------------------------------------------------------------------
-- alex_write_page — a page and everything it needs, in one transaction
-- ---------------------------------------------------------------------------
--
-- This is how a client writes an Answer, and over PostgREST it is the ONLY way.
--
-- The reason is at the top of this file: the "an Answer must cite a source"
-- rule in 002_rls.sql is a deferred constraint trigger, so it is checked when
-- the transaction commits. PostgREST gives each HTTP request its own
-- transaction. POST /pages then POST /sources is therefore two transactions,
-- and the first one commits an Answer with nothing behind it — which the
-- trigger correctly refuses. The page and its citations have to arrive
-- together, and a function body is the only place they can.
--
-- SECURITY INVOKER. Row level security decides where this caller may write,
-- exactly as it would for a direct insert, and the draft/promote trigger in
-- 002 still runs. Nothing here is privileged; it is one transaction, not one
-- exemption.
--
-- Status is never a parameter. New pages land as draft. Existing pages keep
-- whatever status they had, and the trigger in 002 knocks a stable page back
-- to draft if an agent changed its content. Promotion is a separate act.
--
-- Concurrency: pass p_base_version — the version you read. If the row has
-- moved on since, nothing is written and this raises. Passing null means "I am
-- the only writer", which is fine for a script and wrong for two agents.
--
-- Argument names are the interface. PostgREST passes them by name from the
-- JSON body, so renaming one is a breaking change for every client.

create function alex_write_page(
  p_space        text,
  p_slug         text,
  p_type         text,
  p_title        text,
  p_body         text,
  p_description  text    default null,
  p_tags         text[]  default '{}',
  p_extra        jsonb   default '{}'::jsonb,
  p_sources      jsonb   default '[]'::jsonb,
  p_questions    text[]  default '{}',
  p_stale_after  date    default null,
  p_base_version integer default null,
  p_generated_by text    default null
)
returns uuid
language plpgsql
volatile
security invoker
as $fn$
declare
  v_existing pages%rowtype;
  v_id       uuid;
  v_actor    text := coalesce(p_generated_by, current_principal(), 'operator');
  v_phrasing text;
begin
  if p_type not in ('Answer','Reference','Note','Decision','Project','Person') then
    raise exception using errcode = 'invalid_parameter_value',
      message = format('%L is not a page type', p_type),
      hint    = 'Answer, Reference, Note, Decision, Project or Person.';
  end if;

  if p_title is null or btrim(p_title) = '' then
    raise exception using errcode = 'invalid_parameter_value',
      message = 'a page needs a non-empty title';
  end if;

  -- RLS applies to this read, so "not found" also covers "exists but you
  -- cannot see it". In that case the insert below fails on the unique
  -- constraint rather than telling the caller a page is there.
  select * into v_existing from pages p
   where p.space = p_space and p.slug = p_slug;

  if not found then
    insert into pages (
      space, slug, type, title, description, body, status, tags, extra,
      generated_by, generated_at, stale_after
    ) values (
      p_space, p_slug, p_type::public.page_type, btrim(p_title),
      nullif(btrim(coalesce(p_description, '')), ''),
      coalesce(p_body, ''),
      'draft',                        -- always. Only a person promotes.
      coalesce(p_tags, '{}'::text[]),
      coalesce(p_extra, '{}'::jsonb),
      v_actor, now(), p_stale_after
    )
    returning id into v_id;
  else
    -- 'PT409' is PostgREST's escape hatch: a SQLSTATE of PT followed by three
    -- digits sets the HTTP status directly, so a lost update comes back as
    -- 409 Conflict rather than whatever class 40 happens to map to this
    -- release. In psql it is just an unusual sqlstate with a clear message.
    if p_base_version is not null and p_base_version <> v_existing.version then
      raise exception using errcode = 'PT409',
        message = format('%s/%s is at version %s, you wrote against version %s',
                         p_space, p_slug, v_existing.version, p_base_version),
        hint    = 'Re-read the page, merge your change into their version, and '
                  'write again with the version you just read. Never force.';
    end if;

    update pages set
      type        = p_type::public.page_type,
      title       = btrim(p_title),
      description = nullif(btrim(coalesce(p_description, '')), ''),
      body        = coalesce(p_body, ''),
      tags        = coalesce(p_tags, '{}'::text[]),
      -- `extra` is merged, never replaced: it carries `resource`, `supersedes`
      -- and deprecation notes that a content edit has no business dropping.
      extra       = coalesce(extra, '{}'::jsonb) || coalesce(p_extra, '{}'::jsonb),
      stale_after = coalesce(p_stale_after, stale_after)
    where id = v_existing.id
    returning id into v_id;

    if v_id is null then
      raise exception using errcode = 'insufficient_privilege',
        message = format('no write grant on %L', p_space),
        hint    = 'Write into your own space and say in the page that a '
                  'promotion is needed.';
    end if;
  end if;

  -- Citations. Same transaction, which is the entire point of this function.
  --
  -- `distinct on (resource)` is not tidiness. Postgres refuses an ON CONFLICT
  -- DO UPDATE whose command would touch the same row twice, so the same URL
  -- listed twice in p_sources would abort the whole write with a message about
  -- affecting a row a second time. Callers do send duplicates. Which of two
  -- entries for the same URL supplies the title is unspecified, so do not send
  -- two that disagree.
  insert into sources (page_id, resource, title, last_modified)
  select distinct on (btrim(s ->> 'resource'))
         v_id,
         btrim(s ->> 'resource'),
         s ->> 'title',
         nullif(s ->> 'last_modified', '')::date
  from jsonb_array_elements(coalesce(p_sources, '[]'::jsonb)) s
  where coalesce(btrim(s ->> 'resource'), '') <> ''
  on conflict (page_id, resource) do update
     set title         = coalesce(excluded.title, sources.title),
         last_modified = coalesce(excluded.last_modified, sources.last_modified);

  -- Phrasings. `normalized` is filled in by the trigger above; the value here
  -- only has to be non-empty to pass the column's check constraint.
  foreach v_phrasing in array coalesce(p_questions, '{}'::text[]) loop
    if normalize_question(v_phrasing) <> '' then
      insert into questions (page_id, text, normalized)
      values (v_id, v_phrasing, normalize_question(v_phrasing))
      on conflict (page_id, normalized) do nothing;
    end if;
  end loop;

  return v_id;
end
$fn$;

comment on function alex_write_page(text, text, text, text, text, text, text[], jsonb, jsonb, text[], date, integer, text) is
  'Create or update a page together with its sources and phrasings, in one '
  'transaction. The only way to write an Answer over PostgREST, because the '
  '"an Answer must cite a source" rule is checked at commit and PostgREST '
  'commits every request separately. Security invoker: row level security and '
  'the draft/promote trigger both still apply. Always lands as a draft.';

-- ---------------------------------------------------------------------------
-- Execute grants
-- ---------------------------------------------------------------------------
--
-- Wrapped in a check so this file also applies to a plain Postgres that has no
-- Supabase roles. RLS still decides what any of these can see; EXECUTE only
-- decides who may call them.
--
-- anon is given the read-only functions and nothing else. ask() and
-- record_phrasing() write rows, and an unauthenticated caller should not be
-- able to grow the asks table.

-- The two internal functions are the only ones that bypass RLS, so PUBLIC loses
-- them everywhere, Supabase or not. They are handed back to `authenticated`
-- below because ask() and record_phrasing() are security invoker and call
-- them; that is safe only because each one now checks the caller's read right
-- itself. If either check is ever removed, these grants have to go with it.
revoke all on function internal_record_ask(uuid, text, text)      from public;
revoke all on function internal_append_phrasing(uuid, text, text) from public;

-- The row-level trigger helpers are not an interface either. Nothing should
-- call them directly; they exist to be fired by the triggers above.
revoke all on function alex_normalize_questions_row() from public;
revoke all on function alex_normalize_asks_row()      from public;

do $do$
begin
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    grant execute on function normalize_question(text) to authenticated, service_role, anon;
    grant execute on function shelf_life(text)         to authenticated, service_role, anon;
    grant execute on function is_stale(pages)          to authenticated, service_role, anon;
    grant execute on function current_principal()      to authenticated, service_role, anon;
    grant execute on function
      search_pages(text, vector, text[], boolean, text[], text[], integer)
      to authenticated, service_role, anon;

    grant execute on function ask(text)                   to authenticated, service_role;
    grant execute on function record_phrasing(uuid, text) to authenticated, service_role;
    grant execute on function
      alex_write_page(text, text, text, text, text, text, text[], jsonb, jsonb,
                      text[], date, integer, text)
      to authenticated, service_role;

    -- ask() and record_phrasing() are security invoker, so the caller needs
    -- EXECUTE on what they call in turn.
    grant execute on function internal_record_ask(uuid, text, text)      to authenticated, service_role;
    grant execute on function internal_append_phrasing(uuid, text, text) to authenticated, service_role;
  end if;
end
$do$;

commit;

-- ---------------------------------------------------------------------------
-- Check it landed. Against 004_seed.sql these should all return something:
--
--   -- the normalisation rule agrees with the seeded rows
--   select normalize_question('  How do I flash JetPack on the Jetson?? ');
--   -- 'how do i flash jetpack on the jetson'
--
--   select type, shelf_life(type::text), is_stale(p) as stale
--   from pages p order by type;
--
--   -- full-text only; no embeddings exist until the Jetson is flashed
--   select slug, round(score::numeric, 3) as score, snippet
--   from search_pages('flash jetpack orin nano');
--
--   -- exact phrasing hit, one index lookup
--   select freshness, matched_by, slug from ask('How do I flash JetPack on the Jetson?');
--
--   -- a miss, and the row it just added to the miss list
--   select freshness from ask('what is the price of an Orin Nano');
--   select normalized, count(*) from asks where page_id is null group by 1;
--
--   select record_phrasing('4a1d2b6c-9e3f-4c2a-8d51-7b0f6a2c1e94', 'how to flash the orin nano');
--   -- true the first time, false the second
--
--   -- a page and its citations in one transaction, which is the only way an
--   -- Answer can be written over the REST API
--   select alex_write_page(
--     p_space => 'commons', p_slug => 'answers/scratch',
--     p_type  => 'Answer',  p_title => 'Scratch',
--     p_body  => 'text',
--     p_sources   => '[{"resource":"https://example.invalid/"}]'::jsonb,
--     p_questions => array['does this work']);
--
--   -- and the rule it has to satisfy: this one must fail at commit
--   begin;
--     insert into pages (space, slug, type, title, body)
--     values ('commons', 'answers/no-sources', 'Answer', 'No sources', 'x');
--   commit;   -- ERROR: ... is an Answer with no sources
--
--   -- what the librarian looks at: expired, most-asked first
--   select slug, verified_at, usage_count
--   from pages p where is_stale(p) order by usage_count desc;
--
-- ---------------------------------------------------------------------------
-- Cost on the Pi
--
-- Fine now, at a few hundred pages:
--
--   * The exact-phrasing lookup is one index scan on questions_normalized_idx.
--     Most asks should end there, and it stays flat as the library grows.
--   * Full-text uses pages_search_gin. The cost that does grow is ts_rank_cd:
--     ranking requires reading the tsvector of every page that matched, before
--     any LIMIT can apply, and those are TOASTed for long bodies. A broad query
--     against ten thousand pages will be felt. Narrow queries will not.
--   * ts_headline runs on the final twenty rows only, after the LIMIT, over the
--     first 4 KB of each body. Moving it earlier in the query would make it the
--     most expensive thing in the file.
--
-- The one to watch:
--
--   * The vector arm has no index — 001_schema.sql explains why, and that
--     reasoning still holds. Every call with an embedding scans every embedded
--     chunk: at 5,000 chunks that is roughly 15 MB of vector data per query,
--     tens of milliseconds on a Pi 5, and it scales linearly. Past about 5,000
--     chunks, build the HNSW index described at the bottom of 001_schema.sql —
--     off-hours, since the build is what costs, not the queries afterwards. The
--     cosine ops in that index definition already match the `<=>` used here.
--   * A miss costs three queries, not one: phrasing, then fresh search, then
--     stale search. That is the right place to spend, since a miss is about to
--     trigger research that costs orders of magnitude more.
--
-- Watch out for:
--
--   * `updated_at` is frozen by 002_rls.sql on any update that does not change
--     content, which is what stops the usage_count increment in
--     internal_record_ask() from moving it on every single ask. If that guard
--     is ever removed, the draft queue and every "recently edited" ordering
--     start being reshuffled by reads.
--   * Every policy in 002 that calls an identity function wraps it in
--     `(select ...)` so it runs once per query rather than once per row. A
--     policy edited back to the bare call will still be correct and will get
--     slower in proportion to the size of the table.
--   * The chunks read policy is the one that runs in bulk. It is written as a
--     subquery over `pages` for that reason; do not turn it back into a
--     per-row function call.
-- ---------------------------------------------------------------------------
